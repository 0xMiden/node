use std::sync::Arc;

use miden_node_db::DatabaseError;
use miden_node_proto::domain::sign_block_request::BlockSigningInputs;
use miden_node_proto::errors::{ConversionError, ConversionResultExt};
use miden_node_proto::{DecodeExecution, DecodeMessage, generated as grpc};
use miden_node_tracing::{Instrument, info_span, instrument, miden_span_record, warn};
use miden_protocol::block::{BlockHeader, BlockSignatures, SignedBlock};
use miden_protocol::crypto::dsa::ecdsa_k256_keccak::{PublicKey, Signature};
use miden_protocol::{MIN_PROOF_SECURITY_LEVEL, Word};
use miden_tx_batch::BatchVerifier;

use super::batch_notes::{PromotedInputNote, validate_batch_note_aggregation};
use super::{SigningPause, StatusResultExt, ValidatorError, ValidatorService};

pub struct DecodedSignBlock {
    signing_inputs: BlockSigningInputs,
    promoted_notes: Vec<PromotedInputNote>,
}

#[tonic::async_trait]
impl grpc::server::miden_validator_v1_validator_service::SignBlock for ValidatorService {
    const DECODE_EXECUTION: DecodeExecution = DecodeExecution::Blocking;

    type Input = DecodedSignBlock;
    type Output = (Signature, Word, PublicKey);

    fn check_admission(&self) -> tonic::Result<()> {
        if let Some(pause) = *self.signing_pause.borrow() {
            return Err(pause.error());
        }
        Ok(())
    }

    #[instrument(err)]
    fn decode(request: grpc::miden::validator::v1::SignBlockRequest) -> tonic::Result<Self::Input> {
        let inputs = request
            .decode_fields()
            .context("failed to decode")
            .map_err(ConversionError::into_status)?
            // SAFETY: Construction checks local batch invariants and block witnesses.
            // validate_block checks transaction IDs and the trusted parent before signing.
            .build_with_body_unchecked()
            .context("failed to build unchecked")
            .map_err(ConversionError::into_status)?;

        let verifier = BatchVerifier::new(MIN_PROOF_SECURITY_LEVEL);
        for batch in inputs.proving_inputs.tx_batches.as_slice() {
            verifier.verify(batch).or_invalid_argument("invalid batch proof")?;
        }
        let promoted_notes =
            validate_batch_note_aggregation(inputs.proving_inputs.tx_batches.as_slice())
                .or_invalid_argument("invalid batch note aggregation")?;
        Ok(DecodedSignBlock { signing_inputs: inputs, promoted_notes })
    }

    #[instrument(err)]
    fn encode(
        output: Self::Output,
    ) -> tonic::Result<grpc::miden::validator::v1::SignBlockResponse> {
        let (signature, block_commitment, public_key) = output;
        Ok(grpc::miden::validator::v1::SignBlockResponse {
            signature: Some(signature.into()),
            block_commitment: Some(block_commitment.into()),
            public_key: Some((&public_key).into()),
        })
    }

    #[instrument(name = "sign_block")]
    async fn handle(
        &self,
        DecodedSignBlock {
            signing_inputs:
                BlockSigningInputs {
                    proving_inputs,
                    body,
                    protocol_config: supplied_config,
                },
            promoted_notes,
        }: Self::Input,
        _metadata: &tonic::metadata::MetadataMap,
        _extensions: &tonic::codegen::http::Extensions,
    ) -> tonic::Result<Self::Output> {
        let header = &proving_inputs.block_header;
        miden_span_record!(
            block.number = header.block_num(),
            block.commitment = header.commitment()
        );

        let lock = Arc::clone(&self.signing_lock)
            .lock_owned()
            .instrument(info_span!("acquire_signing_lock"));
        let mut pause = self.signing_pause.subscribe();
        let signing_guard = tokio::select! {
            biased;
            Ok(reason) = pause.wait_for(Option::is_some) => {
                return Err(reason.expect("wait_for returned an active signing pause").error());
            }
            guard = lock => guard,
        };
        super::block_validation::validate_timestamp(header.timestamp())
            .map_err(ValidatorError::into_validation_status)?;
        let chain = self
            .db
            .read("chain_state", |tx| tx.select_chain_state())
            .instrument(info_span!("load_signing_chain_state"))
            .await
            .or_internal("failed to load validator chain state")?
            .ok_or_else(|| tonic::Status::internal("validator has no chain tip"))?;
        let latest = chain.pending.as_ref().unwrap_or(&chain.tip);
        let proposed_parent = header.block_num().parent();
        if proposed_parent.is_some_and(|height| height > latest.block_num())
            || (chain.pending.is_some()
                && proposed_parent == Some(latest.block_num())
                && header.prev_block_commitment() != latest.commitment())
        {
            let recovery = self.recovery.as_ref().ok_or_else(|| tonic::Status::failed_precondition(
                "block number mismatch or unknown previous block commitment; configure --recovery.url for validator catch-up"
            ))?;
            let guard = self.pause_signing(SigningPause::Recovery, signing_guard);
            recovery.start(self.db.clone(), chain.tip, guard);
            return Err(tonic::Status::unavailable("validator is recovering"));
        }
        let confirms_validator_quorum = self
            .validate_block(header, proving_inputs.tx_batches.as_slice(), &promoted_notes, &chain)
            .await
            .map_err(ValidatorError::into_validation_status)?;

        let parent = proving_inputs.block_inputs.prev_block_header();
        let protocol_config =
            if header.protocol_config_commitment() == parent.protocol_config_commitment() {
                None
            } else {
                Some(supplied_config.ok_or_else(|| {
                    tonic::Status::invalid_argument(
                        "protocol_config is required when the active configuration changes",
                    )
                })?)
            };

        // Reconstruction checked the witnesses against the supplied parent, and decode verified
        // each batch proof. Local checks established the parent, transaction IDs, and signing key.
        //
        // FIXME: Correct note aggregation and batch expiration remain unverified by the batch kernel.
        let signature = self.sign_header(header).await.or_internal("Failed to sign block")?;
        let block_commitment = header.commitment();

        // The backup contains this validator's signature. The producer assembles the full set.
        let own_signature =
            BlockSignatures::new(vec![miden_protocol::block::ValidatorSignature::new(
                self.signer.public_key(),
                signature.clone(),
            )])
            .expect("a single signature is within the signature set bounds");
        let block_num = header.block_num();
        let signed_block = SignedBlock::new_unchecked(header.clone(), body, own_signature);

        // Keep the signing lock until the signed block commits, even if the RPC is cancelled.
        let db = self.db.clone();
        let code = Arc::clone(&self.code);
        let confirmed_parent =
            chain.pending.filter(|parent| Some(parent.block_num()) == proposed_parent);
        #[cfg(test)]
        let block_commit_started = Arc::clone(&self.block_commit_started);
        let commit_task = tokio::spawn(
            async move {
                #[cfg(test)]
                block_commit_started.notify_waiters();
                if let Err(error) = db
                    .write("upsert_signed_block", move |tx| {
                        tx.upsert_signed_block(&signed_block, protocol_config, &proving_inputs)?;
                        if confirms_validator_quorum {
                            tx.delete_pending_validator_quorum()?;
                        }
                        Ok::<_, DatabaseError>(())
                    })
                    .instrument(info_span!("upsert_signed_block"))
                    .await
                {
                    warn!(error, "Failed to persist signed block", block.number = block_num);
                    return Err(error);
                }
                drop(signing_guard);
                if let Some(parent) = confirmed_parent {
                    code.on_confirmation(&db, &parent).await;
                }
                Ok::<_, DatabaseError>(())
            }
            .in_current_span(),
        );
        commit_task
            .await
            .map_err(|err| tonic::Status::internal(format!("block commit task failed: {err}")))?
            .or_internal("Failed to persist signed block")?;

        Ok((signature, block_commitment, self.signer.public_key()))
    }
}

impl ValidatorService {
    /// Signs a block header using the validator's signer.
    #[instrument(err, fields(block.number = header.block_num()))]
    async fn sign_header(&self, header: &BlockHeader) -> Result<Signature, ValidatorError> {
        self.signer
            .sign_commitment(header.commitment())
            .await
            .map_err(|err| ValidatorError::BlockSigningFailed(err.to_string()))
    }
}
