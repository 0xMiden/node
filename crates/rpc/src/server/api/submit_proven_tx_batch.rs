use miden_node_block_producer::store::get_tx_inputs;
use miden_node_block_producer::{MAX_TRANSACTION_CODE_PATCH_BYTES, validate_transaction_code};
use miden_node_proto::clients::SequencerClient;
use miden_node_proto::domain::submission::BatchSubmissionError;
use miden_node_proto::{
    DecodeExecution,
    DecodeMessage,
    DecodeMessageExt,
    TransactionBatchSubmission,
    generated as proto,
};
use miden_node_tracing::spawn::spawn_blocking_in_current_span;
use miden_node_tracing::{ErrorReport, debug, instrument, miden_span_record, trace};
use miden_protocol::MIN_PROOF_SECURITY_LEVEL;
use miden_protocol::batch::{ProposedBatch, ProvenBatch};
use miden_tx_batch::BatchVerifier;
use tonic::Request;

use super::submit_proven_tx::ensure_not_expired;
use super::{RpcBackend, RpcService, SubmissionApi, SubmissionError, submit_batch_to_validators};
use crate::server::ValidatorClients;

#[tonic::async_trait]
impl proto::server::miden_node_v1_node_service::SubmitProvenTxBatch for RpcService {
    const DECODE_EXECUTION: DecodeExecution = DecodeExecution::Blocking;

    type Error = SubmissionError;
    type Input = TransactionBatchSubmission;
    type Output = proto::blockchain::BlockNumber;

    fn decode(
        request: proto::miden::node::v1::SubmitProvenTxBatchRequest,
    ) -> Result<Self::Input, Self::Error> {
        Self::decode_submit_proven_tx_batch(request, SubmissionApi::V1)
    }

    fn encode(
        output: Self::Output,
    ) -> Result<proto::miden::node::v1::SubmitProvenTxBatchResponse, Self::Error> {
        Ok(proto::miden::node::v1::SubmitProvenTxBatchResponse { block_num: output.block_num })
    }

    #[instrument(name = "submit_proven_tx_batch")]
    async fn handle(
        &self,
        submission: Self::Input,
        metadata: &tonic::metadata::MetadataMap,
        _extensions: &tonic::codegen::http::Extensions,
    ) -> Result<Self::Output, Self::Error> {
        self.handle_submit_proven_tx_batch(submission, metadata, SubmissionApi::V1)
            .await
    }
}

impl RpcService {
    pub(super) fn decode_submit_proven_tx_batch(
        request: proto::miden::node::v1::SubmitProvenTxBatchRequest,
        api: SubmissionApi,
    ) -> Result<TransactionBatchSubmission, SubmissionError> {
        let submission = request.submission.ok_or_else(|| SubmissionError::Invalid {
            field: "submission",
            message: "missing submission".into(),
        })?;
        super::validate_key_ids(&submission.sealed_transaction_inputs)?;
        if matches!(api, SubmissionApi::V2)
            && submission
                .sealed_transaction_inputs
                .iter()
                .any(|inputs| inputs.ciphertext.is_empty())
        {
            return Err(SubmissionError::InvalidSealedInputs);
        }
        for transaction in submission.proposed_batch.iter().flat_map(|batch| &batch.transactions) {
            let encoded_forest =
                transaction.code_patch.as_ref().and_then(|patch| patch.mast.as_ref());
            if encoded_forest
                .is_some_and(|forest| forest.encoded.len() > MAX_TRANSACTION_CODE_PATCH_BYTES)
            {
                // A wire forest can include hashes. Measure its hashless form before verifying any
                // transaction proofs in the batch.
                let transaction = transaction
                    .clone()
                    .decode_and_build_unchecked()
                    .map_err(|source| SubmissionError::Decode { field: "submission", source })?;
                validate_transaction_code(&transaction)?;
            }
        }
        let decoded = submission
            .decode_fields()
            .map_err(|err| SubmissionError::Decode { field: "submission", source: err })?;
        TransactionBatchSubmission::verify_decoded(decoded).map_err(|err| match err {
            BatchSubmissionError::InvalidRequest(err) => {
                SubmissionError::Decode { field: "submission", source: err }
            },
            BatchSubmissionError::InvalidProof(err) => SubmissionError::ProofDecode(err),
        })
    }

    #[instrument(name = "submit_proven_tx_batch_operation")]
    pub(super) async fn handle_submit_proven_tx_batch(
        &self,
        submission: TransactionBatchSubmission,
        metadata: &tonic::metadata::MetadataMap,
        api: SubmissionApi,
    ) -> Result<proto::blockchain::BlockNumber, SubmissionError> {
        for transaction in submission.proposed_batch.transactions() {
            validate_transaction_code(transaction)?;
        }
        let is_authorized_network_tx = self.is_authorized_network_tx(metadata);
        let original_accept_header = metadata.get(http::header::ACCEPT.as_str()).cloned();
        trace!(
            "Received transaction batch",
            batch.size = submission.sealed_transaction_inputs.len()
        );

        miden_span_record!(
            batch.id = submission.batch.id(),
            batch.expires_at = submission.batch.batch_expiration_block_num(),
            batch.reference_block.number = submission.batch.reference_block_num(),
            batch.reference_block.commitment = submission.batch.reference_block_commitment()
        );

        debug!("Submitting transaction batch");

        if let RpcBackend::Sequencer { account_admission, .. } = &self.backend {
            for tx in submission.proposed_batch.transactions() {
                account_admission.check(tx.account_update()).await?;
            }
        }

        // Verify that the reference block is part of the chain.
        self.verify_reference_commitment(
            submission.batch.reference_block_num(),
            submission.batch.reference_block_commitment(),
        )
        .await?;

        // Same gate as `submit_proven_transaction`, applied to every post-deployment tx in the
        // batch. One store round-trip classifies all the non-deployment, public-account ids; any
        // match fails the entire batch.
        //
        // Skip this check if the client is authorized to send network transactions (ntx-builder).
        if !is_authorized_network_tx {
            let non_deployment_ids = submission
                .proposed_batch
                .transactions()
                .iter()
                .filter(|tx| {
                    !tx.account_update().initial_state_commitment().is_empty()
                        && tx.account_id().is_public()
                })
                .map(|tx| tx.account_id());
            self.reject_if_any_network_accounts(non_deployment_ids).await?;
        }

        // Verify batch transaction proofs.
        verify_batch_proof(&submission.batch, &submission.proposed_batch).await?;

        ensure_not_expired(&self.state, submission.batch.batch_expiration_block_num())?;

        match &self.backend {
            RpcBackend::Sequencer { block_producer, validators, .. } => {
                let admitted = submit_batch_to_validators(
                    &self.state,
                    validators,
                    &submission.proposed_batch,
                    &submission.sealed_transaction_inputs,
                    &self.encryption_key_cache,
                )
                .await?;
                block_producer
                    .submit_proven_tx_batch(
                        submission.batch,
                        submission.proposed_batch,
                        admitted.to_commitment(),
                    )
                    .await
                    .map(Into::into)
                    .map_err(SubmissionError::from)
            },
            RpcBackend::FullNode { pre_auth: Some(pre_auth), .. } => {
                // Pre-authenticated transactions: validate and authenticate locally, then submit
                // the authenticated batch to the sequencer's pre-authenticated API.
                self.submit_authenticated_batch_to_sequencer(
                    pre_auth.validators(),
                    pre_auth.sequencer().clone(),
                    submission.batch,
                    submission.proposed_batch,
                    &submission.sealed_transaction_inputs,
                    api,
                )
                .await
            },
            RpcBackend::FullNode { source_rpc, pre_auth: None } => {
                let mut forwarded_request =
                    Request::new(proto::submission::TransactionBatch::from(&submission));
                if let Some(accept) = original_accept_header {
                    forwarded_request.metadata_mut().insert(http::header::ACCEPT.as_str(), accept);
                }
                if let SubmissionApi::V2 = api {
                    return source_rpc
                        .v2()
                        .submit_proven_tx_batch(forwarded_request.map(|submission| {
                            proto::miden::node::v2::SubmitProvenTxBatchRequest {
                                submission: Some(submission),
                            }
                        }))
                        .await
                        .map(|response| proto::blockchain::BlockNumber {
                            block_num: response.into_inner().block_num,
                        })
                        .map_err(SubmissionError::Forwarded);
                }
                source_rpc
                    .as_ref()
                    .clone()
                    .submit_proven_tx_batch(forwarded_request.map(|submission| {
                        proto::miden::node::v1::SubmitProvenTxBatchRequest {
                            submission: Some(submission),
                        }
                    }))
                    .await
                    .map(|response| proto::blockchain::BlockNumber {
                        block_num: response.into_inner().block_num,
                    })
                    .map_err(SubmissionError::Forwarded)
            },
        }
    }

    /// Pre-authenticated transaction submission path for a batch.
    ///
    /// Requires a validator quorum to accept every transaction, authenticates each against the
    /// local (replica) store, then submits the authenticated batch to the sequencer's
    /// pre-authenticated API.
    async fn submit_authenticated_batch_to_sequencer(
        &self,
        validators: &ValidatorClients,
        mut sequencer: SequencerClient,
        proven_batch: ProvenBatch,
        proposed_batch: ProposedBatch,
        sealed_transaction_inputs: &[proto::submission::SealedTransactionInputs],
        api: SubmissionApi,
    ) -> Result<proto::blockchain::BlockNumber, SubmissionError> {
        let admitted = submit_batch_to_validators(
            &self.state,
            validators,
            &proposed_batch,
            sealed_transaction_inputs,
            &self.encryption_key_cache,
        )
        .await?;
        let validator_config_commitment = admitted.to_commitment().as_bytes().to_vec();

        let mut auth_inputs = Vec::with_capacity(proposed_batch.transactions().len());
        for tx in proposed_batch.transactions() {
            let inputs = get_tx_inputs(&self.state, tx).await?;
            auth_inputs.push(inputs.into());
        }

        let authenticated_batch = proto::miden::sequencer::v1::AuthenticatedTransactionBatch {
            proposed_batch: Some((&proposed_batch).into()),
            auth_inputs,
            batch_proof: Some((&proven_batch).into()),
        };
        let batch = Some(authenticated_batch);
        let block_num = match api {
            SubmissionApi::V1 => {
                sequencer
                    .submit_authenticated_tx_batch(
                        proto::miden::sequencer::v1::SubmitAuthenticatedTxBatchRequest {
                            batch,
                            validator_config_commitment,
                        },
                    )
                    .await
                    .map_err(SubmissionError::Forwarded)?
                    .into_inner()
                    .block_num
            },
            SubmissionApi::V2 => {
                sequencer
                    .v2()
                    .submit_authenticated_tx_batch(
                        proto::miden::sequencer::v2::SubmitAuthenticatedTxBatchRequest {
                            batch,
                            validator_config_commitment,
                        },
                    )
                    .await
                    .map_err(SubmissionError::Forwarded)?
                    .into_inner()
                    .block_num
            },
        };
        Ok(proto::blockchain::BlockNumber { block_num })
    }
}

/// Verifies that the provided `proven_batch` is a valid proof for the `proposed_batch`.
///
/// Errors on id mismatch, or the proof cannot be verified [`MIN_PROOF_SECURITY_LEVEL`]
async fn verify_batch_proof(
    proven_batch: &ProvenBatch,
    proposed_batch: &ProposedBatch,
) -> Result<(), SubmissionError> {
    if proven_batch.id() != proposed_batch.id() {
        return Err(SubmissionError::InvalidProof(format!(
            "batch proof did not match proposed batch in block commitment {}: proven id={}, proposed id={}",
            proposed_batch.reference_block_header().commitment(),
            proven_batch.id(),
            proposed_batch.id()
        )));
    }

    let proven_batch = proven_batch.clone();
    let batch_id = proven_batch.id();
    spawn_blocking_in_current_span(move || {
        BatchVerifier::new(MIN_PROOF_SECURITY_LEVEL)
            .verify(&proven_batch)
            .map_err(|err| {
                SubmissionError::InvalidProof(format!(
                    "Invalid proof for batch {}: {}",
                    batch_id,
                    err.as_report()
                ))
            })
    })
    .await
    .map_err(|source| SubmissionError::VerificationTask { kind: "batch", source })??;

    Ok(())
}
