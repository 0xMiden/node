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
use tonic::{Request, Status};

use super::submit_proven_tx::ensure_not_expired;
use super::v2_error::Version;
use super::{RpcBackend, RpcService, submit_batch_to_validators};
use crate::server::ValidatorClients;

#[tonic::async_trait]
impl proto::server::miden_node_v1_node_service::SubmitProvenTxBatch for RpcService {
    const DECODE_EXECUTION: DecodeExecution = DecodeExecution::Blocking;

    type Input = TransactionBatchSubmission;
    type Output = proto::blockchain::BlockNumber;

    fn decode(
        request: proto::miden::node::v1::SubmitProvenTxBatchRequest,
    ) -> tonic::Result<Self::Input> {
        Self::decode_submit_proven_tx_batch(request, Version::V1)
    }

    fn encode(
        output: Self::Output,
    ) -> tonic::Result<proto::miden::node::v1::SubmitProvenTxBatchResponse> {
        Ok(proto::miden::node::v1::SubmitProvenTxBatchResponse { block_num: output.block_num })
    }

    #[instrument(name = "submit_proven_tx_batch")]
    async fn handle(
        &self,
        submission: Self::Input,
        metadata: &tonic::metadata::MetadataMap,
        _extensions: &tonic::codegen::http::Extensions,
    ) -> tonic::Result<Self::Output> {
        self.handle_submit_proven_tx_batch(submission, metadata, Version::V1).await
    }
}

impl RpcService {
    pub(super) fn decode_submit_proven_tx_batch(
        request: proto::miden::node::v1::SubmitProvenTxBatchRequest,
        version: Version,
    ) -> tonic::Result<TransactionBatchSubmission> {
        let submission = request.submission.ok_or_else(|| {
            version.invalid("submission", || Status::invalid_argument("missing submission"))
        })?;
        if matches!(version, Version::V2)
            && submission
                .sealed_transaction_inputs
                .iter()
                .any(|inputs| inputs.ciphertext.is_empty())
        {
            return Err(super::v2_error::invalid_sealed_inputs());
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
                    .map_err(|err| version.invalid("submission", || err.into_status()))?;
                validate_transaction_code(&transaction)
                    .map_err(|err| version.invalid("code_patch", || err.into()))?;
            }
        }
        let decoded = submission
            .decode_fields()
            .map_err(|err| version.invalid("submission", || err.into_status()))?;
        TransactionBatchSubmission::verify_decoded(decoded).map_err(|err| match err {
            BatchSubmissionError::InvalidRequest(err) => {
                version.invalid("submission", || err.into_status())
            },
            BatchSubmissionError::InvalidProof(err) => version.invalid_proof(|| err.into_status()),
        })
    }

    #[instrument(name = "submit_proven_tx_batch_operation")]
    pub(super) async fn handle_submit_proven_tx_batch(
        &self,
        submission: TransactionBatchSubmission,
        metadata: &tonic::metadata::MetadataMap,
        version: Version,
    ) -> tonic::Result<proto::blockchain::BlockNumber> {
        for tx in submission.proposed_batch.transactions() {
            validate_transaction_code(tx)
                .map_err(|err| version.invalid("code_patch", || err.into()))?;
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
                account_admission.check_for_version(tx.account_update(), version).await?;
            }
        }

        // Verify that the reference block is part of the chain.
        self.verify_reference_commitment(
            submission.batch.reference_block_num(),
            submission.batch.reference_block_commitment(),
            version,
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
            self.reject_if_any_network_accounts(non_deployment_ids, version).await?;
        }

        // Verify batch transaction proofs.
        verify_batch_proof(&submission.batch, &submission.proposed_batch, version).await?;

        ensure_not_expired(&self.state, submission.batch.batch_expiration_block_num(), version)?;

        match &self.backend {
            RpcBackend::Sequencer { block_producer, validators, .. } => {
                submit_batch_to_validators(
                    validators,
                    &submission.proposed_batch,
                    &submission.sealed_transaction_inputs,
                    self.state.validator_quorum(),
                )
                .await
                .map_err(|err| version.validator(err))?;
                block_producer
                    .submit_proven_tx_batch(submission.batch, submission.proposed_batch)
                    .await
                    .map(Into::into)
                    .map_err(|err| version.mempool(err))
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
                    version,
                )
                .await
            },
            RpcBackend::FullNode { source_rpc, pre_auth: None } => {
                let mut forwarded_request =
                    Request::new(proto::submission::TransactionBatch::from(&submission));
                if let Some(accept) = original_accept_header {
                    forwarded_request.metadata_mut().insert(http::header::ACCEPT.as_str(), accept);
                }
                if let Version::V2 = version {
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
                        });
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
            },
        }
    }

    /// Pre-authenticated transaction submission path for a batch.
    ///
    /// Requires a validator quorum to re-execute every transaction, authenticates each against the
    /// local (replica) store, then submits the authenticated batch to the sequencer's
    /// pre-authenticated API.
    async fn submit_authenticated_batch_to_sequencer(
        &self,
        validators: &ValidatorClients,
        mut sequencer: SequencerClient,
        proven_batch: ProvenBatch,
        proposed_batch: ProposedBatch,
        sealed_transaction_inputs: &[proto::submission::SealedTransactionInputs],
        version: Version,
    ) -> tonic::Result<proto::blockchain::BlockNumber> {
        submit_batch_to_validators(
            validators,
            &proposed_batch,
            sealed_transaction_inputs,
            self.state.validator_quorum(),
        )
        .await
        .map_err(|err| version.validator(err))?;

        let mut auth_inputs = Vec::with_capacity(proposed_batch.transactions().len());
        for tx in proposed_batch.transactions() {
            let inputs =
                get_tx_inputs(&self.state, tx).await.map_err(|err| version.mempool(err))?;
            auth_inputs.push(inputs.into());
        }

        let authenticated_batch = proto::miden::sequencer::v1::AuthenticatedTransactionBatch {
            proposed_batch: Some((&proposed_batch).into()),
            auth_inputs,
            batch_proof: Some((&proven_batch).into()),
        };
        let batch = Some(authenticated_batch);
        let block_num = match version {
            Version::V1 => {
                sequencer
                    .submit_authenticated_tx_batch(
                        proto::miden::sequencer::v1::SubmitAuthenticatedTxBatchRequest { batch },
                    )
                    .await?
                    .into_inner()
                    .block_num
            },
            Version::V2 => {
                sequencer
                    .v2()
                    .submit_authenticated_tx_batch(
                        proto::miden::sequencer::v2::SubmitAuthenticatedTxBatchRequest { batch },
                    )
                    .await?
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
    version: Version,
) -> tonic::Result<()> {
    if proven_batch.id() != proposed_batch.id() {
        return Err(version.invalid_proof(|| Status::invalid_argument(format!(
            "batch proof did not match proposed batch in block commitment {}: proven id={}, proposed id={}",
            proposed_batch.reference_block_header().commitment(),
            proven_batch.id(),
            proposed_batch.id()
        ))));
    }

    let proven_batch = proven_batch.clone();
    let batch_id = proven_batch.id();
    spawn_blocking_in_current_span(move || {
        BatchVerifier::new(MIN_PROOF_SECURITY_LEVEL)
            .verify(&proven_batch)
            .map_err(|err| {
                version.invalid_proof(|| {
                    Status::invalid_argument(format!(
                        "Invalid proof for batch {}: {}",
                        batch_id,
                        err.as_report()
                    ))
                })
            })
    })
    .await
    .map_err(|err| {
        version.internal(&err, || {
            Status::internal(format!("batch proof verification task failed: {err}"))
        })
    })??;

    Ok(())
}
