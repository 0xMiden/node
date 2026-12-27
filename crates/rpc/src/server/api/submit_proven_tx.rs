use miden_node_block_producer::store::get_tx_inputs;
use miden_node_block_producer::{
    MempoolSubmissionError,
    ensure_transaction_has_fee,
    validate_transaction_code,
};
use miden_node_proto::clients::SequencerClient;
use miden_node_proto::domain::sequencer::TransactionCandidate;
use miden_node_proto::{DecodeExecution, DecodeMessageExt, generated as proto};
use miden_node_store::State;
use miden_node_tracing::spawn::spawn_blocking_in_current_span;
use miden_node_tracing::{ErrorReport, debug, instrument, miden_span_record, trace};
use miden_protocol::MIN_PROOF_SECURITY_LEVEL;
use miden_protocol::transaction::{
    OutputNote,
    ProvenTransaction,
    PublicOutputNote,
    TransactionVerifier,
    TxAccountUpdate,
};
use tonic::Request;

use super::{
    RpcBackend,
    RpcService,
    SubmissionApi,
    SubmissionError,
    load_protocol_config,
    submit_tx_to_validators,
};
use crate::server::ValidatorClients;

#[cfg(test)]
mod tests;

#[tonic::async_trait]
impl proto::server::miden_node_v1_node_service::SubmitProvenTx for RpcService {
    const DECODE_EXECUTION: DecodeExecution = DecodeExecution::Blocking;

    type Error = SubmissionError;
    type Input = miden_node_proto::ProvenTransactionSubmission;
    type Output = proto::blockchain::BlockNumber;

    fn decode(
        request: proto::miden::node::v1::SubmitProvenTxRequest,
    ) -> Result<Self::Input, Self::Error> {
        Self::decode_submit_proven_tx(request, SubmissionApi::V1)
    }

    fn encode(
        output: Self::Output,
    ) -> Result<proto::miden::node::v1::SubmitProvenTxResponse, Self::Error> {
        Ok(proto::miden::node::v1::SubmitProvenTxResponse { block_num: output.block_num })
    }

    #[instrument(name = "submit_proven_tx")]
    async fn handle(
        &self,
        input: Self::Input,
        metadata: &tonic::metadata::MetadataMap,
        _extensions: &tonic::codegen::http::Extensions,
    ) -> Result<Self::Output, Self::Error> {
        self.handle_submit_proven_tx(input, metadata, SubmissionApi::V1).await
    }
}

impl RpcService {
    pub(super) fn decode_submit_proven_tx(
        request: proto::miden::node::v1::SubmitProvenTxRequest,
        api: SubmissionApi,
    ) -> Result<miden_node_proto::ProvenTransactionSubmission, SubmissionError> {
        let request = request.submission.ok_or_else(|| SubmissionError::Invalid {
            field: "submission",
            message: "missing submission".into(),
        })?;
        super::validate_key_ids(request.sealed_transaction_inputs.as_slice())?;
        if matches!(api, SubmissionApi::V2)
            && request
                .sealed_transaction_inputs
                .as_ref()
                .is_none_or(|inputs| inputs.ciphertext.is_empty())
        {
            return Err(SubmissionError::InvalidSealedInputs);
        }
        request
            // SAFETY: The handler checks the reference block and proof before forwarding. Decoding
            // does not authenticate the transaction against current chain state. The forwarding
            // path performs a nullifier and expiration check via `check_nullifiers_and_expiration`
            // before the transaction reaches the upstream sequencer.
            .decode_and_build_unchecked()
            .map_err(|err| SubmissionError::Decode { field: "submission", source: err })
    }

    #[instrument(name = "submit_proven_tx_operation")]
    pub(super) async fn handle_submit_proven_tx(
        &self,
        input: miden_node_proto::ProvenTransactionSubmission,
        metadata: &tonic::metadata::MetadataMap,
        api: SubmissionApi,
    ) -> Result<proto::blockchain::BlockNumber, SubmissionError> {
        let tx = input.transaction;
        validate_transaction_code(&tx)?;
        let is_authorized_network_tx = self.is_authorized_network_tx(metadata);
        let original_accept_header = metadata.get(http::header::ACCEPT.as_str()).cloned();

        trace!("Received transaction submission");

        miden_span_record!(
            transaction.id = tx.id(),
            account.id = tx.account_id(),
            transaction.expires_at = tx.expiration_block_num(),
            transaction.reference_block.number = tx.ref_block_num(),
            transaction.reference_block.commitment = tx.ref_block_commitment()
        );

        debug!("Submitting transaction");

        if let RpcBackend::Sequencer { account_admission, .. } = &self.backend {
            account_admission.check(tx.account_update()).await?;
        }

        // Verify the reference block is actually part of the chain.
        let reference_header = self
            .verify_reference_commitment(tx.ref_block_num(), tx.ref_block_commitment())
            .await?;
        let protocol_config = load_protocol_config(&self.state, &reference_header).await?;
        ensure_transaction_has_fee(
            &tx,
            protocol_config.fee_asset_id(),
            reference_header.fee_parameters(),
        )?;

        let rebuilt_tx = strip_transaction_decorators(&tx)?;
        let request = proto::submission::ProvenTransactionSubmission {
            transaction: Some((&rebuilt_tx).into()),
            sealed_transaction_inputs: Some(input.sealed_transaction_inputs),
        };

        // Block post-deployment network-account transactions from user RPC. First-deployment txs
        // are exempt because the protocol-level allowlist only kicks in once the account exists,
        // and network accounts must be public, so private-account txs are filtered out up front.
        //
        // Skip this check if the client is authorized to send network transactions (ntx-builder).
        if !is_authorized_network_tx {
            let candidate_id = (!tx.account_update().initial_state_commitment().is_empty()
                && tx.account_id().is_public())
            .then(|| tx.account_id());
            self.reject_if_any_network_accounts(candidate_id).await?;
        }

        let tx_id = tx.id();
        // The verifier checks deferred witnesses and their binding to the VM proof. Batch proving
        // settles the remaining precompile obligation.
        let _verification_outcome = spawn_blocking_in_current_span(move || {
            TransactionVerifier::new(MIN_PROOF_SECURITY_LEVEL).verify(&tx).map_err(|err| {
                SubmissionError::InvalidProof(format!(
                    "Invalid proof for transaction {}: {}",
                    tx_id,
                    err.as_report()
                ))
            })
        })
        .await
        .map_err(|source| SubmissionError::VerificationTask { kind: "transaction", source })??;

        ensure_not_expired(&self.state, rebuilt_tx.expiration_block_num())?;

        match &self.backend {
            RpcBackend::Sequencer { block_producer, validators, .. } => {
                let admitted = submit_tx_to_validators(
                    &self.state,
                    validators,
                    &request,
                    &self.encryption_key_cache,
                )
                .await?;
                block_producer
                    .submit_proven_tx(rebuilt_tx, admitted.to_commitment())
                    .await
                    .map(Into::into)
                    .map_err(SubmissionError::from)
            },
            RpcBackend::FullNode { pre_auth: Some(pre_auth), .. } => {
                // Pre-authenticated transactions: validate and authenticate locally, then submit
                // the authenticated transaction to the sequencer's pre-authenticated API.
                self.submit_authenticated_to_sequencer(
                    pre_auth.validators(),
                    pre_auth.sequencer().clone(),
                    request,
                    rebuilt_tx,
                    api,
                )
                .await
            },
            RpcBackend::FullNode { source_rpc, pre_auth: None } => {
                // Check nullifiers and expiration against the local store before forwarding so that
                // provably-invalid transactions are rejected at the edge rather than consuming
                // sequencer resources.
                check_nullifiers_and_expiration(&self.state, rebuilt_tx).await?;

                let mut forwarded_request = Request::new(request);
                if let Some(accept) = original_accept_header {
                    forwarded_request.metadata_mut().insert(http::header::ACCEPT.as_str(), accept);
                }
                if let SubmissionApi::V2 = api {
                    return source_rpc
                        .v2()
                        .submit_proven_tx(forwarded_request.map(|payload| {
                            proto::miden::node::v2::SubmitProvenTxRequest {
                                submission: Some(payload),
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
                    .submit_proven_tx(forwarded_request.map(|payload| {
                        proto::miden::node::v1::SubmitProvenTxRequest { submission: Some(payload) }
                    }))
                    .await
                    .map(|response| proto::blockchain::BlockNumber {
                        block_num: response.into_inner().block_num,
                    })
                    .map_err(SubmissionError::Forwarded)
            },
        }
    }

    /// Pre-authenticated transaction submission path for a single transaction.
    ///
    /// Requires a validator quorum to accept the transaction, authenticates it against the local
    /// (replica) store, then submits the authenticated transaction to the sequencer's
    /// pre-authenticated API.
    async fn submit_authenticated_to_sequencer(
        &self,
        validators: &ValidatorClients,
        mut sequencer: SequencerClient,
        request: proto::submission::ProvenTransactionSubmission,
        rebuilt_tx: ProvenTransaction,
        api: SubmissionApi,
    ) -> Result<proto::blockchain::BlockNumber, SubmissionError> {
        let tx_inputs = get_tx_inputs(&self.state, &rebuilt_tx).await?;

        let authenticated_tx = TransactionCandidate::new_unchecked(rebuilt_tx.into(), tx_inputs)
            .map_err(|err| MempoolSubmissionError::AuthenticationFailed(err.into()))?;

        let admitted =
            submit_tx_to_validators(&self.state, validators, &request, &self.encryption_key_cache)
                .await?;
        let validator_config_commitment = admitted.to_commitment().as_bytes().to_vec();

        let transaction = Some(authenticated_tx.into());
        let block_num = match api {
            SubmissionApi::V1 => {
                sequencer
                    .submit_authenticated_tx(
                        proto::miden::sequencer::v1::SubmitAuthenticatedTxRequest {
                            transaction,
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
                    .submit_authenticated_tx(
                        proto::miden::sequencer::v2::SubmitAuthenticatedTxRequest {
                            transaction,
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

// HELPERS
// ================================================================================================

/// Rejects a transaction or batch that has already expired at the store's committed tip.
///
/// Checking before validator forwarding preserves the public expiration error and its details.
pub(super) fn ensure_not_expired(
    state: &State,
    expiration_block_num: miden_protocol::block::BlockNumber,
) -> Result<(), MempoolSubmissionError> {
    let chain_tip = state.committed_tip();
    if expiration_block_num <= chain_tip {
        return Err(MempoolSubmissionError::Expired {
            expired_at: expiration_block_num,
            limit: chain_tip,
        });
    }
    Ok(())
}

/// Checks committed transaction inputs and expiration against one store snapshot.
async fn check_nullifiers_and_expiration(
    state: &State,
    tx: ProvenTransaction,
) -> Result<(), MempoolSubmissionError> {
    let inputs = get_tx_inputs(state, &tx).await?;
    let chain_tip = inputs.current_block_height;
    if tx.expiration_block_num() <= chain_tip {
        return Err(MempoolSubmissionError::Expired {
            expired_at: tx.expiration_block_num(),
            limit: chain_tip,
        });
    }

    TransactionCandidate::new_unchecked(tx.into(), inputs)
        .map_err(|err| MempoolSubmissionError::AuthenticationFailed(err.into()))?;
    Ok(())
}

/// Strips decorators from public output notes' scripts.
///
/// This removes MAST decorators from note scripts before forwarding to the block producer,
/// as decorators are not needed for transaction processing.
///
/// Note: `PublicOutputNote::new()` already calls `note.minify_script()` internally, so
/// reconstructing the public note through it handles decorator stripping automatically.
fn strip_output_note_decorators<'a>(
    notes: impl Iterator<Item = &'a OutputNote> + 'a,
) -> impl Iterator<Item = OutputNote> + 'a {
    notes.map(|note| match note {
        OutputNote::Public(public_note) => {
            // Reconstruct via PublicOutputNote::new which calls minify_script() internally.
            let rebuilt = PublicOutputNote::new(public_note.as_note().clone())
                .expect("rebuilding an already-valid public output note should not fail");
            OutputNote::Public(rebuilt)
        },
        OutputNote::Private(header) => OutputNote::Private(header.clone()),
    })
}

/// Removes output-note decorators while preserving the transaction commitments.
fn strip_transaction_decorators(
    tx: &ProvenTransaction,
) -> Result<ProvenTransaction, SubmissionError> {
    let account_update = TxAccountUpdate::new(
        tx.account_id(),
        tx.account_update().initial_state_commitment(),
        tx.account_update().final_state_commitment(),
        tx.account_update().account_patch_commitment(),
        tx.account_update().details().clone(),
    )
    .map_err(|e| SubmissionError::Invalid {
        field: "submission.transaction",
        message: e.to_string(),
    })?;

    let stripped_outputs = strip_output_note_decorators(tx.output_notes().iter());
    ProvenTransaction::new(
        account_update,
        tx.input_notes().iter().cloned(),
        stripped_outputs,
        tx.ref_block_num(),
        tx.ref_block_commitment(),
        tx.expiration_block_num(),
        tx.proof().clone(),
        tx.log_details().clone(),
        tx.code_patch().clone(),
    )
    .map_err(|e| SubmissionError::Invalid {
        field: "submission.transaction",
        message: e.to_string(),
    })
}
