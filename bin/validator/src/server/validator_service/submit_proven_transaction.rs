use std::sync::Arc;
use std::sync::atomic::Ordering;

use miden_node_proto::domain::encryption::transaction_inputs_associated_data;
use miden_node_proto::prost::Message;
use miden_node_proto::{DecodeExecution, DecodeMessageExt, generated as grpc};
use miden_node_tracing::spawn::spawn_blocking_in_current_span;
use miden_node_tracing::{Instrument, info_span, instrument, miden_span_record, warn};
use miden_protocol::transaction::{ProvenTransaction, TransactionId, TransactionInputs};
use rand_core_06::OsRng;
use tonic::Status;

use super::index::CommitmentLookup;
use super::{StatusResultExt, ValidatorService};
use crate::db::{InsertValidatedTransactionResult, ValidatedTransactionMetadata};
use crate::tx_validation::validate_transaction;
use crate::{PrivateRecordContext, PrivateRecordId};

#[tonic::async_trait]
impl grpc::server::miden_validator_v1_validator_service::SubmitProvenTransaction
    for ValidatorService
{
    const DECODE_EXECUTION: DecodeExecution = DecodeExecution::Blocking;

    type Input = Input;
    type Output = ();

    #[instrument(name = "submit_proven_transaction")]
    async fn handle(
        &self,
        input: Self::Input,
        _metadata: &tonic::metadata::MetadataMap,
        _extensions: &tonic::codegen::http::Extensions,
    ) -> tonic::Result<Self::Output> {
        let Input { tx, sealed } = input;
        let tx_id = tx.id();
        miden_span_record!(transaction.id = tx_id);

        // Checked ahead of the unseal purely to turn what would otherwise be an indistinguishable
        // authentication failure into an actionable one. The key identifier is public metadata, so
        // there is nothing to leak by comparing it. Deliberately does not echo this validator's own
        // key id: the RPC relays this status verbatim to the submitting client.
        if sealed.key_id != self.encryption_key_info.key_id {
            return Err(Status::failed_precondition(
                "Transaction inputs were sealed against an unknown encryption key: re-fetch the \
                 key with GetTransactionEncryptionKey and seal the inputs again",
            ));
        }

        let tx_metadata = ValidatedTransactionMetadata {
            account_id: tx.account_id(),
            ref_block_num: tx.ref_block_num(),
            ref_block_commitment: tx.ref_block_commitment(),
            expiration_block_num: tx.expiration_block_num(),
        };

        // Short-circuit retries whose validation metadata is already covered by a stored variant.
        // Re-submissions with a new reference block or higher expiration (same TransactionId) fall
        // through to revalidation so the new variant is recorded.
        if self
            .index
            .get_tx_metadata(&tx_id)
            .is_some_and(|variants| has_covering_metadata(&variants, tx_metadata))
        {
            return Ok(());
        }
        let existing = self
            .db
            .load_validated_transactions(vec![tx_id])
            .await
            .or_internal("Failed to query transaction")?;
        if existing
            .get(&tx_id)
            .is_some_and(|variants| has_covering_metadata(variants, tx_metadata))
        {
            return Ok(());
        }

        self.authenticate_transaction_chain_state(&tx).await?;
        let inputs = self.unseal_transaction_inputs(&sealed, tx_id).await?;

        // Bound concurrent validations; see `tx_validation_semaphore`. Acquired after the
        // already-validated short-circuit so duplicate submissions never wait.
        let _permit = self
            .tx_validation_semaphore
            .acquire()
            .instrument(info_span!("acquire_validation_permit"))
            .await
            .or_internal("validation semaphore closed")?;

        // Validate the transaction.
        let effects = validate_transaction(tx, inputs)
            .await
            .or_invalid_argument("Invalid transaction")?;

        // Encode the transaction effects in their canonical Protobuf form. The effects are the
        // forensic record of what the transaction did. They exclude the account, blockchain and
        // witness data that execution requires, which keeps the record small.
        let private_record_payload =
            grpc::transaction::TransactionEffects::from(&effects).encode_to_vec();

        // Encrypt the effects under a fresh content key. Sealing runs secp256k1 group operations,
        // so it goes to a blocking thread rather than stalling an async worker.
        let record_id = PrivateRecordId::new(tx_id, &self.signer.public_key());
        let context = PrivateRecordContext::new(
            self.private_record_chain_id,
            self.private_record_sealer.key_epoch(),
            tx_id,
        );
        let sealer = self.private_record_sealer.clone();
        let private_record = spawn_blocking_in_current_span(move || {
            sealer.seal(&mut OsRng, record_id, context, &private_record_payload)
        })
        .await
        .unwrap_or_else(|e| std::panic::resume_unwind(e.into_panic()))
        .or_internal("Failed to protect transaction effects")?;

        // Acquire `tx_commit_lock` before spawning so waiting submissions stay cancellable and
        // bounded by `tx_validation_semaphore`. Once acquired, invalidate any stale cached entry
        // before writing so concurrent readers fall back to SQLite while reconciliation commits,
        // then publish the authoritative variants before releasing the guard.
        #[cfg(test)]
        self.tx_commit_waiting.notify_waiters();
        let commit_guard = Arc::clone(&self.tx_commit_lock).lock_owned().await;
        let db = self.db.clone();
        let index = Arc::clone(&self.index);
        let validated_count = Arc::clone(&self.validated_transactions_count);
        #[cfg(test)]
        let tx_commit_started = Arc::clone(&self.tx_commit_started);
        let commit_task = tokio::spawn(
            async move {
                let _guard = commit_guard;
                index.remove_tx_metadata(&tx_id);
                #[cfg(test)]
                tx_commit_started.notify_waiters();
                let outcome =
                    match db.insert_validated_transaction(private_record, tx_metadata).await {
                        Ok(result) => result,
                        Err(error) => {
                            warn!(
                                error,
                                "Failed to persist validated transaction",
                                transaction.id = tx_id
                            );
                            return Err(error);
                        },
                    };
                if let InsertValidatedTransactionResult::Stored { inserted_count, variants } =
                    &outcome
                {
                    index.insert_tx_metadata(tx_id, variants.clone());
                    validated_count.fetch_add(*inserted_count as u64, Ordering::Relaxed);
                }
                Ok(outcome)
            }
            .in_current_span(),
        );
        let outcome = commit_task
            .await
            .map_err(|err| Status::internal(format!("transaction commit task failed: {err}")))?
            .or_internal("Failed to insert transaction")?;
        match outcome {
            InsertValidatedTransactionResult::Stored { .. } => Ok(()),
            InsertValidatedTransactionResult::StaleReferenceBlock => {
                Err(Status::invalid_argument("Reference block commitment mismatch"))
            },
            InsertValidatedTransactionResult::Expired => {
                Err(Status::invalid_argument("Transaction has expired"))
            },
        }
    }

    fn decode(
        request: grpc::miden::validator::v1::SubmitProvenTransactionRequest,
    ) -> tonic::Result<Self::Input> {
        let request = request
            .submission
            .ok_or_else(|| Status::invalid_argument("missing submission"))?;
        let submission = request
            // SAFETY: New transaction IDs pass proof verification and re-execution before storage.
            // Previously validated IDs use the handler's duplicate-submission shortcut. The handler
            // authenticates the reference block and expiration against chain state;
            // `validate_transaction` binds the inputs to those values.
            .decode_and_build_unchecked()
            .map_err(miden_node_proto::errors::ConversionError::into_status)?;
        let tx = submission.transaction;
        let sealed = submission.sealed_transaction_inputs;
        if sealed.ciphertext.is_empty() {
            return Err(Status::invalid_argument("Empty sealed transaction inputs ciphertext"));
        }

        Ok(Self::Input { tx, sealed })
    }

    fn encode(
        (): Self::Output,
    ) -> tonic::Result<grpc::miden::validator::v1::SubmitProvenTransactionResponse> {
        Ok(grpc::miden::validator::v1::SubmitProvenTransactionResponse {})
    }
}

pub struct Input {
    tx: ProvenTransaction,
    sealed: grpc::submission::SealedTransactionInputs,
}

/// Returns whether any stored metadata variant already covers `target` (same account and reference
/// block, with an equal or greater expiration height).
fn has_covering_metadata(
    variants: &[ValidatedTransactionMetadata],
    target: ValidatedTransactionMetadata,
) -> bool {
    variants.iter().any(|stored| {
        stored.account_id == target.account_id
            && stored.ref_block_num == target.ref_block_num
            && stored.ref_block_commitment == target.ref_block_commitment
            && stored.expiration_block_num >= target.expiration_block_num
    })
}

impl ValidatorService {
    /// Authenticates the reference block and expiration against one chain-state snapshot.
    async fn authenticate_transaction_chain_state(
        &self,
        tx: &ProvenTransaction,
    ) -> tonic::Result<()> {
        let ref_block_num = tx.ref_block_num();
        let chain = self.index.chain_state();
        let latest = chain.pending.as_ref().unwrap_or(&chain.tip);
        let commitment = match self.index.lookup_commitment(ref_block_num, latest.block_num()) {
            CommitmentLookup::AboveMax => {
                return Err(Status::unavailable("Unknown reference block"));
            },
            CommitmentLookup::Found(commitment) => commitment,
            CommitmentLookup::ColdMiss => {
                let header = self
                    .db
                    .load_block_header(ref_block_num)
                    .await
                    .or_internal("Failed to load transaction chain state")?;
                let Some(header) = header else {
                    return Err(Status::invalid_argument("Unknown reference block"));
                };
                header.commitment()
            },
        };
        if commitment != tx.ref_block_commitment() {
            return Err(Status::invalid_argument("Reference block commitment mismatch"));
        }
        // A pending child can be replaced, so only the confirmed tip determines expiration.
        if tx.expiration_block_num() <= chain.tip.block_num() {
            return Err(Status::invalid_argument("Transaction has expired"));
        }
        Ok(())
    }

    /// Unseals transaction inputs submitted for `tx_id`.
    async fn unseal_transaction_inputs(
        &self,
        sealed: &grpc::submission::SealedTransactionInputs,
        tx_id: TransactionId,
    ) -> tonic::Result<TransactionInputs> {
        let associated_data = transaction_inputs_associated_data(
            self.encryption_key_info.scheme.as_u32(),
            &self.encryption_key_info.key_id,
            self.genesis_commitment,
            tx_id,
        );
        let plaintext = self
            .decrypter
            .decrypt_transaction_inputs(&sealed.ciphertext, &associated_data)
            .await
            .map_err(|err| {
                // The underlying scheme collapses a wrong key, tampered ciphertext, mismatched
                // associated data and corrupt framing into one error, so this cannot be any more
                // specific than "it did not authenticate". `{:#}` renders the anyhow context chain,
                // which `ErrorReport` cannot because it is not a `std::error::Error`.
                Status::invalid_argument(format!(
                    "Failed to unseal the transaction inputs: {err:#}"
                ))
            })?;

        grpc::transaction::TransactionInputs::decode(plaintext.as_slice())
            .map_err(|err| Status::invalid_argument(format!("Invalid transaction inputs: {err}")))?
            // SAFETY: This checks input consistency and note inclusion against the supplied
            // headers. New transaction IDs pass proof verification and re-execution before storage.
            // Previously validated IDs use the handler's duplicate-submission shortcut. The handler
            // authenticates the reference block and expiration against chain state;
            // `validate_transaction` binds the inputs to those values.
            .decode_and_build_unchecked()
            .or_invalid_argument("Invalid transaction inputs")
    }
}
