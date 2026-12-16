use std::sync::Arc;
use std::sync::atomic::Ordering;

use miden_node_private_record::SignedPrivateRecord;
use miden_node_proto::{DecodeExecution, DecodeMessageExt, generated as grpc};
use miden_node_tracing::spawn::spawn_blocking_in_current_span;
use miden_node_tracing::{Instrument, info_span, instrument, miden_span_record, warn};
use miden_protocol::transaction::ProvenTransaction;
use tonic::Status;

use super::{StatusResultExt, ValidatorService};
use crate::db::{InsertValidatedTransactionResult, ValidatedTransactionMetadata};

#[tonic::async_trait]
impl grpc::server::miden_validator_v1_validator_service::StoreValidatedPrivateRecord
    for ValidatorService
{
    const DECODE_EXECUTION: DecodeExecution = DecodeExecution::Blocking;

    type Input = Input;
    type Output = ();

    #[instrument(name = "store_validated_private_record")]
    async fn handle(
        &self,
        input: Self::Input,
        _metadata: &tonic::metadata::MetadataMap,
        _extensions: &tonic::codegen::http::Extensions,
    ) -> tonic::Result<Self::Output> {
        let Input { tx, signed } = input;
        let tx_id = tx.id();
        miden_span_record!(transaction.id = tx_id);
        let permit = Arc::clone(&self.tx_validation_semaphore)
            .acquire_owned()
            .instrument(info_span!("acquire_validation_permit"))
            .await
            .or_internal("validation semaphore closed")?;
        let policy = self.private_records.clone();
        let genesis = self.private_record_chain_id;
        let (tx, private_record, hash, permit) = spawn_blocking_in_current_span(move || {
            let record = signed
                .verify(&tx, &policy.processors, genesis, policy.epoch, policy.setup_context_id)
                .or_invalid_argument("Invalid private processor result")?;
            Ok::<_, Status>((tx, record, miden_protocol::Hasher::hash(&signed.record), permit))
        })
        .await
        .or_internal("Record verification task failed")??;
        let tx_metadata = ValidatedTransactionMetadata::from(&tx);
        let existing = self
            .db
            .read("existing_record", move |db| db.existing_record(tx_id, tx_metadata, hash))
            .await
            .or_internal("Failed to query transaction")?;
        if let Some(previous) = existing {
            return admission_status(previous);
        }
        self.authenticate_transaction_chain_state(&tx).await?;

        // Keep the validation permit until the write and status update finish, even if the
        // submitting RPC is cancelled while waiting for SQLite.
        let db = self.db.clone();
        let validated_count = Arc::clone(&self.validated_transactions_count);
        #[cfg(test)]
        let tx_commit_started = Arc::clone(&self.tx_commit_started);
        let commit_task = tokio::spawn(
            async move {
                let _permit = permit;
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
                if let InsertValidatedTransactionResult::Stored { inserted_count } = outcome {
                    validated_count.fetch_add(inserted_count as u64, Ordering::Relaxed);
                }
                Ok(outcome)
            }
            .in_current_span(),
        );
        let outcome = commit_task
            .await
            .map_err(|err| Status::internal(format!("transaction commit task failed: {err}")))?
            .or_internal("Failed to insert transaction")?;
        admission_status(outcome)
    }

    fn decode(
        request: grpc::miden::validator::v1::StoreValidatedPrivateRecordRequest,
    ) -> tonic::Result<Self::Input> {
        // SAFETY: A trusted processor must sign the canonical transaction, including the proof,
        // before this service can use any of its fields for admission.
        let tx = request
            .transaction
            .ok_or_else(|| Status::invalid_argument("missing transaction"))?
            .decode_and_build_unchecked()
            .map_err(miden_node_proto::errors::ConversionError::into_status)?;
        let signed = request
            .result
            .ok_or_else(|| Status::invalid_argument("missing processor result"))?
            .try_into()
            .or_invalid_argument("Invalid processor result")?;
        Ok(Input { tx, signed })
    }

    fn encode(
        (): Self::Output,
    ) -> tonic::Result<grpc::miden::validator::v1::StoreValidatedPrivateRecordResponse> {
        Ok(grpc::miden::validator::v1::StoreValidatedPrivateRecordResponse {})
    }
}

pub struct Input {
    tx: ProvenTransaction,
    signed: SignedPrivateRecord,
}

impl ValidatorService {
    /// Authenticates the reference block and expiration against one chain-state snapshot.
    #[instrument(fields(transaction.reference_block.number = tx.ref_block_num()))]
    pub(super) async fn authenticate_transaction_chain_state(
        &self,
        tx: &ProvenTransaction,
    ) -> tonic::Result<()> {
        let ref_block_num = tx.ref_block_num();
        let (header, chain) = self
            .db
            .read("authenticate_transaction_chain_state", move |db| {
                Ok::<_, miden_node_db::DatabaseError>((
                    db.select_block_header(ref_block_num)?,
                    db.select_chain_state()?,
                ))
            })
            .await
            .or_internal("Failed to load transaction chain state")?;
        let chain = chain.ok_or_else(|| Status::internal("Validator has no chain tip"))?;
        let latest = chain.pending.as_ref().unwrap_or(&chain.tip);
        miden_span_record!(tip.number = latest.block_num());
        let Some(header) = header else {
            if ref_block_num > latest.block_num() {
                return Err(Status::unavailable("Unknown reference block"));
            }
            return Err(Status::invalid_argument("Unknown reference block"));
        };
        if header.commitment() != tx.ref_block_commitment() {
            return Err(Status::invalid_argument("Reference block commitment mismatch"));
        }
        // A pending child can be replaced, so only the confirmed tip determines expiration.
        if tx.expiration_block_num() <= chain.tip.block_num() {
            return Err(Status::invalid_argument("Transaction has expired"));
        }
        Ok(())
    }
}

fn admission_status(outcome: InsertValidatedTransactionResult) -> tonic::Result<()> {
    match outcome {
        InsertValidatedTransactionResult::Stored { .. } => Ok(()),
        InsertValidatedTransactionResult::Conflict => Err(Status::already_exists(
            "Conflicting private record for validated transaction metadata",
        )),
        InsertValidatedTransactionResult::StaleReferenceBlock => {
            Err(Status::invalid_argument("Reference block commitment mismatch"))
        },
        InsertValidatedTransactionResult::Expired => {
            Err(Status::invalid_argument("Transaction has expired"))
        },
    }
}
