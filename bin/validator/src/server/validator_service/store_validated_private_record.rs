use std::sync::Arc;
use std::sync::atomic::Ordering;

use miden_node_db::DatabaseError;
use miden_node_private_record::SignedPrivateRecord;
use miden_node_proto::{DecodeMessageExt, generated as grpc};
use miden_node_tracing::spawn::spawn_blocking_in_current_span;
use miden_node_tracing::{Instrument, instrument, miden_span_record, warn};
use tonic::Status;

use super::{StatusResultExt, ValidatorService};
use crate::db::{InsertValidatedTransactionResult, ValidatedTransactionMetadata};

#[tonic::async_trait]
impl grpc::server::miden_validator_v1_validator_service::StoreValidatedPrivateRecord
    for ValidatorService
{
    type Input = grpc::miden::validator::v1::StoreValidatedPrivateRecordRequest;
    type Output = grpc::primitives::PublicKey;

    #[instrument(name = "store_validated_private_record")]
    async fn handle(
        &self,
        input: Self::Input,
        _metadata: &tonic::metadata::MetadataMap,
        _extensions: &tonic::codegen::http::Extensions,
    ) -> tonic::Result<Self::Output> {
        let permit = Arc::clone(&self.tx_validation_semaphore)
            .try_acquire_owned()
            .map_err(|_| Status::resource_exhausted("Private record admission at capacity"))?;
        let policy = self.private_records.clone();
        let genesis = self.private_record_chain_id;
        let (tx, private_record, permit) = spawn_blocking_in_current_span(move || {
            // SAFETY: A trusted processor must sign the canonical transaction, including the proof,
            // before this service can use any of its fields for admission.
            let tx = input
                .transaction
                .ok_or_else(|| Status::invalid_argument("missing transaction"))?
                .decode_and_build_unchecked()
                .map_err(miden_node_proto::errors::ConversionError::into_status)?;
            let signed: SignedPrivateRecord = input
                .result
                .ok_or_else(|| Status::invalid_argument("missing processor result"))?
                .try_into()
                .or_invalid_argument("Invalid processor result")?;
            let record = signed
                .verify(&tx, &policy.processors, genesis, &policy.sealer)
                // Keep persistence decoder details out of the RPC response.
                .map_err(|err| {
                    Status::invalid_argument(format!("Invalid private processor result: {err}"))
                })?;
            Ok::<_, Status>((tx, record, permit))
        })
        .await
        .or_internal("Record verification task failed")??;
        let tx_id = tx.id();
        miden_span_record!(transaction.id = tx_id);
        let tx_metadata = ValidatedTransactionMetadata::from(&tx);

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
                let outcome = db
                    .insert_validated_transaction(private_record, tx_metadata)
                    .await
                    .inspect_err(|error| {
                        warn!(
                            error,
                            "Failed to persist validated transaction",
                            transaction.id = tx_id
                        );
                    });
                if let Ok(InsertValidatedTransactionResult::Stored { inserted_count }) = outcome {
                    validated_count.fetch_add(inserted_count as u64, Ordering::Relaxed);
                }
                outcome
            }
            .in_current_span(),
        );
        let outcome = commit_task
            .await
            .map_err(|err| Status::internal(format!("transaction commit task failed: {err}")))?;
        if let Err(DatabaseError::ConversionSqlToRust { .. }) = &outcome {
            return Err(Status::data_loss("The validator could not read stored transaction data"));
        }
        if let Err(DatabaseError::Rusqlite(error)) = &outcome
            && error.sqlite_error_code() == Some(rusqlite::ErrorCode::DiskFull)
        {
            return Err(Status::resource_exhausted("Private record storage is full"));
        }
        admission_status(outcome.or_internal("Failed to insert transaction")?)?;
        Ok((&self.signer.public_key()).into())
    }

    fn decode(request: Self::Input) -> tonic::Result<Self::Input> {
        Ok(request)
    }

    fn encode(
        key: Self::Output,
    ) -> tonic::Result<grpc::miden::validator::v1::StoreValidatedPrivateRecordResponse> {
        Ok(grpc::miden::validator::v1::StoreValidatedPrivateRecordResponse {
            validator_public_key: Some(key),
        })
    }
}

pub(super) fn admission_status(outcome: InsertValidatedTransactionResult) -> tonic::Result<()> {
    match outcome {
        InsertValidatedTransactionResult::Stored { .. } => Ok(()),
        InsertValidatedTransactionResult::FutureReferenceBlock => {
            Err(Status::unavailable("Unknown reference block"))
        },
        InsertValidatedTransactionResult::UnknownReferenceBlock => {
            Err(Status::invalid_argument("Unknown reference block"))
        },
        InsertValidatedTransactionResult::StaleReferenceBlock => {
            Err(Status::invalid_argument("Reference block commitment mismatch"))
        },
        InsertValidatedTransactionResult::Expired => {
            Err(Status::invalid_argument("Transaction has expired"))
        },
    }
}
