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
    type Output = grpc::miden::validator::v1::StoreValidatedPrivateRecordResponse;

    #[instrument(name = "store_validated_private_record")]
    async fn handle(
        &self,
        input: Self::Input,
        _metadata: &tonic::metadata::MetadataMap,
        _extensions: &tonic::codegen::http::Extensions,
    ) -> tonic::Result<Self::Output> {
        let Input { tx, signed, commitment } = input;
        let tx_id = tx.id();
        miden_span_record!(transaction.id = tx_id);
        let permit = Arc::clone(&self.tx_validation_semaphore)
            .acquire_owned()
            .instrument(info_span!("acquire_validation_permit"))
            .await
            .or_internal("validation semaphore closed")?;
        let policy = self.private_records.clone();
        let genesis = self.private_record_chain_id;
        let (tx, private_record, permit) = spawn_blocking_in_current_span(move || {
            let record = signed
                .verify(&tx, &policy.processors, genesis, policy.epoch, policy.setup_context_id)
                .or_invalid_argument("Invalid private processor result")?;
            Ok::<_, Status>((tx, record, permit))
        })
        .await
        .or_internal("Record verification task failed")??;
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
        admission_status(outcome)?;
        let signature = self.signer.sign_commitment(commitment).await.map_err(|error| {
            warn!(error, "Failed to sign storage acknowledgement");
            Status::unavailable("Failed to sign storage acknowledgement")
        })?;
        Ok(Self::Output {
            validator_public_key: Some((&self.signer.public_key()).into()),
            signature: Some((&signature).into()),
        })
    }

    fn decode(
        request: grpc::miden::validator::v1::StoreValidatedPrivateRecordRequest,
    ) -> tonic::Result<Self::Input> {
        // SAFETY: A trusted processor must sign the canonical transaction, including the proof,
        // before this service can use any of its fields for admission.
        let commitment = request.storage_commitment();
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
        Ok(Input { tx, signed, commitment })
    }

    fn encode(output: Self::Output) -> tonic::Result<Self::Output> {
        Ok(output)
    }
}

pub struct Input {
    tx: ProvenTransaction,
    signed: SignedPrivateRecord,
    commitment: miden_protocol::Word,
}

pub(super) fn admission_status(outcome: InsertValidatedTransactionResult) -> tonic::Result<()> {
    match outcome {
        InsertValidatedTransactionResult::Stored { .. } => Ok(()),
        InsertValidatedTransactionResult::Conflict => Err(Status::already_exists(
            "Conflicting private record for validated transaction metadata",
        )),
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
