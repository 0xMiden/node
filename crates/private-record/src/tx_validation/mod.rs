use std::sync::Arc;

mod data_store;

#[cfg(test)]
mod tests;

pub use data_store::TransactionInputsDataStore;
use miden_node_code_registry::CodeRegistry;
use miden_node_tracing::spawn::{spawn_blocking_in_current_span, spawn_blocking_in_span};
use miden_node_tracing::{Instrument, info_span, instrument};
use miden_protocol::block::BlockNumber;
use miden_protocol::errors::TransactionVerifierError;
use miden_protocol::transaction::{
    ProvenTransaction,
    TransactionArgs,
    TransactionEffects,
    TransactionHeader,
    TransactionInputs,
    TransactionVerifier,
};
use miden_protocol::{MIN_PROOF_SECURITY_LEVEL, MastForest, Word};
use miden_tx::auth::UnreachableAuth;
use miden_tx::{TransactionExecutor, TransactionExecutorError};

// TRANSACTION VALIDATION ERROR
// ================================================================================================

/// Display messages go to submitters. Keep input values and nested errors out of them.
#[derive(thiserror::Error, Debug)]
pub enum TransactionValidationError {
    #[error("reference block number mismatch")]
    ReferenceBlockNumberMismatch { proven: BlockNumber, inputs: BlockNumber },
    #[error("reference block commitment mismatch")]
    ReferenceBlockCommitmentMismatch { proven: Word, inputs: Word },
    #[error("expiration block mismatch")]
    ExpirationBlockMismatch {
        proven: BlockNumber,
        executed: BlockNumber,
    },
    #[error("account code upgrades are not supported")]
    CodeUpgradeUnsupported,
    #[error("transaction could not be re-executed")]
    ExecutionError(#[from] TransactionExecutorError),
    #[error("re-executed transaction did not match the provided proven transaction")]
    Mismatch {
        proven_tx_header: Box<TransactionHeader>,
        executed_tx_header: Box<TransactionHeader>,
    },
    #[error("transaction proof verification failed")]
    ProofVerificationFailed(#[from] TransactionVerifierError),
}

// TRANSACTION VALIDATION
// ================================================================================================

impl TransactionValidationError {
    /// A missing VM procedure may be recoverable through a global code refresh.
    pub fn needs_code_sync(&self) -> bool {
        matches!(self, Self::ExecutionError(TransactionExecutorError::TransactionProgramExecutionFailed(error))
            if matches!(error.kind(),miden_processor::ProcessorError::ProcedureNotFound { .. }))
    }
}

/// A proven transaction paired with the effects of its successful replay.
pub struct ValidatedTransaction {
    transaction: ProvenTransaction,
    effects: TransactionEffects,
}

impl std::fmt::Debug for ValidatedTransaction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ValidatedTransaction")
            .field("id", &self.transaction.id())
            .finish_non_exhaustive()
    }
}

impl ValidatedTransaction {
    pub(crate) fn transaction(&self) -> &ProvenTransaction {
        &self.transaction
    }

    pub fn effects(&self) -> &TransactionEffects {
        &self.effects
    }
}

/// Validates a transaction using published code by verifying its proof and binding its re-execution
/// and inputs to every public commitment, including the reference block and expiration.
///
/// Callers must authenticate the proven transaction's reference block and expiration against chain
/// state. Returns the effects of the re-executed transaction. The effects hold the account state
/// commitments, the account patch, the input and output notes, the reference block and the
/// expiration block.
#[instrument(fields(transaction.id = proven_tx.id()))]
pub async fn validate_transaction(
    proven_tx: ProvenTransaction,
    tx_inputs: TransactionInputs,
    confirmed: Arc<CodeRegistry>,
    pending: Option<Arc<MastForest>>,
) -> Result<ValidatedTransaction, TransactionValidationError> {
    if tx_inputs.block_header().block_num() != proven_tx.ref_block_num() {
        return Err(TransactionValidationError::ReferenceBlockNumberMismatch {
            proven: proven_tx.ref_block_num(),
            inputs: tx_inputs.block_header().block_num(),
        });
    }
    if tx_inputs.block_header().commitment() != proven_tx.ref_block_commitment() {
        return Err(TransactionValidationError::ReferenceBlockCommitmentMismatch {
            proven: proven_tx.ref_block_commitment(),
            inputs: tx_inputs.block_header().commitment(),
        });
    }

    // Verify the proof on a blocking thread. The verifier also checks deferred witnesses. Batch
    // proving settles the remaining precompile obligation.
    let proven_tx_clone = proven_tx.clone();
    let _verification_outcome = spawn_blocking_in_span(
        move || TransactionVerifier::new(MIN_PROOF_SECURITY_LEVEL).verify(&proven_tx_clone),
        info_span!("verify"),
    )
    .await
    .unwrap_or_else(|e| std::panic::resume_unwind(e.into_panic()))?;

    // Create a DataStore from the transaction inputs.
    let data_store = TransactionInputsDataStore::new(
        tx_inputs.clone(),
        confirmed,
        pending,
        proven_tx.code_patch().clone(),
    );

    // VM execution may not yield; run it on a dedicated blocking thread.
    let tx_args = replay_args(&tx_inputs);
    let (account, block_header, _, input_notes, _) = tx_inputs.into_parts();
    let execute_span = info_span!("execute").or_current();
    let executed_tx = spawn_blocking_in_current_span(move || {
        let executor: TransactionExecutor<'_, '_, _, UnreachableAuth> =
            TransactionExecutor::new(&data_store);
        tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("failed to build tokio runtime")
            .block_on(
                executor
                    .execute_transaction(
                        account.id(),
                        block_header.block_num(),
                        input_notes,
                        tx_args,
                    )
                    .instrument(execute_span),
            )
    })
    .await
    .unwrap_or_else(|e| std::panic::resume_unwind(e.into_panic()))?;

    // Upgrades can introduce procedures that the protocol does not publish to the registry. Check
    // the replayed patch so the same rule applies to private accounts.
    if !executed_tx.initial_account().is_new() && !executed_tx.account_patch().code().is_empty() {
        return Err(TransactionValidationError::CodeUpgradeUnsupported);
    }

    // Validate that the executed transaction matches the submitted transaction.
    if executed_tx.expiration_block_num() != proven_tx.expiration_block_num() {
        return Err(TransactionValidationError::ExpirationBlockMismatch {
            proven: proven_tx.expiration_block_num(),
            executed: executed_tx.expiration_block_num(),
        });
    }
    let executed_tx_header: TransactionHeader = (&executed_tx).into();
    let proven_tx_header: TransactionHeader = (&proven_tx).into();
    if executed_tx_header == proven_tx_header {
        Ok(ValidatedTransaction {
            transaction: proven_tx,
            effects: TransactionEffects::from(executed_tx),
        })
    } else {
        Err(TransactionValidationError::Mismatch {
            proven_tx_header: proven_tx_header.into(),
            executed_tx_header: executed_tx_header.into(),
        })
    }
}

fn replay_args(inputs: &TransactionInputs) -> TransactionArgs {
    let mut args = inputs.tx_args().clone();
    for signature in inputs.signatures() {
        args.add_signature(signature.clone());
    }
    args
}
