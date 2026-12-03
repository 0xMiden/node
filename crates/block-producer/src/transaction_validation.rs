use std::time::Duration;

use anyhow::{Context, ensure};
use miden_node_proto::clients::ValidatorClient;
use miden_node_proto::domain::encryption::{
    TransactionInputsSealer,
    TrustedTransactionEncryptionState,
};
use miden_protocol::transaction::{ProvenTransaction, TransactionInputs};
use miden_protocol::utils::serde::Serializable;

/// Seals execution inputs and requires a validator quorum to accept the transaction.
///
/// Each submission attempt is bounded by `request_timeout`. The quorum is read after submission so
/// batch validation observes changes committed while validators were processing the transaction.
pub(crate) async fn validate_transaction(
    validators: &[ValidatorClient],
    request_timeout: Duration,
    transaction: &ProvenTransaction,
    inputs: &TransactionInputs,
    trusted: TrustedTransactionEncryptionState<'_>,
    quorum: impl FnOnce() -> u16,
) -> anyhow::Result<()> {
    ensure!(!validators.is_empty(), "transaction validation requires a validator");
    let (key, _) = futures::future::select_ok(
        validators
            .iter()
            .map(|validator| Box::pin(validator.transaction_encryption_key(trusted))),
    )
    .await
    .context("failed to fetch the transaction encryption key")?;
    let sealed = TransactionInputsSealer::new(key).seal(transaction.id(), &inputs.to_bytes())?;
    let responses = futures::future::join_all(
        validators
            .iter()
            .map(|validator| validator.submit_transaction(transaction, &sealed, request_timeout)),
    )
    .await;
    let quorum = quorum();
    let accepted = responses.into_iter().flatten().count();
    ensure!(
        accepted >= usize::from(quorum),
        "transaction validation requires {quorum} validator acknowledgements, received {accepted}"
    );
    Ok(())
}
