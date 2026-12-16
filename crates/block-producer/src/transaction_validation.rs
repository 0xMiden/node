use std::time::Duration;

use anyhow::{Context, ensure};
use miden_node_proto::clients::ValidatorClient;
use miden_node_proto::domain::encryption::{
    TransactionInputsSealer,
    TrustedTransactionEncryptionState,
};
use miden_protocol::transaction::{ProvenTransaction, TransactionInputs};

/// Seals execution inputs and requires a validator quorum to accept the transaction.
///
/// Each submission attempt is bounded by `request_timeout`. The quorum is read after submission so
/// batch validation observes changes committed while validators were processing the transaction.
pub(crate) async fn validate_transaction(
    state: &miden_node_store::state::State,
    processor: &crate::Processor,
    validators: &[ValidatorClient],
    request_timeout: Duration,
    transaction: &ProvenTransaction,
    inputs: &TransactionInputs,
    trusted: TrustedTransactionEncryptionState<'_>,
) -> anyhow::Result<()> {
    ensure!(!validators.is_empty(), "transaction validation requires a validator");
    let processor_key = processor.encryption_key().await?;
    let (key, _) = futures::future::select_ok(
        validators
            .iter()
            .map(|validator| Box::pin(validator.endorse_key(processor_key.clone(), trusted))),
    )
    .await
    .context("failed to fetch the transaction encryption key")?;
    let sealed = TransactionInputsSealer::new(key).seal(transaction.id(), inputs)?;
    let request = processor
        .process(
            state,
            miden_node_proto::generated::submission::ProvenTransactionSubmission {
                transaction: Some(transaction.into()),
                sealed_transaction_inputs: Some(sealed),
            },
        )
        .await?;
    let responses = futures::future::join_all(
        validators
            .iter()
            .map(|validator| validator.store_private_record(&request, request_timeout)),
    )
    .await;
    let quorum = state.validator_quorum();
    let accepted = responses.into_iter().flatten().count();
    ensure!(
        accepted >= usize::from(quorum),
        "transaction validation requires {quorum} validator acknowledgements, received {accepted}"
    );
    Ok(())
}
