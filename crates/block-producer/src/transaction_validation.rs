use std::time::Duration;

use anyhow::{Context, ensure};
use miden_node_proto::clients::ValidatorClient;
use miden_node_proto::domain::encryption::{
    TransactionInputsSealer,
    TrustedTransactionEncryptionState,
};
use miden_node_proto::generated::miden::validator::v1::StoreValidatedPrivateRecordRequest;
use miden_node_tracing::{debug, warn};
use miden_protocol::block::ValidatorConfig;
use miden_protocol::transaction::{ProvenTransaction, TransactionInputs};
use tonic::Status;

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
    store_records(validators, &[request], request_timeout, || state.validator_config()).await?;
    Ok(())
}

/// Require the same validators to acknowledge every record. Read the quorum after all replies
/// because the chain can change while replay or a validator request is outstanding.
pub async fn store_records(
    validators: &[ValidatorClient],
    records: &[StoreValidatedPrivateRecordRequest],
    request_timeout: Duration,
    config: impl FnOnce() -> ValidatorConfig,
) -> tonic::Result<()> {
    let responses = futures::future::join_all(validators.iter().map(|validator| async move {
        let mut identity = None;
        for record in records {
            let key = validator.store_private_record(record, request_timeout).await?;
            if identity.replace(key.clone()).is_some_and(|previous| previous != key) {
                return Err(Status::unavailable("validator identity changed during the batch"));
            }
        }
        identity.ok_or_else(|| Status::invalid_argument("empty transaction batch"))
    }))
    .await;

    let config = config();
    let mut accepted = Vec::new();
    let responses = responses
        .into_iter()
        .zip(validators)
        .filter_map(|(response, validator)| {
            let endpoint = validator.endpoint();
            match response {
                Ok(key) if !config.keys().contains(&key) || accepted.contains(&key) => {
                    let reason = if accepted.contains(&key) {
                        "duplicate"
                    } else {
                        "not in validator set"
                    };
                    warn!(
                        "Ignoring acknowledgement from validator {key}",
                        dependency.endpoint = endpoint,
                        reason = reason
                    );
                    None
                },
                Ok(key) => {
                    debug!("Validator {key} accepted submission", dependency.endpoint = endpoint);
                    accepted.push(key);
                    Some(Ok(()))
                },
                Err(error) => {
                    warn!(
                        error,
                        "Validator did not accept submission",
                        dependency.name = "validator",
                        dependency.endpoint = endpoint
                    );
                    Some(Err(error))
                },
            }
        })
        .collect::<Vec<_>>();
    check_validator_responses(config.quorum(), &responses)
}

/// Prevent repeated calls to one endpoint from appearing to be independent validators.
pub fn check_validator_endpoints(validators: &[ValidatorClient]) -> anyhow::Result<()> {
    let mut endpoints = std::collections::HashSet::new();
    for validator in validators {
        ensure!(
            endpoints.insert(validator.endpoint()),
            "duplicate validator endpoint {}",
            validator.endpoint()
        );
    }
    Ok(())
}

/// Checks whether a quorum accepted the submission.
///
/// Input and precondition errors are preserved when their rejections prevent quorum even if
/// every other validator recovers. Otherwise, a missing quorum is reported as unavailable.
fn check_validator_responses(quorum: u16, responses: &[tonic::Result<()>]) -> tonic::Result<()> {
    let accepted = responses.iter().flatten().count();
    if accepted >= usize::from(quorum) {
        return Ok(());
    }
    warn!(
        "Transaction validation requires {quorum} validator acknowledgements, received {accepted}"
    );
    let rejections: Vec<_> = responses
        .iter()
        .filter_map(|response| response.as_ref().err())
        .filter(|error| {
            matches!(
                error.code(),
                tonic::Code::InvalidArgument
                    | tonic::Code::FailedPrecondition
                    | tonic::Code::AlreadyExists
            )
        })
        .collect();
    if !rejections.is_empty() && responses.len() - rejections.len() < usize::from(quorum) {
        return Err(rejections[0].clone());
    }
    Err(Status::unavailable(format!(
        "transaction validation requires {quorum} validator acknowledgements, received {accepted}"
    )))
}

#[test]
fn permanent_conflicts_only_win_when_quorum_is_impossible() {
    use tonic::Code;
    let conflict = || Err(Status::already_exists("conflicting record"));
    let timeout = || Err(Status::unavailable("timed out"));
    check_validator_responses(2, &[Ok(()), conflict(), Ok(())]).unwrap();
    let error = check_validator_responses(2, &[Ok(()), conflict(), timeout()]).unwrap_err();
    assert_eq!(error.code(), Code::Unavailable);
    assert_eq!(
        error.message(),
        "transaction validation requires 2 validator acknowledgements, received 1"
    );
    let error = check_validator_responses(2, &[conflict(), timeout(), conflict()]).unwrap_err();
    assert_eq!(error.code(), Code::AlreadyExists);
    assert_eq!(error.message(), "conflicting record");
}
