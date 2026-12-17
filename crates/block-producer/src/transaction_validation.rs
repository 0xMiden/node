use std::time::Duration;

use anyhow::{Context, ensure};
use miden_node_proto::clients::ValidatorClient;
use miden_node_proto::domain::encryption::{
    TransactionInputsSealer,
    TrustedTransactionEncryptionState,
};
use miden_node_proto::generated::miden::validator::v1::StoreValidatedPrivateRecordRequest;
use miden_node_tracing::{debug, warn};
use miden_protocol::block::{BlockNumber, ValidatorConfig};
use miden_protocol::crypto::dsa::ecdsa_k256_keccak::PublicKey;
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
    store_replayed_records(state, validators, &[request], request_timeout).await?;
    Ok(())
}

#[derive(Debug, thiserror::Error)]
pub enum RecordSubmissionError {
    #[error("transaction expired at block {expired_at}, current tip {limit}")]
    Expired {
        expired_at: BlockNumber,
        limit: BlockNumber,
    },
    #[error("missing transaction")]
    MissingTransaction,
    #[error("missing transaction expiration")]
    MissingExpiration,
    #[error(transparent)]
    Validator(#[from] Status),
}

/// Recheck expiration after all replays and before any validator writes. The fee collector and both
/// RPC submission paths must observe the same committed tip for the entire batch.
pub async fn store_replayed_records(
    state: &miden_node_store::state::State,
    validators: &[ValidatorClient],
    records: &[StoreValidatedPrivateRecordRequest],
    request_timeout: Duration,
) -> Result<(), RecordSubmissionError> {
    let mut expired_at = BlockNumber::from(u32::MAX);
    for record in records {
        let height = record
            .transaction
            .as_ref()
            .ok_or(RecordSubmissionError::MissingTransaction)?
            .expiration_block_num
            .as_ref()
            .ok_or(RecordSubmissionError::MissingExpiration)?;
        expired_at = expired_at.min(BlockNumber::from(height.block_num));
    }
    let limit = state.committed_tip();
    if expired_at <= limit {
        return Err(RecordSubmissionError::Expired { expired_at, limit });
    }
    store_records(validators, records, request_timeout, || state.validator_config()).await?;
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
    let replies = futures::future::join_all(validators.iter().map(|validator| {
        submit_records(
            records
                .iter()
                .map(move |record| validator.store_private_record(record, request_timeout)),
        )
    }))
    .await;
    let config = config();
    // A complete response from a trusted endpoint takes precedence over a partial one for the same
    // signer.
    let mut responses: Vec<(usize, Option<PublicKey>, tonic::Result<()>)> = Vec::new();
    for (index, ((identity, result), validator)) in replies.into_iter().zip(validators).enumerate()
    {
        let endpoint = validator.endpoint();
        if let Err(error) = &result {
            warn!(
                error,
                "Validator did not accept submission",
                dependency.name = "validator",
                dependency.endpoint = endpoint
            );
        }
        let Some(key) = identity else {
            responses.push((index, None, result));
            continue;
        };
        if !config.keys().contains(&key) {
            warn!(
                "Ignoring validator {key} outside the committed set",
                dependency.endpoint = endpoint
            );
            continue;
        }
        if let Some(previous) =
            responses.iter_mut().find(|(_, signer, _)| signer.as_ref() == Some(&key))
        {
            warn!("Duplicate validator {key}", dependency.endpoint = endpoint);
            if priority(&result) > priority(&previous.2) {
                *previous = (index, Some(key), result);
            }
            continue;
        }
        if result.is_ok() {
            debug!("Validator {key} accepted submission", dependency.endpoint = endpoint);
        }
        responses.push((index, Some(key), result));
    }
    responses.sort_unstable_by_key(|(index, ..)| *index);
    let rejected = responses
        .iter()
        .filter(|(_, signer, result)| signer.is_some() && result.as_ref().is_err_and(permanent))
        .count();
    let responses = responses.into_iter().map(|(_, _, result)| result).collect::<Vec<_>>();
    check_validator_responses(config.quorum(), &responses, config.len() - rejected)
}

fn priority(response: &tonic::Result<()>) -> u8 {
    match response {
        Ok(()) => 2,
        Err(error) if permanent(error) => 1,
        Err(_) => 0,
    }
}

async fn submit_records(
    replies: impl Iterator<Item = impl Future<Output = tonic::Result<PublicKey>>>,
) -> (Option<PublicKey>, tonic::Result<()>) {
    let mut identity: Option<PublicKey> = None;
    for reply in replies {
        match reply.await {
            Err(error) => return (identity, Err(error)),
            Ok(key) if identity.as_ref().is_some_and(|previous| *previous != key) => {
                let previous = identity.as_ref().unwrap().to_string();
                return (
                    identity,
                    Err(Status::unavailable(format!(
                        "validator identity changed from {previous} to {key} during the batch"
                    ))),
                );
            },
            Ok(key) => identity = Some(key),
        }
    }
    if identity.is_none() {
        return (None, Err(Status::invalid_argument("empty transaction batch")));
    }
    (identity, Ok(()))
}

#[tokio::test]
async fn changed_identity_reports_both_validator_keys() {
    use miden_protocol::crypto::dsa::ecdsa_k256_keccak::SigningKey;
    let first = SigningKey::new().public_key();
    let second = SigningKey::new().public_key();
    let replies = [Ok(first.clone()), Ok(second.clone())].into_iter().map(std::future::ready);
    let (identity, result) = submit_records(replies).await;
    assert_eq!(identity.as_ref(), Some(&first));
    let error = result.unwrap_err();
    assert_eq!(error.code(), tonic::Code::Unavailable);
    assert_eq!(
        error.message(),
        format!("validator identity changed from {first} to {second} during the batch")
    );
}

fn permanent(error: &Status) -> bool {
    matches!(
        error.code(),
        tonic::Code::InvalidArgument | tonic::Code::FailedPrecondition | tonic::Code::AlreadyExists
    )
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
fn check_validator_responses(
    quorum: u16,
    responses: &[tonic::Result<()>],
    possible: usize,
) -> tonic::Result<()> {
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
        .filter(|error| permanent(error))
        .collect();
    if !rejections.is_empty()
        && (responses.len() - rejections.len()).min(possible) < usize::from(quorum)
    {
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
    check_validator_responses(2, &[Ok(()), conflict(), Ok(())], 3).unwrap();
    let error = check_validator_responses(2, &[Ok(()), conflict(), timeout()], 3).unwrap_err();
    assert_eq!(error.code(), Code::Unavailable);
    assert_eq!(
        error.message(),
        "transaction validation requires 2 validator acknowledgements, received 1"
    );
    let error = check_validator_responses(2, &[conflict(), timeout(), conflict()], 3).unwrap_err();
    assert_eq!(error.code(), Code::AlreadyExists);
    assert_eq!(error.message(), "conflicting record");
}
