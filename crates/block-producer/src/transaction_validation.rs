use std::time::Duration;

use anyhow::ensure;
use futures::stream::{FuturesUnordered, StreamExt};
use miden_node_proto::clients::ValidatorClient;
use miden_node_proto::domain::encryption::{
    TransactionInputsSealer,
    TrustedTransactionEncryptionState,
    VerifiedTransactionEncryptionKey,
};
use miden_node_proto::generated::miden::validator::v1::StoreValidatedPrivateRecordRequest;
use miden_node_proto::{VerifyWith, generated as proto};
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
    genesis: miden_protocol::Word,
) -> anyhow::Result<()> {
    ensure!(!validators.is_empty(), "transaction validation requires a validator");
    let processor_key = processor.encryption_key().await?;
    let (_, key) = endorse_encryption_key(state, validators, processor_key, genesis, None).await?;
    let sealed = TransactionInputsSealer::new(key).seal(transaction.id(), inputs)?;
    let request = processor
        .process(miden_node_proto::generated::submission::ProvenTransactionSubmission {
            transaction: Some(transaction.into()),
            sealed_transaction_inputs: Some(sealed),
        })
        .await?;
    store_replayed_records(state, validators, &[request], request_timeout).await?;
    Ok(())
}

/// Accept the first valid endorsement from a validator committed when its reply arrives. RPC
/// returns the wire key to the client. Fee collection seals inputs with the verified key.
pub async fn endorse_encryption_key(
    state: &miden_node_store::state::State,
    validators: &[ValidatorClient],
    processor_key: proto::submission::TransactionEncryptionKey,
    genesis: miden_protocol::Word,
    accept: Option<tonic::metadata::AsciiMetadataValue>,
) -> tonic::Result<(proto::submission::TransactionEncryptionKey, VerifiedTransactionEncryptionKey)>
{
    let mut requests: FuturesUnordered<_> = validators
        .iter()
        .map(|validator| {
            let mut request = tonic::Request::new(
                proto::miden::validator::v1::EndorseTransactionEncryptionKeyRequest {
                    key: Some(processor_key.clone()),
                },
            );
            if let Some(value) = accept.clone() {
                request.metadata_mut().insert("accept", value);
            }
            async move {
                let response = validator.clone().endorse_transaction_encryption_key(request).await;
                (validator.endpoint(), response)
            }
        })
        .collect();
    while let Some((endpoint, response)) = requests.next().await {
        let response = match response {
            Ok(reply) => reply.into_inner(),
            Err(error) => {
                warn!(
                    error,
                    "Validator endorsement request failed",
                    dependency.endpoint = endpoint
                );
                continue;
            },
        };
        let Some(attestation) = response.attestation else {
            warn!("Validator omitted its endorsement", dependency.endpoint = endpoint);
            continue;
        };
        let key = proto::submission::TransactionEncryptionKey {
            attestations: vec![attestation],
            ..processor_key.clone()
        };
        let config = state.validator_config();
        let trusted = TrustedTransactionEncryptionState::new(genesis, config.keys());
        match key.clone().verify_with(trusted) {
            Ok(verified) => return Ok((key, verified)),
            Err(error) => {
                warn!(error, "Invalid validator endorsement", dependency.endpoint = endpoint);
            },
        }
    }
    Err(Status::unavailable(
        "no validator returned a trusted transaction encryption key",
    ))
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
) -> Result<ValidatorConfig, RecordSubmissionError> {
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
    Ok(store_records(validators, records, request_timeout, || state.validator_config()).await?)
}

/// Require the same validators to acknowledge every record. Read the quorum after all replies
/// because the chain can change while replay or a validator request is outstanding.
pub async fn store_records(
    validators: &[ValidatorClient],
    records: &[StoreValidatedPrivateRecordRequest],
    request_timeout: Duration,
    config: impl FnOnce() -> ValidatorConfig,
) -> tonic::Result<ValidatorConfig> {
    let replies = futures::future::join_all(validators.iter().map(|validator| {
        submit_records(
            records
                .iter()
                .map(move |record| validator.store_private_record(record, request_timeout)),
        )
    }))
    .await;
    let endpoints = validators.iter().map(ValidatorClient::endpoint);
    let config = config();
    check_quorum(&config, endpoints.zip(replies))?;
    Ok(config)
}

type ValidatorReply = Result<PublicKey, (Option<PublicKey>, Status)>;

fn signer(reply: &ValidatorReply) -> Option<&PublicKey> {
    match reply {
        Ok(key) => Some(key),
        Err((identity, _)) => identity.as_ref(),
    }
}

/// Keep the strongest reply per signer in endpoint order. A failure before the first
/// acknowledgement has no signer, so it can rule out an endpoint but not a known member.
fn check_quorum<'a>(
    config: &ValidatorConfig,
    replies: impl IntoIterator<Item = (&'a str, ValidatorReply)>,
) -> tonic::Result<()> {
    let mut responses: Vec<ValidatorReply> = Vec::new();
    for (endpoint, reply) in replies {
        if let Err((_, error)) = &reply {
            warn!(
                error,
                "Validator did not accept submission",
                dependency.name = "validator",
                dependency.endpoint = endpoint
            );
        }
        let Some(key) = signer(&reply) else {
            responses.push(reply);
            continue;
        };
        if !config.keys().contains(key) {
            warn!(
                "Ignoring validator {key} outside the committed set",
                dependency.endpoint = endpoint
            );
            continue;
        }
        if let Some(i) = responses.iter().position(|previous| signer(previous) == Some(key)) {
            warn!("Duplicate validator {key}", dependency.endpoint = endpoint);
            if priority(&reply) <= priority(&responses[i]) {
                continue;
            }
            let _ = responses.remove(i);
        }
        if reply.is_ok() {
            debug!("Validator {key} accepted submission", dependency.endpoint = endpoint);
        }
        responses.push(reply);
    }

    let quorum = usize::from(config.quorum());
    let mut accepted = 0;
    let mut possible_endpoints = responses.len();
    let mut possible_members = config.len();
    let mut first_rejection = None;
    let mut first_exhausted = None;
    let mut exhausted_endpoints = 0;
    let mut exhausted_members = 0;
    for reply in responses {
        match reply {
            Ok(_) => accepted += 1,
            Err((identity, error)) if permanent(&error) => {
                possible_endpoints -= 1;
                possible_members -= usize::from(identity.is_some());
                first_rejection.get_or_insert(error);
            },
            Err((identity, error)) if error.code() == tonic::Code::ResourceExhausted => {
                exhausted_endpoints += 1;
                exhausted_members += usize::from(identity.is_some());
                first_exhausted.get_or_insert(error);
            },
            Err(_) => (),
        }
    }
    if accepted >= quorum {
        return Ok(());
    }
    warn!(
        "Transaction validation requires {quorum} validator acknowledgements, received {accepted}"
    );
    let rejection = if possible_endpoints.min(possible_members) < quorum {
        first_rejection
    } else if (possible_endpoints - exhausted_endpoints).min(possible_members - exhausted_members)
        < quorum
    {
        first_exhausted
    } else {
        None
    };
    if let Some(error) = rejection {
        return Err(error);
    }
    Err(Status::unavailable(format!(
        "transaction validation requires {quorum} validator acknowledgements, received {accepted}"
    )))
}

fn priority(response: &ValidatorReply) -> u8 {
    match response {
        Ok(_) => 3,
        Err((_, error)) if permanent(error) => 2,
        Err((_, error)) if error.code() == tonic::Code::ResourceExhausted => 1,
        Err(_) => 0,
    }
}

async fn submit_records(
    mut replies: impl Iterator<Item = impl Future<Output = tonic::Result<PublicKey>>>,
) -> ValidatorReply {
    let Some(first) = replies.next() else {
        return Err((None, Status::invalid_argument("empty transaction batch")));
    };
    let identity = first.await.map_err(|error| (None, error))?;
    for reply in replies {
        match reply.await {
            Err(error) => return Err((Some(identity), error)),
            Ok(key) if identity != key => {
                let error = Status::unavailable(format!(
                    "validator identity changed from {identity} to {key} during the batch"
                ));
                return Err((Some(identity), error));
            },
            Ok(_) => (),
        }
    }
    Ok(identity)
}

fn permanent(error: &Status) -> bool {
    matches!(
        error.code(),
        tonic::Code::InvalidArgument
            | tonic::Code::FailedPrecondition
            | tonic::Code::AlreadyExists
            | tonic::Code::DataLoss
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

#[cfg(test)]
mod tests {
    use miden_protocol::crypto::dsa::ecdsa_k256_keccak::SigningKey;
    use tonic::Code;

    use super::*;

    #[tokio::test]
    async fn empty_batch_has_no_signer() {
        let replies = std::iter::empty().map(std::future::ready);
        let (identity, error) = submit_records(replies).await.unwrap_err();
        assert!(identity.is_none());
        assert_eq!(error.code(), Code::InvalidArgument);
        assert_eq!(error.message(), "empty transaction batch");
    }

    #[tokio::test]
    async fn changed_identity_reports_both_validator_keys() {
        let first = SigningKey::new().public_key();
        let second = SigningKey::new().public_key();
        let replies = [Ok(first.clone()), Ok(second.clone())].into_iter().map(std::future::ready);
        let (identity, error) = submit_records(replies).await.unwrap_err();
        assert_eq!(identity.as_ref(), Some(&first));
        assert_eq!(error.code(), Code::Unavailable);
        assert_eq!(
            error.message(),
            format!("validator identity changed from {first} to {second} during the batch")
        );
    }

    type Reply = (Option<usize>, Code);
    const ACK: Reply = (Some(0), Code::Ok);
    const OTHER_ACK: Reply = (Some(1), Code::Ok);
    const PARTIAL: Reply = (Some(0), Code::Internal);
    const INVALID: Reply = (Some(0), Code::InvalidArgument);
    const STALE: Reply = (Some(0), Code::FailedPrecondition);
    const CONFLICT: Reply = (None, Code::AlreadyExists);
    const FULL: Reply = (None, Code::ResourceExhausted);
    const TIMEOUT: Reply = (None, Code::Unavailable);

    #[rstest::rstest]
    #[case::full(1, 1, &[FULL], Code::ResourceExhausted)]
    #[case::too_few_endpoints(2, 2, &[FULL], Code::Unavailable)]
    #[case::full_with_quorum(3, 2, &[ACK, FULL, OTHER_ACK], Code::Ok)]
    #[case::full_with_alternative(3, 2, &[ACK, FULL, TIMEOUT], Code::Unavailable)]
    #[case::rejection_over_full(2, 2, &[FULL, INVALID], Code::InvalidArgument)]
    #[case::known_full(2, 2, &[ACK, (Some(1), Code::ResourceExhausted), TIMEOUT], Code::ResourceExhausted)]
    #[case::partial_duplicate(2, 2, &[ACK, CONFLICT, PARTIAL], Code::AlreadyExists)]
    #[case::duplicate_ack(2, 2, &[ACK, CONFLICT, ACK], Code::AlreadyExists)]
    #[case::first_rejection(2, 2, &[INVALID, TIMEOUT, CONFLICT], Code::InvalidArgument)]
    #[case::known_rejection(2, 2, &[INVALID, OTHER_ACK, TIMEOUT], Code::InvalidArgument)]
    #[case::later_winner(2, 2, &[PARTIAL, CONFLICT, INVALID], Code::AlreadyExists)]
    #[case::accepted_first(1, 1, &[ACK, PARTIAL], Code::Ok)]
    #[case::accepted_last(1, 1, &[PARTIAL, ACK], Code::Ok)]
    #[case::accepted_over_rejected(1, 1, &[INVALID, ACK], Code::Ok)]
    #[case::rejected_first(1, 1, &[INVALID, PARTIAL], Code::InvalidArgument)]
    #[case::rejected_last(1, 1, &[PARTIAL, INVALID], Code::InvalidArgument)]
    #[case::invalid_first(1, 1, &[INVALID, STALE], Code::InvalidArgument)]
    #[case::precondition_first(1, 1, &[STALE, INVALID], Code::FailedPrecondition)]
    #[case::corruption_blocks_quorum(2, 2, &[ACK, (None, Code::DataLoss)], Code::DataLoss)]
    #[case::healthy_quorum(3, 2, &[ACK, (None, Code::DataLoss), OTHER_ACK], Code::Ok)]
    #[case::quorum_met(3, 2, &[ACK, CONFLICT, OTHER_ACK], Code::Ok)]
    #[case::quorum_possible(3, 2, &[ACK, CONFLICT, TIMEOUT], Code::Unavailable)]
    #[case::quorum_impossible(3, 2, &[CONFLICT, TIMEOUT, CONFLICT], Code::AlreadyExists)]
    #[tokio::test]
    async fn quorum_preserves_the_first_decisive_error(
        #[case] members: usize,
        #[case] quorum: u16,
        #[case] replies: &[Reply],
        #[case] expected: Code,
    ) {
        let keys = (0..members).map(|_| SigningKey::new().public_key()).collect();
        let config = ValidatorConfig::new(keys, quorum).unwrap();
        let mut responses = Vec::new();
        for &(signer, code) in replies {
            let mut records = Vec::new();
            if let Some(i) = signer {
                records.push(Ok(config.keys()[i].clone()));
            }
            if code != Code::Ok {
                records.push(Err(Status::new(code, "validator rejection")));
            }
            let reply = submit_records(records.into_iter().map(std::future::ready)).await;
            responses.push(("test", reply));
        }
        let result = check_quorum(&config, responses);
        if expected == Code::Ok {
            result.unwrap();
            return;
        }
        let error = result.unwrap_err();
        assert_eq!(error.code(), expected);
        let message = match expected {
            Code::Unavailable if replies == [FULL] => {
                "transaction validation requires 2 validator acknowledgements, received 0"
            },
            Code::Unavailable => {
                "transaction validation requires 2 validator acknowledgements, received 1"
            },
            _ => "validator rejection",
        };
        assert_eq!(error.message(), message);
    }
}
