use std::error::Error;

use miden_node_block_producer::{MempoolSubmissionError, StateConflict};
use miden_node_code_registry::CodeRegistryError;
use miden_node_proto::domain::block::InvalidSyncRange;
use miden_node_proto::errors::{IntoV2Status, NODE_V2_ERROR_DOMAIN};
use miden_node_proto::generated::miden::node::v2::ErrorReason;
use miden_node_store::{DatabaseError, NoteSyncError, RangeBelowRetention, RangeBeyondTip};
use miden_node_tracing::error;
use miden_protocol::Word;
use miden_protocol::account::AccountId;
use miden_protocol::block::BlockNumber;
use tonic::{Code, Status};
use tonic_types::{BadRequest, ErrorDetail, ErrorInfo, StatusExt};

use super::get_account::GetAccountError;
use super::{HeaderReadError, SubmissionError, SyncError};

/// A `google.rpc.Status` with typed details, encoded when the dispatcher returns the error.
pub(in crate::server) struct GoogleRpcStatus {
    code: Code,
    message: String,
    details: Vec<ErrorDetail>,
}

impl IntoV2Status for GoogleRpcStatus {
    fn into_v2_status(self) -> Status {
        Status::with_error_details_vec(self.code, self.message, self.details)
    }
}

pub(in crate::server) fn status(
    code: Code,
    reason: ErrorReason,
    message: impl Into<String>,
    metadata: impl IntoIterator<Item = (&'static str, String)>,
    bad_request: Option<BadRequest>,
) -> GoogleRpcStatus {
    let metadata = metadata
        .into_iter()
        .map(|(key, value)| (key.to_owned(), value))
        .collect::<std::collections::HashMap<_, _>>();
    let mut details: Vec<ErrorDetail> =
        vec![ErrorInfo::new(reason.as_str_name(), NODE_V2_ERROR_DOMAIN, metadata).into()];
    details.extend(bad_request.map(ErrorDetail::from));
    GoogleRpcStatus { code, message: message.into(), details }
}

pub(super) fn simple(
    code: Code,
    reason: ErrorReason,
    message: impl Into<String>,
) -> GoogleRpcStatus {
    status(code, reason, message, [], None)
}

pub(super) fn invalid_request(field: &'static str) -> GoogleRpcStatus {
    let description = "Provide a valid value for this field.";
    status(
        Code::InvalidArgument,
        ErrorReason::InvalidRequest,
        "The request contains a missing or invalid field.",
        [("field", field.into())],
        Some(BadRequest::new(vec![tonic_types::FieldViolation::new(field, description)])),
    )
}

pub(super) fn limit_exceeded(field: &'static str, count: usize, limit: usize) -> GoogleRpcStatus {
    status(
        Code::OutOfRange,
        ErrorReason::RequestLimitExceeded,
        format!(
            "Field {field} contains {count} entries and exceeds its limit of {limit}. Split the request into smaller batches."
        ),
        [
            ("field", field.into()),
            ("limit", limit.to_string()),
            ("actualCount", count.to_string()),
        ],
        None,
    )
}

pub(super) fn invalid_sealed_inputs() -> GoogleRpcStatus {
    simple(
        Code::InvalidArgument,
        ErrorReason::InvalidSealedInputs,
        "Include nonempty sealed transaction inputs with the submission.",
    )
}

fn missing_target() -> GoogleRpcStatus {
    simple(
        Code::InvalidArgument,
        ErrorReason::MissingTarget,
        "Specify the target block height.",
    )
}

pub(super) fn invalid_range(start: BlockNumber, target: BlockNumber) -> GoogleRpcStatus {
    status(
        Code::InvalidArgument,
        ErrorReason::InvalidRange,
        "The start block exceeds the target. Specify a valid block range.",
        [("fromBlock", start.to_string()), ("targetBlock", target.to_string())],
        None,
    )
}

pub(super) fn future_target(err: &RangeBeyondTip) -> GoogleRpcStatus {
    status(
        Code::OutOfRange,
        ErrorReason::FutureTarget,
        "The target is beyond the serving node's tip. Wait for the node to catch up or use a node that has reached the target.",
        [
            ("targetBlock", err.block_to.to_string()),
            ("chainTip", err.chain_tip.to_string()),
        ],
        None,
    )
}

pub(super) fn history_unavailable(err: &RangeBelowRetention) -> GoogleRpcStatus {
    status(
        Code::OutOfRange,
        ErrorReason::HistoryUnavailable,
        "The target is older than retained history. Authenticate a newer target and retry.",
        [
            ("targetBlock", err.block_to.to_string()),
            ("oldestRetainedBlock", err.oldest_retained.to_string()),
        ],
        None,
    )
}

fn account_not_public(account: AccountId) -> GoogleRpcStatus {
    status(
        Code::FailedPrecondition,
        ErrorReason::AccountNotPublic,
        "This operation requires a public account.",
        [("accountId", account.to_string())],
        None,
    )
}

pub(super) fn internal(message: impl Into<String>) -> GoogleRpcStatus {
    simple(Code::Internal, ErrorReason::InternalError, message)
}

pub(super) fn log_internal(err: &(impl Error + 'static)) -> GoogleRpcStatus {
    error!(err, "Public RPC failed");
    internal("The node could not complete the request.")
}

pub(super) fn database(err: &DatabaseError) -> GoogleRpcStatus {
    match err {
        DatabaseError::RangeBeyondTip(err) => future_target(err),
        DatabaseError::RangeBelowRetention(err) => history_unavailable(err),
        DatabaseError::InvalidBlockRange { from, to } => invalid_range(*from, *to),
        DatabaseError::AccountNotPublic(account) => account_not_public(*account),
        DatabaseError::AccountNotFoundInDb(account) => status(
            Code::NotFound,
            ErrorReason::AccountNotFound,
            "The public account was not found at the requested height.",
            [("accountId", account.to_string()), ("targetBlock", String::new())],
            None,
        ),
        DatabaseError::AccountsNotFoundInDb(_) => simple(
            Code::NotFound,
            ErrorReason::AccountsNotFound,
            "One or more accounts were not found at the requested height.",
        ),
        DatabaseError::ReadSnapshotUnavailable => simple(
            Code::Unavailable,
            ErrorReason::BackendUnavailable,
            "The node's read snapshot is temporarily unavailable. Retry the request.",
        ),
        DatabaseError::TransactionPageExceedsPayloadLimit { .. }
        | DatabaseError::BlockExceedsPageLimit { .. } => simple(
            Code::OutOfRange,
            ErrorReason::ResponseLimitExceeded,
            "The requested data exceeds the response limit.",
        ),
        _ => log_internal(err),
    }
}

pub(super) fn upstream(err: &Status) -> GoogleRpcStatus {
    match err.code() {
        Code::Unavailable | Code::DeadlineExceeded => simple(
            err.code(),
            ErrorReason::BackendUnavailable,
            "A required backend is temporarily unavailable. Retry after a delay.",
        ),
        Code::InvalidArgument
        | Code::FailedPrecondition
        | Code::NotFound
        | Code::PermissionDenied
        | Code::Unauthenticated
        | Code::AlreadyExists
        | Code::Aborted
        | Code::OutOfRange
        | Code::ResourceExhausted => simple(
            err.code(),
            ErrorReason::UpstreamRequestRejected,
            "A required backend rejected the request.",
        ),
        _ => log_internal(err),
    }
}

impl IntoV2Status for SyncError {
    fn into_v2_status(self) -> Status {
        match self {
            Self::InvalidRequest(field) => invalid_request(field),
            Self::MissingTarget => missing_target(),
            Self::InvalidRange(InvalidSyncRange::StartGreaterThanTarget { start, target }) => {
                invalid_range(start, target)
            },
            Self::InvalidPrefixLength(length) => status(
                Code::InvalidArgument,
                ErrorReason::InvalidPrefixLength,
                "Specify 16-bit nullifier prefixes.",
                [
                    ("prefixLength", length.to_string()),
                    ("expectedPrefixLength", "16".into()),
                ],
                None,
            ),
            Self::LimitExceeded { field, count, limit } => limit_exceeded(field, count, limit),
            Self::AccountNotPublic(account) => account_not_public(account),
            Self::AccountTooLarge { count, limit } => status(
                Code::ResourceExhausted,
                ErrorReason::AccountTooLarge,
                "The account exceeds the entry limit. Use the streaming account synchronization endpoints.",
                [("entryCount", count.to_string()), ("limit", limit.to_string())],
                None,
            ),
            Self::Database(err) => database(&err),
            Self::Account(err) => account_read(err),
            Self::Note(err) => match err {
                NoteSyncError::RangeBeyondTip(err) => future_target(&err),
                NoteSyncError::TargetOverflow => invalid_request("range.to_block_inclusive"),
                NoteSyncError::DatabaseError(err) => database(&err),
                _ => log_internal(&err),
            },
            Self::CodePatch(err) => log_internal(&err),
            Self::CodeRegistry(CodeRegistryError::UnknownRoot(root)) => status(
                Code::NotFound,
                ErrorReason::CodeTreeRootUnavailable,
                "The node does not retain the requested code tree root.",
                [("codeTreeRoot", root.as_word().to_hex())],
                None,
            ),
            Self::CodeRegistry(err) => log_internal(&err),
            Self::Merkle(err) => log_internal(&err),
            Self::Asset(err) => log_internal(&err),
            Self::MissingStorageMapProof
            | Self::MissingVaultProof
            | Self::InvalidTransactionRecord
            | Self::TransactionTooLarge => internal(self.to_string()),
            Self::UnexpectedEmptyPage => {
                internal("The node could not continue the synchronization stream.")
            },
            Self::SendTimeout => simple(
                Code::DeadlineExceeded,
                ErrorReason::StreamSendTimeout,
                "The client stopped consuming updates. Resume synchronization when ready.",
            ),
        }
        .into_v2_status()
    }
}

fn account_read(err: GetAccountError) -> GoogleRpcStatus {
    match err {
        GetAccountError::DatabaseError(err) => database(&err),
        GetAccountError::DeserializationFailed(_) => invalid_request("account_ids"),
        GetAccountError::AccountNotFound(account, block) => status(
            Code::NotFound,
            ErrorReason::AccountNotFound,
            "The public account was not found at the requested height.",
            [("accountId", account.to_string()), ("targetBlock", block.to_string())],
            None,
        ),
        GetAccountError::StorageSlotNotFound { account_id, ref slot_name, block_num }
        | GetAccountError::StorageSlotNotMap { account_id, ref slot_name, block_num } => {
            let (code, reason, message) =
                if matches!(err, GetAccountError::StorageSlotNotFound { .. }) {
                    (
                        Code::NotFound,
                        ErrorReason::StorageSlotNotFound,
                        "The requested storage slot was not found.",
                    )
                } else {
                    (
                        Code::InvalidArgument,
                        ErrorReason::StorageSlotNotMap,
                        "Specify a storage map slot.",
                    )
                };
            status(
                code,
                reason,
                message,
                [
                    ("accountId", account_id.to_string()),
                    ("slotName", slot_name.to_string()),
                    ("targetBlock", block_num.to_string()),
                ],
                None,
            )
        },
        other => log_internal(&other),
    }
}

impl IntoV2Status for HeaderReadError {
    fn into_v2_status(self) -> Status {
        match self {
            Self::Database(err) => database(&err),
            Self::Unknown(block) => status(
                Code::NotFound,
                ErrorReason::ReferenceBlockNotFound,
                "Specify a reference block available on this node.",
                [("referenceBlock", block.to_string())],
                None,
            ),
        }
        .into_v2_status()
    }
}

impl IntoV2Status for SubmissionError {
    fn into_v2_status(self) -> Status {
        match self {
            Self::Header(err) => return err.into_v2_status(),
            Self::Forwarded(err) => return err,
            Self::Validator(err) if err.code() == Code::FailedPrecondition => stale_key(),
            Self::Validator(err) if err.code() == Code::DataLoss => simple(
                Code::DataLoss,
                ErrorReason::InternalError,
                "The node could not verify stored transaction data.",
            ),
            Self::Validator(err) => upstream(&err),
            Self::Mempool(err) => mempool(&err),
            Self::Database(err) => database(&err),
            Self::Admission(err) => log_internal(&err),
            Self::VerificationTask { source, .. } => log_internal(&source),
            Self::Invalid { field, .. } | Self::Decode { field, .. } => invalid_request(field),
            Self::InvalidSealedInputs => invalid_sealed_inputs(),
            Self::InvalidKeyId { index, .. } => status(
                Code::InvalidArgument,
                ErrorReason::InvalidSealedInputs,
                self.to_string(),
                [("inputIndex", index.to_string())],
                None,
            ),
            Self::InvalidProof(_) | Self::ProofDecode(_) => {
                submission_reason(Code::InvalidArgument, ErrorReason::InvalidProof)
            },
            Self::ReferenceMismatch { block, .. } => status(
                Code::InvalidArgument,
                ErrorReason::ReferenceCommitmentMismatch,
                "Use the reference block commitment for this chain.",
                [("referenceBlock", block.to_string())],
                None,
            ),
            Self::NetworkAccount => simple(
                Code::PermissionDenied,
                ErrorReason::SubmissionNotAuthorized,
                self.to_string(),
            ),
            Self::Unregistered(_) => simple(
                Code::PermissionDenied,
                ErrorReason::SubmissionNotAuthorized,
                "This account is not authorized to submit transactions.",
            ),
        }
        .into_v2_status()
    }
}

fn mempool(err: &MempoolSubmissionError) -> GoogleRpcStatus {
    use MempoolSubmissionError as Rejection;
    let (code, reason) = match err {
        Rejection::CodePatchTooLarge { .. } | Rejection::CodeUpgradeUnsupported { .. } => {
            return invalid_request("code_patch");
        },
        Rejection::Expired { expired_at, limit } => {
            return status(
                Code::FailedPrecondition,
                ErrorReason::TransactionExpired,
                "The submission has expired. Build a new submission with a later expiration.",
                [
                    ("expirationBlock", expired_at.to_string()),
                    ("expirationLimit", limit.to_string()),
                ],
                None,
            );
        },
        Rejection::StateConflict(StateConflict::AccountCommitmentMismatch {
            account,
            current,
            ..
        }) => return account_commitment_mismatch(*account, *current),
        Rejection::StateConflict(StateConflict::TransactionAlreadyPending) => {
            (Code::Aborted, ErrorReason::TransactionAlreadyPending)
        },
        Rejection::StateConflict(StateConflict::InvalidAuthenticationInputs(_)) => {
            return invalid_request("batch");
        },
        Rejection::AuthenticationFailed(StateConflict::NullifiersAlreadyExist(_))
        | Rejection::StateConflict(_) => (Code::Aborted, ErrorReason::TransactionStateConflict),
        Rejection::CapacityExceeded => {
            (Code::ResourceExhausted, ErrorReason::MempoolCapacityExceeded)
        },
        Rejection::MissingFee { .. } => (Code::InvalidArgument, ErrorReason::MissingFee),
        Rejection::ConsumesInflightFeeNotes { .. } => {
            (Code::InvalidArgument, ErrorReason::InflightFeeNote)
        },
        Rejection::InvalidFeeAsset { .. } => (Code::InvalidArgument, ErrorReason::InvalidFeeAsset),
        Rejection::BatchIdMismatch { .. } => (Code::InvalidArgument, ErrorReason::InvalidProof),
        Rejection::AuthenticationFailed(_) => {
            (Code::Aborted, ErrorReason::TransactionAuthenticationFailed)
        },
        Rejection::ValidatorConfigChanged => {
            return simple(
                Code::Unavailable,
                ErrorReason::BackendUnavailable,
                "Validator configuration changed before mempool admission. Retry after a delay.",
            );
        },
        Rejection::StoreStateReadFailed(err) => return database(err),
        other => return log_internal(other),
    };
    submission_reason(code, reason)
}

fn account_commitment_mismatch(account: AccountId, current: Word) -> GoogleRpcStatus {
    status(
        Code::Aborted,
        ErrorReason::AccountCommitmentMismatch,
        "The initial account commitment differs from the sequencer's current commitment. Refresh account state before rebuilding the submission.",
        [("accountId", account.to_hex()), ("currentCommitment", current.to_hex())],
        None,
    )
}

fn stale_key() -> GoogleRpcStatus {
    simple(
        Code::FailedPrecondition,
        ErrorReason::TransactionEncryptionKeyUnavailable,
        "Fetch the current key with GetTransactionEncryptionKey and seal the inputs again.",
    )
}

fn submission_reason(code: Code, reason: ErrorReason) -> GoogleRpcStatus {
    let message = match reason {
        ErrorReason::TransactionAlreadyPending => {
            "A submitted transaction is already pending. Check for inclusion before retrying."
        },
        ErrorReason::TransactionStateConflict | ErrorReason::TransactionAuthenticationFailed => {
            "The submission conflicts with current state. Refresh state before building a new submission."
        },
        ErrorReason::MempoolCapacityExceeded => "The mempool is at capacity. Retry after a delay.",
        ErrorReason::MissingFee => "Provide the required transaction fee note.",
        ErrorReason::InflightFeeNote => "Use a committed fee note.",
        ErrorReason::InvalidFeeAsset => "Use the native asset in each transaction fee note.",
        ErrorReason::InvalidProof => "Provide a valid proof for the submission.",
        _ => unreachable!("unknown submission reason"),
    };
    simple(code, reason, message)
}

#[cfg(test)]
mod tests {
    use miden_node_proto::errors::IntoV2Status;
    use miden_node_proto::prost::Message;
    use tonic::Code;
    use tonic_types::{BadRequest, FieldViolation, pb};

    #[test]
    fn v2_error_wire_format() {
        let status = super::status(
            Code::InvalidArgument,
            super::ErrorReason::InvalidRequest,
            "The request is invalid.",
            [("field", "note_ids".into())],
            Some(BadRequest::new(vec![FieldViolation::new("note_ids", "Invalid note ID")])),
        );
        let status = status.into_v2_status();
        let rich = pb::Status::decode(status.details()).unwrap();
        assert_eq!(rich.code, status.code() as i32);
        assert_eq!(rich.message, status.message());
        assert_eq!(rich.details.len(), 2);

        let error_info = rich
            .details
            .iter()
            .find(|detail| detail.type_url == "type.googleapis.com/google.rpc.ErrorInfo")
            .unwrap();
        let info = pb::ErrorInfo::decode(error_info.value.as_slice()).unwrap();
        assert_eq!(info.domain, "miden.node.v2.NodeService");
        assert_eq!(info.reason, "INVALID_REQUEST");
        assert_eq!(
            super::ErrorReason::from_str_name(&info.reason),
            Some(super::ErrorReason::InvalidRequest)
        );
        assert_eq!(info.metadata["field"], "note_ids");

        let bad_request = rich
            .details
            .iter()
            .find(|detail| detail.type_url == "type.googleapis.com/google.rpc.BadRequest")
            .unwrap();
        let request = pb::BadRequest::decode(bad_request.value.as_slice()).unwrap();
        assert_eq!(request.field_violations[0].field, "note_ids");
    }
}
