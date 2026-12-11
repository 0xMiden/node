use std::error::Error;

use miden_node_proto::domain::block::{InvalidSyncRange, SyncRange};
use miden_node_proto::generated::miden::node::v2::{self, ErrorReason};
use miden_node_proto::{DecodeMessage, Verify};
use miden_node_store::{DatabaseError, RangeBelowRetention, RangeBeyondTip};
use miden_node_tracing::error;
use miden_node_utils::limiter::QueryParamLimiter;
use miden_protocol::account::AccountId;
use miden_protocol::block::BlockNumber;
use tonic::{Code, Status};
use tonic_types::{BadRequest, ErrorDetail, ErrorInfo, StatusExt};

const DOMAIN: &str = "miden.node.v2.NodeService";

/// Encodes the application error in the canonical gRPC status and rich status payload.
pub(in crate::server) fn status(
    code: Code,
    reason: ErrorReason,
    message: impl Into<String>,
    metadata: impl IntoIterator<Item = (&'static str, String)>,
    bad_request: Option<BadRequest>,
) -> Status {
    let metadata = metadata
        .into_iter()
        .map(|(key, value)| (key.to_owned(), value))
        .collect::<std::collections::HashMap<_, _>>();
    let mut details: Vec<ErrorDetail> =
        vec![ErrorInfo::new(reason.as_str_name(), DOMAIN, metadata).into()];
    details.extend(bad_request.map(ErrorDetail::from));
    Status::with_error_details_vec(code, message, details)
}

pub(super) fn simple(code: Code, reason: ErrorReason, message: impl Into<String>) -> Status {
    status(code, reason, message, [], None)
}

pub(super) fn invalid_request(field: &'static str) -> Status {
    let description = "Provide a valid value for this field.";
    status(
        Code::InvalidArgument,
        ErrorReason::InvalidRequest,
        "The request contains a missing or invalid field.",
        [("field", field.into())],
        Some(BadRequest::new(vec![tonic_types::FieldViolation::new(field, description)])),
    )
}

pub(super) fn check<Q: QueryParamLimiter>(field: &'static str, count: usize) -> tonic::Result<()> {
    Q::check(count).map_err(|_| {
        status(
            Code::OutOfRange,
            ErrorReason::RequestLimitExceeded,
            format!("Field {field} contains {count} entries and exceeds its limit of {}. Split the request into smaller batches.", Q::LIMIT),
            [
                ("field", field.into()),
                ("limit", Q::LIMIT.to_string()),
                ("actualCount", count.to_string()),
            ],
            None,
        )
    })
}

pub(super) fn invalid_sealed_inputs() -> Status {
    simple(
        Code::InvalidArgument,
        ErrorReason::InvalidSealedInputs,
        "Include nonempty sealed transaction inputs with the submission.",
    )
}

pub(super) fn missing_target() -> Status {
    simple(
        Code::InvalidArgument,
        ErrorReason::MissingTarget,
        "Specify the target block height.",
    )
}

pub(super) fn invalid_range(start: BlockNumber, target: BlockNumber) -> Status {
    status(
        Code::InvalidArgument,
        ErrorReason::InvalidRange,
        "The start block exceeds the target. Specify a valid block range.",
        [("fromBlock", start.to_string()), ("targetBlock", target.to_string())],
        None,
    )
}

pub(super) fn sync_range(range: Option<v2::SyncRange>) -> tonic::Result<SyncRange> {
    range
        .ok_or_else(|| invalid_request("range"))?
        .decode_fields()
        .map_err(|_| invalid_request("range"))?
        .verify()
        .map_err(|InvalidSyncRange::StartGreaterThanTarget { start, target }| {
            invalid_range(start, target)
        })
}

pub(super) fn future_target(err: &RangeBeyondTip) -> Status {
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

pub(super) fn history_unavailable(err: &RangeBelowRetention) -> Status {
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

pub(super) fn account_not_public(account: AccountId) -> Status {
    status(
        Code::FailedPrecondition,
        ErrorReason::AccountNotPublic,
        "This operation requires a public account.",
        [("accountId", account.to_string())],
        None,
    )
}

pub(super) fn internal(message: impl Into<String>) -> Status {
    simple(Code::Internal, ErrorReason::InternalError, message)
}

pub(super) fn log_internal(err: &(impl Error + 'static)) -> Status {
    error!(err, "Public RPC failed");
    internal("The node could not complete the request.")
}

pub(super) fn database(err: &DatabaseError) -> Status {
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

pub(super) fn upstream(err: &Status) -> Status {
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

#[derive(Clone, Copy)]
pub(in crate::server) enum Version {
    V1,
    V2,
}

impl Version {
    pub(super) fn database(self, err: &DatabaseError) -> Status {
        match self {
            Self::V1 => super::database_error_to_status(err),
            Self::V2 => database(err),
        }
    }

    pub(in crate::server) fn invalid(
        self,
        field: &'static str,
        legacy: impl FnOnce() -> Status,
    ) -> Status {
        match self {
            Self::V1 => legacy(),
            Self::V2 => invalid_request(field),
        }
    }

    pub(super) fn check<Q: QueryParamLimiter>(
        self,
        field: &'static str,
        count: usize,
    ) -> tonic::Result<()> {
        match self {
            Self::V1 => super::check::<Q>(count),
            Self::V2 => check::<Q>(field, count),
        }
    }

    pub(super) fn upstream(self, err: Status) -> Status {
        match self {
            Self::V1 => err,
            Self::V2 => upstream(&err),
        }
    }
}

impl Version {
    pub(in crate::server) fn internal(
        self,
        err: &(impl Error + 'static),
        legacy: impl FnOnce() -> Status,
    ) -> Status {
        match self {
            Self::V1 => legacy(),
            Self::V2 => log_internal(err),
        }
    }

    pub(super) fn invalid_proof(self, legacy: impl FnOnce() -> Status) -> Status {
        match self {
            Self::V1 => legacy(),
            Self::V2 => simple(
                Code::InvalidArgument,
                ErrorReason::InvalidProof,
                "Provide a valid proof for the submission.",
            ),
        }
    }

    pub(super) fn mempool(self, err: miden_node_block_producer::MempoolSubmissionError) -> Status {
        use miden_node_block_producer::MempoolSubmissionError as Rejection;
        if let Self::V1 = self {
            return err.into();
        }
        let (code, reason) = match err {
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
            Rejection::StateConflict(_) => (Code::Aborted, ErrorReason::TransactionStateConflict),
            Rejection::CapacityExceeded => {
                (Code::ResourceExhausted, ErrorReason::MempoolCapacityExceeded)
            },
            Rejection::MissingFee { .. } => (Code::InvalidArgument, ErrorReason::MissingFee),
            Rejection::ConsumesInflightFeeNotes { .. } => {
                (Code::InvalidArgument, ErrorReason::InflightFeeNote)
            },
            Rejection::InvalidFeeAsset { .. } => {
                (Code::InvalidArgument, ErrorReason::InvalidFeeAsset)
            },
            Rejection::BatchIdMismatch { .. } => (Code::InvalidArgument, ErrorReason::InvalidProof),
            Rejection::AuthenticationFailed(_) => {
                (Code::Aborted, ErrorReason::TransactionAuthenticationFailed)
            },
            Rejection::StoreStateReadFailed(err) => return database(&err),
            other => return log_internal(&other),
        };
        submission_reason(code, reason)
    }

    pub(super) fn validator(self, err: Status) -> Status {
        match (self, err.code()) {
            (Self::V1, _) => err,
            (Self::V2, Code::FailedPrecondition) => stale_key(),
            (Self::V2, _) => upstream(&err),
        }
    }

    pub(super) fn submission_upstream(self, err: Status, accepts_sealed_inputs: bool) -> Status {
        if let Self::V1 = self {
            return err;
        }
        let (code, reason) = match (err.code(), err.details()) {
            (Code::FailedPrecondition, []) if accepts_sealed_inputs => return stale_key(),
            (Code::InvalidArgument, [1]) => {
                (Code::FailedPrecondition, ErrorReason::TransactionExpired)
            },
            (Code::InvalidArgument, [2]) => (Code::Aborted, ErrorReason::TransactionStateConflict),
            (Code::InvalidArgument, [3]) => {
                (Code::ResourceExhausted, ErrorReason::MempoolCapacityExceeded)
            },
            (Code::InvalidArgument, [4]) => (Code::InvalidArgument, ErrorReason::MissingFee),
            (Code::InvalidArgument, [5]) => (Code::InvalidArgument, ErrorReason::InflightFeeNote),
            (Code::InvalidArgument, [6]) => (Code::InvalidArgument, ErrorReason::InvalidFeeAsset),
            (Code::InvalidArgument, [7]) => (Code::InvalidArgument, ErrorReason::InvalidProof),
            (Code::InvalidArgument, [8]) => {
                (Code::Aborted, ErrorReason::TransactionAuthenticationFailed)
            },
            _ => return upstream(&err),
        };
        submission_reason(code, reason)
    }
}

fn stale_key() -> Status {
    simple(
        Code::FailedPrecondition,
        ErrorReason::TransactionEncryptionKeyUnavailable,
        "Fetch the current key with GetTransactionEncryptionKey and seal the inputs again.",
    )
}

fn submission_reason(code: Code, reason: ErrorReason) -> Status {
    let message = match reason {
        ErrorReason::TransactionExpired => {
            return status(
                code,
                reason,
                "The submission has expired. Build a new submission with a later expiration.",
                [("expirationBlock", String::new()), ("expirationLimit", String::new())],
                None,
            );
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
    use miden_node_proto::prost::Message;
    use tonic::Code;
    use tonic_types::{BadRequest, FieldViolation, pb};

    #[rstest::rstest]
    #[case::capacity(tonic::Status::with_details(Code::InvalidArgument, "backend diagnostic", vec![3].into()), Code::ResourceExhausted, "MEMPOOL_CAPACITY_EXCEEDED")]
    #[case::opaque(
        tonic::Status::invalid_argument("backend diagnostic"),
        Code::InvalidArgument,
        "UPSTREAM_REQUEST_REJECTED"
    )]
    #[case::wrong_outer_code(tonic::Status::with_details(Code::Internal, "backend diagnostic", vec![3].into()), Code::Internal, "INTERNAL_ERROR")]
    #[case::stale_key(
        tonic::Status::failed_precondition("backend diagnostic"),
        Code::FailedPrecondition,
        "TRANSACTION_ENCRYPTION_KEY_UNAVAILABLE"
    )]
    fn downstream_submission_errors_expose_safe_recovery_information(
        #[case] downstream: tonic::Status,
        #[case] code: Code,
        #[case] reason: &str,
    ) {
        let v1 = super::Version::V1.submission_upstream(downstream.clone(), true);
        let v2 = super::Version::V2.submission_upstream(downstream.clone(), true);
        assert_eq!(v1.message(), downstream.message());
        assert_eq!(v1.details(), downstream.details());
        assert_eq!(v2.code(), code);
        assert!(!v2.message().contains("backend diagnostic"));
        crate::tests::error_info(&v2, reason);
    }

    #[test]
    fn v2_error_wire_format() {
        let status = super::status(
            Code::InvalidArgument,
            super::ErrorReason::InvalidRequest,
            "The request is invalid.",
            [("field", "note_ids".into())],
            Some(BadRequest::new(vec![FieldViolation::new("note_ids", "Invalid note ID")])),
        );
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
