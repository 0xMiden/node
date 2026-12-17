pub use miden_node_grpc_error_macro::GrpcError;
pub use miden_protobuf::{ConversionError, ConversionResultExt};
use tonic_types::StatusExt;

use crate::generated::miden::node::v2::ErrorReason;

#[cfg(test)]
mod test_macro;

/// The `google.rpc.ErrorInfo` domain of the structured errors returned by the v2 node RPC service.
pub const NODE_V2_ERROR_DOMAIN: &str = "miden.node.v2.NodeService";

/// Converts a method failure to the legacy status for its v1 endpoint.
pub trait IntoV1Status {
    fn into_v1_status(self) -> tonic::Status;
}

/// Converts a method failure to a v2 status with structured error details.
pub trait IntoV2Status {
    fn into_v2_status(self) -> tonic::Status;
}

// Legacy-only handlers already produce method-specific status details.
impl IntoV1Status for tonic::Status {
    fn into_v1_status(self) -> tonic::Status {
        self
    }
}

impl IntoV1Status for std::convert::Infallible {
    fn into_v1_status(self) -> tonic::Status {
        match self {}
    }
}

impl IntoV2Status for std::convert::Infallible {
    fn into_v2_status(self) -> tonic::Status {
        match self {}
    }
}

impl ErrorReason {
    /// Returns the reason in the `google.rpc.ErrorInfo` detail of a v2 node RPC error.
    ///
    /// Returns `None` when the status has no error info, belongs to another domain, or names a
    /// reason this version does not define.
    pub fn from_status(status: &tonic::Status) -> Option<Self> {
        let info = status.get_details_error_info()?;
        if info.domain != NODE_V2_ERROR_DOMAIN {
            return None;
        }
        Self::from_str_name(&info.reason)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use rstest::rstest;
    use tonic::{Code, Status};
    use tonic_types::{ErrorDetails, StatusExt};

    use super::{ErrorReason, NODE_V2_ERROR_DOMAIN};

    fn status_with_error_info(reason: &str, domain: &str) -> Status {
        Status::with_error_details(
            Code::Aborted,
            "rejected",
            ErrorDetails::with_error_info(reason, domain, HashMap::new()),
        )
    }

    #[rstest]
    #[case::node_reason(
        status_with_error_info("TRANSACTION_ALREADY_PENDING", NODE_V2_ERROR_DOMAIN),
        Some(ErrorReason::TransactionAlreadyPending)
    )]
    #[case::other_domain(
        status_with_error_info("TRANSACTION_ALREADY_PENDING", "example.com"),
        None
    )]
    #[case::unknown_reason(status_with_error_info("NOT_A_REASON", NODE_V2_ERROR_DOMAIN), None)]
    #[case::no_error_info(Status::aborted("rejected"), None)]
    fn reason_is_read_only_from_node_error_info(
        #[case] status: Status,
        #[case] expected: Option<ErrorReason>,
    ) {
        assert_eq!(ErrorReason::from_status(&status), expected);
    }
}
