pub use miden_node_grpc_error_macro::GrpcError;
pub use miden_protobuf::{ConversionError, ConversionResultExt};

#[cfg(test)]
mod test_macro;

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
