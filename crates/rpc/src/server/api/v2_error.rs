use tonic::{Code, Status};
use tonic_types::{BadRequest, ErrorDetail, ErrorInfo, StatusExt};

const DOMAIN: &str = "miden.node.v2.NodeService";

/// Encodes the application error in the canonical gRPC status and rich status payload.
pub(in crate::server) fn status(
    code: Code,
    reason: &'static str,
    message: impl Into<String>,
    metadata: impl IntoIterator<Item = (&'static str, String)>,
    bad_request: Option<BadRequest>,
) -> Status {
    let metadata = metadata
        .into_iter()
        .map(|(key, value)| (key.to_owned(), value))
        .collect::<std::collections::HashMap<_, _>>();
    let mut details: Vec<ErrorDetail> = vec![ErrorInfo::new(reason, DOMAIN, metadata).into()];
    details.extend(bad_request.map(ErrorDetail::from));
    Status::with_error_details_vec(code, message, details)
}

#[cfg(test)]
mod tests {
    use miden_node_proto::prost::Message;
    use tonic::Code;
    use tonic_types::{BadRequest, FieldViolation, pb};

    #[test]
    fn v2_error_wire_format() {
        let status = super::status(
            Code::InvalidArgument,
            "INVALID_REQUEST",
            "The request is invalid.",
            [("field", "note_ids".into())],
            Some(BadRequest::new(vec![FieldViolation::new(
                "note_ids",
                "Invalid note ID",
            )])),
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
