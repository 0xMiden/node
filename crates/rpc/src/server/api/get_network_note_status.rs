use miden_node_proto::errors::{IntoV1Status, IntoV2Status};
use miden_node_proto::generated as proto;
use miden_node_proto::generated::miden::node::v2::ErrorReason;
use miden_node_tracing::{debug, instrument, miden_span_record};
use miden_protocol::Word;
use tonic::{Request, Status};

use super::{RpcBackend, RpcService, v2_error};

#[tonic::async_trait]
impl proto::server::miden_node_v1_node_service::GetNetworkNoteStatus for RpcService {
    type Error = NetworkNoteError;
    type Input = miden_protocol::note::NoteId;
    type Output = proto::miden::node::v1::GetNetworkNoteStatusResponse;

    fn decode(
        request: proto::miden::node::v1::GetNetworkNoteStatusRequest,
    ) -> Result<Self::Input, Self::Error> {
        let note_id_digest: Word = request
            .note_id
            .ok_or(NetworkNoteError::Invalid("missing note ID"))?
            .id
            .as_ref()
            .ok_or(NetworkNoteError::Invalid("missing note ID digest"))?
            .try_into()
            .map_err(|_| NetworkNoteError::Invalid("invalid note ID digest"))?;
        Ok(miden_protocol::note::NoteId::from_raw(note_id_digest))
    }

    fn encode(
        output: Self::Output,
    ) -> Result<proto::miden::node::v1::GetNetworkNoteStatusResponse, Self::Error> {
        Ok(output)
    }

    #[instrument(name = "get_network_note_status")]
    async fn handle(
        &self,
        request: Self::Input,
        metadata: &tonic::metadata::MetadataMap,
        _extensions: &tonic::codegen::http::Extensions,
    ) -> Result<Self::Output, Self::Error> {
        let original_accept_header = metadata.get(http::header::ACCEPT.as_str()).cloned();

        let note_id = request;
        miden_span_record!(note.id = note_id);

        debug!("Getting network note status", note.id = note_id);

        let mut forwarded_request = Request::new(proto::note::NoteId::from(note_id.as_word()));
        if let Some(accept) = original_accept_header {
            forwarded_request.metadata_mut().insert(http::header::ACCEPT.as_str(), accept);
        }

        let response = match &self.backend {
            RpcBackend::Sequencer { .. } => {
                let Some(ntx_builder) = &self.ntx_builder else {
                    return Err(NetworkNoteError::Upstream(Status::unavailable(
                        "Network transaction builder is not enabled",
                    )));
                };

                let response = ntx_builder
                    .clone()
                    .get_network_note_status(forwarded_request.map(|note_id| {
                        proto::miden::ntx_builder::v1::GetNetworkNoteStatusRequest {
                            note_id: Some(note_id),
                        }
                    }))
                    .await?
                    .into_inner();
                proto::miden::node::v1::GetNetworkNoteStatusResponse {
                    status: response.status,
                    last_error: response.last_error,
                    attempt_count: response.attempt_count,
                    last_attempt_block_num: response.last_attempt_block_num,
                    sponsorships: response.sponsorships,
                }
            },
            RpcBackend::FullNode { source_rpc, .. } => source_rpc
                .as_ref()
                .clone()
                .get_network_note_status(forwarded_request.map(|note_id| {
                    proto::miden::node::v1::GetNetworkNoteStatusRequest { note_id: Some(note_id) }
                }))
                .await?
                .into_inner(),
        };

        Ok(response)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum NetworkNoteError {
    #[error("{0}")]
    Invalid(&'static str),
    #[error(transparent)]
    Upstream(#[from] Status),
}

impl IntoV1Status for NetworkNoteError {
    fn into_v1_status(self) -> Status {
        match self {
            Self::Invalid(message) => Status::invalid_argument(message),
            Self::Upstream(err) => err,
        }
    }
}

impl IntoV2Status for NetworkNoteError {
    fn into_v2_status(self) -> Status {
        match self {
            Self::Invalid(_) => v2_error::invalid_request("note_id"),
            Self::Upstream(err) if err.code() == tonic::Code::NotFound => v2_error::simple(
                tonic::Code::NotFound,
                ErrorReason::NetworkNoteNotFound,
                "The node is not tracking this network note.",
            ),
            Self::Upstream(err) => v2_error::upstream(&err),
        }
        .into_v2_status()
    }
}
