use miden_node_proto::generated as proto;
use miden_node_proto::generated::miden::node::v2::ErrorReason;
use miden_node_tracing::{debug, instrument, miden_span_record};
use miden_protocol::Word;
use tonic::Request;

use super::v2_error::{self, Version};
use super::{RpcBackend, RpcService};

#[tonic::async_trait]
impl proto::server::miden_node_v1_node_service::GetNetworkNoteStatus for RpcService {
    type Input = miden_protocol::note::NoteId;
    type Output = proto::miden::node::v1::GetNetworkNoteStatusResponse;

    fn decode(
        request: proto::miden::node::v1::GetNetworkNoteStatusRequest,
    ) -> tonic::Result<Self::Input> {
        Self::decode_get_network_note_status(request, Version::V1)
    }

    fn encode(
        output: Self::Output,
    ) -> tonic::Result<proto::miden::node::v1::GetNetworkNoteStatusResponse> {
        Ok(output)
    }

    #[instrument(name = "get_network_note_status")]
    async fn handle(
        &self,
        request: Self::Input,
        metadata: &tonic::metadata::MetadataMap,
        _extensions: &tonic::codegen::http::Extensions,
    ) -> tonic::Result<Self::Output> {
        self.handle_get_network_note_status(request, metadata, Version::V1).await
    }
}

impl RpcService {
    pub(super) fn decode_get_network_note_status(
        request: proto::miden::node::v1::GetNetworkNoteStatusRequest,
        version: Version,
    ) -> tonic::Result<miden_protocol::note::NoteId> {
        let note_id_digest: Word = request
            .note_id
            .ok_or_else(|| {
                version.invalid("note_id", || tonic::Status::invalid_argument("missing note ID"))
            })?
            .id
            .as_ref()
            .ok_or_else(|| {
                version.invalid("note_id", || {
                    tonic::Status::invalid_argument("missing note ID digest")
                })
            })?
            .try_into()
            .map_err(|_| {
                version.invalid("note_id", || {
                    tonic::Status::invalid_argument("invalid note ID digest")
                })
            })?;
        Ok(miden_protocol::note::NoteId::from_raw(note_id_digest))
    }

    #[instrument(name = "get_network_note_status_read")]
    pub(super) async fn handle_get_network_note_status(
        &self,
        request: miden_protocol::note::NoteId,
        metadata: &tonic::metadata::MetadataMap,
        version: Version,
    ) -> tonic::Result<proto::miden::node::v1::GetNetworkNoteStatusResponse> {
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
                    return Err(version.upstream(tonic::Status::unavailable(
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
                    .await
                    .map_err(|err| match (version, err.code()) {
                        (Version::V2, tonic::Code::NotFound) => v2_error::simple(
                            tonic::Code::NotFound,
                            ErrorReason::NetworkNoteNotFound,
                            "The node is not tracking this network note.",
                        ),
                        _ => version.upstream(err),
                    })?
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
                .await
                .map_err(|err| match (version, err.code()) {
                    (Version::V2, tonic::Code::NotFound) => v2_error::simple(
                        tonic::Code::NotFound,
                        ErrorReason::NetworkNoteNotFound,
                        "The node is not tracking this network note.",
                    ),
                    _ => version.upstream(err),
                })?
                .into_inner(),
        };

        Ok(response)
    }
}
