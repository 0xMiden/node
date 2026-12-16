use miden_node_proto::generated::miden::node::v1::CommittedNote;
use miden_node_proto::{DecodeMessage, generated as proto};
use miden_node_store::NoteRecord;
use miden_node_tracing::{debug, instrument, miden_span_record};
use miden_node_utils::limiter::QueryParamNoteIdLimit;
use miden_protocol::note::NoteId;

use super::RpcService;
use super::error_codes::GetNotesByIdErrorCode;
use super::v2_error::Version;

#[tonic::async_trait]
impl proto::server::miden_node_v1_node_service::GetNotesById for RpcService {
    type Input = proto::miden::node::v1::DecodedGetNotesByIdRequest;
    type Output = Vec<CommittedNote>;

    fn decode(request: proto::miden::node::v1::GetNotesByIdRequest) -> tonic::Result<Self::Input> {
        Self::decode_get_notes_by_id(request, Version::V1)
    }

    fn encode(notes: Self::Output) -> tonic::Result<proto::miden::node::v1::GetNotesByIdResponse> {
        Ok(proto::miden::node::v1::GetNotesByIdResponse { notes })
    }

    #[instrument(name = "get_notes_by_id")]
    async fn handle(
        &self,
        request: Self::Input,
        _metadata: &tonic::metadata::MetadataMap,
        _extensions: &tonic::codegen::http::Extensions,
    ) -> tonic::Result<Self::Output> {
        self.handle_get_notes_by_id(request, _metadata, Version::V1).await
    }
}

// HELPERS
// ================================================================================================

fn note_record_to_proto(note: NoteRecord) -> proto::miden::node::v1::CommittedNote {
    let inclusion_proof = Some(proto::note::NoteInclusionProof {
        note_id: Some(note.note_id.into()),
        block_num: Some(note.block_num.into()),
        note_index_in_block: note.note_index.leaf_index_value().into(),
        inclusion_path: Some(note.inclusion_path.into()),
    });
    let note = Some(proto::note::Note {
        metadata: Some(note.metadata.into_partial_metadata().into()),
        note_details: note.details.map(Into::into),
        note_attachments: Some(note.attachments.into()),
    });
    proto::miden::node::v1::CommittedNote { inclusion_proof, note }
}

impl RpcService {
    pub(super) fn decode_get_notes_by_id(
        request: proto::miden::node::v1::GetNotesByIdRequest,
        version: Version,
    ) -> tonic::Result<proto::miden::node::v1::DecodedGetNotesByIdRequest> {
        version.check::<QueryParamNoteIdLimit>("note_ids", request.note_ids.len())?;
        request.decode_fields().map_err(|err| {
            version.invalid("note_ids", || {
                GetNotesByIdErrorCode::DeserializationFailed.invalid_argument(err)
            })
        })
    }

    #[instrument(name = "get_notes_by_id_read")]
    pub(super) async fn handle_get_notes_by_id(
        &self,
        request: proto::miden::node::v1::DecodedGetNotesByIdRequest,
        _metadata: &tonic::metadata::MetadataMap,
        version: Version,
    ) -> tonic::Result<Vec<CommittedNote>> {
        let note_ids: Vec<NoteId> = request.note_ids.verify_infallible();
        miden_span_record!(
            note.ids = &note_ids[..note_ids.len().min(10)],
            note.count = note_ids.len()
        );
        debug!(
            "Getting notes by ID",
            note.ids = &note_ids[..note_ids.len().min(10)],
            note.count = note_ids.len()
        );

        let notes = self
            .state
            .read(move |view| view.select_notes_by_id(&note_ids))
            .await
            .map_err(|err| version.database(&err))?
            .into_iter()
            .map(note_record_to_proto)
            .collect();

        Ok(notes)
    }
}
