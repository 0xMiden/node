use miden_node_proto::errors::{IntoV1Status, IntoV2Status};
use miden_node_proto::generated::miden::node::v1::CommittedNote;
use miden_node_proto::{DecodeMessage, generated as proto};
use miden_node_store::NoteRecord;
use miden_node_tracing::{debug, instrument, miden_span_record};
use miden_node_utils::limiter::{QueryLimitError, QueryParamLimiter, QueryParamNoteIdLimit};
use miden_protocol::note::NoteId;
use tonic::Status;

use super::error_codes::GetNotesByIdErrorCode;
use super::{RpcService, v2_error};

#[tonic::async_trait]
impl proto::server::miden_node_v1_node_service::GetNotesById for RpcService {
    type Error = NotesError;
    type Input = proto::miden::node::v1::DecodedGetNotesByIdRequest;
    type Output = Vec<CommittedNote>;

    fn decode(
        request: proto::miden::node::v1::GetNotesByIdRequest,
    ) -> Result<Self::Input, Self::Error> {
        let count = request.note_ids.len();
        QueryParamNoteIdLimit::check(count).map_err(|err| NotesError::Limit { count, err })?;
        request.decode_fields().map_err(NotesError::Invalid)
    }

    fn encode(
        notes: Self::Output,
    ) -> Result<proto::miden::node::v1::GetNotesByIdResponse, Self::Error> {
        Ok(proto::miden::node::v1::GetNotesByIdResponse { notes })
    }

    #[instrument(name = "get_notes_by_id")]
    async fn handle(
        &self,
        request: Self::Input,
        _metadata: &tonic::metadata::MetadataMap,
        _extensions: &tonic::codegen::http::Extensions,
    ) -> Result<Self::Output, Self::Error> {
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
            .await?
            .into_iter()
            .map(note_record_to_proto)
            .collect();

        Ok(notes)
    }
}

// HELPERS
// ================================================================================================

fn note_record_to_proto(note: NoteRecord) -> proto::miden::node::v1::CommittedNote {
    let details_commitment = Some(note.details_commitment.into());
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
    proto::miden::node::v1::CommittedNote {
        inclusion_proof,
        note,
        details_commitment,
    }
}

#[derive(Debug, thiserror::Error)]
pub enum NotesError {
    #[error(transparent)]
    Invalid(miden_node_proto::errors::ConversionError),
    #[error(transparent)]
    Database(#[from] miden_node_store::DatabaseError),
    #[error("{err}")]
    Limit { count: usize, err: QueryLimitError },
}

impl IntoV1Status for NotesError {
    fn into_v1_status(self) -> Status {
        match self {
            Self::Invalid(err) => {
                GetNotesByIdErrorCode::DeserializationFailed.invalid_argument(err)
            },
            Self::Database(err) => super::database_error_to_status(&err),
            Self::Limit { err, .. } => super::out_of_range_error(err),
        }
    }
}

impl IntoV2Status for NotesError {
    fn into_v2_status(self) -> Status {
        match self {
            Self::Invalid(_) => v2_error::invalid_request("note_ids"),
            Self::Database(err) => v2_error::database(&err),
            Self::Limit { count, .. } => {
                v2_error::limit_exceeded("note_ids", count, QueryParamNoteIdLimit::LIMIT)
            },
        }
        .into_v2_status()
    }
}
