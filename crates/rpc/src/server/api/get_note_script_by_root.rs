use miden_node_proto::errors::{IntoV1Status, IntoV2Status};
use miden_node_proto::{DecodeMessage, generated as proto};
use miden_node_tracing::{debug, instrument, miden_span_record};
use miden_protocol::Word;
use miden_protocol::note::NoteScript;
use tonic::Status;

use super::error_codes::GetNoteScriptByRootErrorCode;
use super::{RpcService, v2_error};

#[tonic::async_trait]
impl proto::server::miden_node_v1_node_service::GetNoteScriptByRoot for RpcService {
    type Error = NoteScriptError;
    type Input = Word;
    type Output = Option<NoteScript>;

    fn decode(
        request: proto::miden::node::v1::GetNoteScriptByRootRequest,
    ) -> Result<Self::Input, Self::Error> {
        Ok(request.decode_fields().map_err(NoteScriptError::Invalid)?.root)
    }

    fn encode(
        output: Self::Output,
    ) -> Result<proto::miden::node::v1::GetNoteScriptByRootResponse, Self::Error> {
        Ok(proto::miden::node::v1::GetNoteScriptByRootResponse { script: output.map(Into::into) })
    }

    #[instrument(name = "get_note_script_by_root")]
    async fn handle(
        &self,
        request: Self::Input,
        _metadata: &tonic::metadata::MetadataMap,
        _extensions: &tonic::codegen::http::Extensions,
    ) -> Result<Self::Output, Self::Error> {
        miden_span_record!(script.root = request);

        debug!("Getting note script by root", script.root = request);

        let script = self.state.read(move |view| view.select_note_script_by_root(request)).await?;

        Ok(script)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum NoteScriptError {
    #[error(transparent)]
    Invalid(miden_node_proto::errors::ConversionError),
    #[error(transparent)]
    Database(#[from] miden_node_store::DatabaseError),
}

impl IntoV1Status for NoteScriptError {
    fn into_v1_status(self) -> Status {
        match self {
            Self::Invalid(err) => {
                GetNoteScriptByRootErrorCode::DeserializationFailed.invalid_argument(err)
            },
            Self::Database(err) => super::database_error_to_status(&err),
        }
    }
}

impl IntoV2Status for NoteScriptError {
    fn into_v2_status(self) -> Status {
        match self {
            Self::Invalid(_) => v2_error::invalid_request("root"),
            Self::Database(err) => v2_error::database(&err),
        }
        .into_v2_status()
    }
}
