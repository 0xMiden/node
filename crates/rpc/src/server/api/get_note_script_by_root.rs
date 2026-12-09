use miden_node_proto::{DecodeMessage, generated as proto};
use miden_node_tracing::{debug, instrument, miden_span_record};
use miden_protocol::Word;
use miden_protocol::note::NoteScript;

use super::RpcService;
use super::error_codes::GetNoteScriptByRootErrorCode;
use super::v2_error::Version;

#[tonic::async_trait]
impl proto::server::miden_node_v1_node_service::GetNoteScriptByRoot for RpcService {
    type Input = Word;
    type Output = Option<NoteScript>;

    fn decode(
        request: proto::miden::node::v1::GetNoteScriptByRootRequest,
    ) -> tonic::Result<Self::Input> {
        Self::decode_get_note_script_by_root(request, Version::V1)
    }

    fn encode(
        output: Self::Output,
    ) -> tonic::Result<proto::miden::node::v1::GetNoteScriptByRootResponse> {
        Ok(proto::miden::node::v1::GetNoteScriptByRootResponse { script: output.map(Into::into) })
    }

    #[instrument(name = "get_note_script_by_root")]
    async fn handle(
        &self,
        request: Self::Input,
        _metadata: &tonic::metadata::MetadataMap,
        _extensions: &tonic::codegen::http::Extensions,
    ) -> tonic::Result<Self::Output> {
        self.handle_get_note_script_by_root(request, _metadata, Version::V1).await
    }
}

impl RpcService {
    pub(super) fn decode_get_note_script_by_root(
        request: proto::miden::node::v1::GetNoteScriptByRootRequest,
        version: Version,
    ) -> tonic::Result<Word> {
        Ok(request
            .decode_fields()
            .map_err(|err| {
                version.invalid("root", || {
                    GetNoteScriptByRootErrorCode::DeserializationFailed.invalid_argument(err)
                })
            })?
            .root)
    }

    #[instrument(name = "get_note_script_by_root_read")]
    pub(super) async fn handle_get_note_script_by_root(
        &self,
        request: Word,
        _metadata: &tonic::metadata::MetadataMap,
        version: Version,
    ) -> tonic::Result<Option<NoteScript>> {
        miden_span_record!(script.root = request);

        debug!("Getting note script by root", script.root = request);

        let script = self
            .state
            .read(move |view| view.select_note_script_by_root(request))
            .await
            .map_err(|err| version.database(&err))?;

        Ok(script)
    }
}
