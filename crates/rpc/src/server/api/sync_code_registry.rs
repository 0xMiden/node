use std::num::NonZeroUsize;
use std::sync::Arc;

use miden_node_code_registry::CommittedCodePatch;
use miden_node_proto::domain::block::SyncRange;
use miden_node_proto::generated::miden::node::v2;
use miden_node_proto::generated::server::miden_node_v2_node_service;
use miden_node_proto::prost::Message;
use miden_node_store::State;
use miden_node_store::read::Page;
use miden_node_tracing::{instrument, miden_span_record};
use miden_node_utils::limiter::MAX_RESPONSE_PAYLOAD_BYTES;
use miden_protocol::block::BlockNumber;

use super::stream_settings::SEND_TIMEOUT;
use super::sync_stream::{PageSource, SyncResponseStream, SyncStream};
use super::{RpcService, SyncError};

#[tonic::async_trait]
impl miden_node_v2_node_service::SyncCodeRegistry for RpcService {
    type Error = SyncError;
    type Input = SyncRange;
    type Item = CommittedCodePatch;
    type ItemStream = SyncResponseStream<Self::Item>;

    fn decode(request: v2::SyncCodeRegistryRequest) -> Result<Self::Input, Self::Error> {
        super::sync_range(request.range)
    }

    fn encode(item: Self::Item) -> Result<v2::SyncCodeRegistryResponse, Self::Error> {
        let response = v2::SyncCodeRegistryResponse {
            code_patch: Some((&item.patch).into()),
            block_num: item.block_num.as_u32(),
            code_tree_root: Some(item.root.as_word().into()),
        };
        if response.encoded_len() > MAX_RESPONSE_PAYLOAD_BYTES {
            return Err(SyncError::CodePatchTooLarge);
        }
        Ok(response)
    }

    #[instrument(name = "sync_code_registry", err)]
    async fn handle(
        &self,
        range: Self::Input,
        _metadata: &tonic::metadata::MetadataMap,
        _extensions: &tonic::codegen::http::Extensions,
    ) -> Result<Self::ItemStream, Self::Error> {
        miden_span_record!(block_range.from = range.from_exclusive, block_range.to = range.target,);
        let source = CodePatchPageSource { state: Arc::clone(&self.state), range };
        // A single patch can occupy 2 MiB.
        SyncStream::new(source, NonZeroUsize::MIN, SEND_TIMEOUT).start().await
    }
}

struct CodePatchPageSource {
    state: Arc<State>,
    range: SyncRange,
}

impl PageSource for CodePatchPageSource {
    type Item = CommittedCodePatch;
    type Cursor = BlockNumber;

    async fn fetch_page(
        &self,
        cursor: Option<Self::Cursor>,
    ) -> Result<Page<Self::Item, Self::Cursor>, SyncError> {
        let range = self.range;
        self.state
            .read(move |view| {
                view.snapshot().check_range_within_tip(&(range.target..=range.target))?;
                let Some(blocks) = range.database_range() else {
                    return Ok(Page { items: Vec::new(), next: None });
                };
                view.block_code_patches_page(blocks, cursor, NonZeroUsize::MIN)
            })
            .await
            .map_err(Into::into)
    }
}
