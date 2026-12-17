use miden_node_code_registry::merge_code_forests;
use miden_node_proto::domain::block::SyncRange;
use miden_node_proto::generated::miden::node::v2;
use miden_node_proto::generated::server::miden_node_v2_node_service;
use miden_node_store::DatabaseError;
use miden_node_tracing::{instrument, miden_span_record};
use miden_protocol::block::BlockCodePatch;

use super::{RpcService, SyncError};

#[tonic::async_trait]
impl miden_node_v2_node_service::SyncCodeRegistry for RpcService {
    type Error = SyncError;
    type Input = SyncRange;
    type Output = BlockCodePatch;

    fn decode(request: v2::SyncCodeRegistryRequest) -> Result<Self::Input, Self::Error> {
        super::sync_range(request.range)
    }

    fn encode(patch: Self::Output) -> Result<v2::SyncCodeRegistryResponse, Self::Error> {
        Ok(v2::SyncCodeRegistryResponse { code_patch: Some((&patch).into()) })
    }

    #[instrument(name = "sync_code_registry", err)]
    async fn handle(
        &self,
        range: Self::Input,
        _metadata: &tonic::metadata::MetadataMap,
        _extensions: &tonic::codegen::http::Extensions,
    ) -> Result<Self::Output, Self::Error> {
        miden_span_record!(block_range.from = range.from_exclusive, block_range.to = range.target,);
        self.state
            .read(move |view| {
                view.snapshot()
                    .check_range_within_tip(&(range.target..=range.target))
                    .map_err(DatabaseError::from)?;
                let Some(blocks) = range.database_range() else {
                    return Ok(BlockCodePatch::default());
                };
                let patches = view.select_block_code_patches(blocks)?;
                match patches.as_slice() {
                    [] => Ok(BlockCodePatch::default()),
                    [patch] => Ok(patch.clone()),
                    _ => Ok(merge_code_forests(patches.iter().map(|patch| patch.mast().as_ref()))?),
                }
            })
            .await
    }
}
