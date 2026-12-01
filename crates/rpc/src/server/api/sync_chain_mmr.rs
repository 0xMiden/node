use miden_node_proto::generated as proto;
use miden_node_proto::generated::miden::node::v1;
use miden_node_store::StateSyncError;
use miden_node_store::state::StateView;
use miden_node_tracing::{debug, instrument};
use miden_protocol::block::BlockNumber;

use super::RpcService;
use super::error_codes::{SyncChainMmrErrorCode, internal_error, log_internal_error};

#[tonic::async_trait]
impl proto::server::miden_node_v1_node_service::SyncChainMmr for RpcService {
    type Input = proto::miden::node::v1::SyncChainMmrRequest;
    type Output = proto::miden::node::v1::SyncChainMmrResponse;

    fn decode(request: proto::miden::node::v1::SyncChainMmrRequest) -> tonic::Result<Self::Input> {
        Ok(request)
    }

    fn encode(output: Self::Output) -> tonic::Result<proto::miden::node::v1::SyncChainMmrResponse> {
        Ok(output)
    }

    #[instrument(
        name = "sync_chain_mmr",
        fields(
            current_client_block_height = request.current_client_block_height,
            finality_level = request.finality_level()
        ),
    )]
    async fn handle(
        &self,
        request: Self::Input,
        _metadata: &tonic::metadata::MetadataMap,
        _extensions: &tonic::codegen::http::Extensions,
    ) -> tonic::Result<Self::Output> {
        debug!("Syncing chain MMR");

        let current_client_block_height = BlockNumber::from(request.current_client_block_height);

        let sync_target = self.chain_mmr_tip(request.finality_level());

        if current_client_block_height > sync_target {
            return Err(SyncChainMmrErrorCode::FutureBlock.invalid_argument(format!(
                "start block is not known: current client block height {current_client_block_height} is greater than chain tip {sync_target}"
            )));
        }

        checkpoint_response(&self.state.view(), current_client_block_height, sync_target).await
    }
}

impl RpcService {
    // Resolve the tip before taking the view so the snapshot includes the selected height.
    fn chain_mmr_tip(&self, finality: v1::FinalityLevel) -> BlockNumber {
        match finality {
            v1::FinalityLevel::Committed | v1::FinalityLevel::Unspecified => {
                self.state.committed_tip()
            },
            v1::FinalityLevel::Proven => self.state.proven_tip(),
        }
    }
}

#[tonic::async_trait]
impl proto::server::miden_node_v1_node_service::SyncChainMmrV2 for RpcService {
    type Input = v1::SyncChainMmrV2Request;
    type Output = v1::SyncChainMmrV2Response;

    fn decode(request: v1::SyncChainMmrV2Request) -> tonic::Result<Self::Input> {
        v1::FinalityLevel::try_from(request.finality_level).map_err(|_| {
            tonic::Status::invalid_argument(format!(
                "unknown finality level {}",
                request.finality_level
            ))
        })?;
        Ok(request)
    }

    fn encode(output: Self::Output) -> tonic::Result<v1::SyncChainMmrV2Response> {
        Ok(output)
    }

    #[instrument(name = "sync_chain_mmr_v2", fields(
        current_client_block_height = request.current_client_block_height,
        finality_level = request.finality_level(),
    ))]
    async fn handle(
        &self,
        request: Self::Input,
        _metadata: &tonic::metadata::MetadataMap,
        _extensions: &tonic::codegen::http::Extensions,
    ) -> tonic::Result<Self::Output> {
        let tip = self.chain_mmr_tip(request.finality_level());
        let target = request.target_height.map_or(tip, BlockNumber::from);
        let start = BlockNumber::from(request.current_client_block_height);
        if start > target || target > tip {
            return Err(SyncChainMmrErrorCode::FutureBlock.invalid_argument(format!(
                "expected start <= target <= selected tip, got {start}, {target}, {tip}"
            )));
        }
        let view = self.state.view();
        let checkpoint = view
            .first_validator_transition(start, target)
            .await
            .map_err(|err| log_internal_error(&err))?
            .unwrap_or(target);
        let response = checkpoint_response(&view, start, checkpoint).await?;
        Ok(v1::SyncChainMmrV2Response {
            block_range: response.block_range,
            mmr_delta: response.mmr_delta,
            block_header: response.block_header,
            block_signatures: response.block_signatures,
            protocol_config: response.protocol_config,
            target_height: target.as_u32(),
        })
    }
}

/// Builds the sync payload for a single range using the header at its end.
async fn checkpoint_response(
    view: &StateView,
    current_client_block_height: BlockNumber,
    sync_target: BlockNumber,
) -> tonic::Result<v1::SyncChainMmrResponse> {
    let block_range = current_client_block_height..=sync_target;
    let (mmr_delta, block_header, block_signatures) =
        view.sync_chain_mmr(block_range.clone()).await.map_err(|err| match err {
            StateSyncError::RangeBeyondTip(_) => {
                SyncChainMmrErrorCode::FutureBlock.invalid_argument(err)
            },
            _ => log_internal_error(&err),
        })?;

    let protocol_config_required = if current_client_block_height == BlockNumber::GENESIS {
        true
    } else if current_client_block_height == sync_target {
        false
    } else {
        let commitment_at_start = view
            .get_protocol_config_commitment_at(current_client_block_height)
            .await
            .map_err(|err| log_internal_error(&err))?;
        let commitment_at_start = commitment_at_start.ok_or_else(|| {
            internal_error("starting protocol configuration activation is missing")
        })?;
        commitment_at_start != block_header.protocol_config_commitment()
    };

    let protocol_config = if protocol_config_required {
        Some(super::load_protocol_config(view, &block_header).await?.into())
    } else {
        None
    };

    Ok(proto::miden::node::v1::SyncChainMmrResponse {
        protocol_config,
        block_range: Some(proto::miden::node::v1::BlockRange {
            block_from: block_range.start().as_u32(),
            block_to: block_range.end().as_u32(),
        }),
        mmr_delta: Some(mmr_delta.into()),
        block_header: Some(block_header.into()),
        block_signatures: block_signatures.as_signatures().iter().map(Into::into).collect(),
    })
}
