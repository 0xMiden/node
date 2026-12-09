use miden_node_proto::generated as proto;
use miden_node_store::DatabaseError;
use miden_node_tracing::{debug, instrument};
use miden_protocol::block::BlockNumber;

use super::v2_error::{self, Version};
use super::{GetBlockHeaderError, RpcService};

#[tonic::async_trait]
impl proto::server::miden_node_v1_node_service::GetBlockHeaderByNumber for RpcService {
    type Input = proto::miden::node::v1::GetBlockHeaderByNumberRequest;
    type Output = proto::miden::node::v1::GetBlockHeaderByNumberResponse;

    fn decode(
        request: proto::miden::node::v1::GetBlockHeaderByNumberRequest,
    ) -> tonic::Result<Self::Input> {
        Ok(request)
    }

    fn encode(
        output: Self::Output,
    ) -> tonic::Result<proto::miden::node::v1::GetBlockHeaderByNumberResponse> {
        Ok(output)
    }

    #[instrument(
        name = "get_block_header_by_number",
        fields(
            block.number = request.block_num(),
            request.include_mmr_proof = request.include_mmr_proof.unwrap_or_default(),
        ),
    )]
    async fn handle(
        &self,
        request: Self::Input,
        _metadata: &tonic::metadata::MetadataMap,
        _extensions: &tonic::codegen::http::Extensions,
    ) -> tonic::Result<Self::Output> {
        self.handle_get_block_header_by_number(request, _metadata, Version::V1).await
    }
}

impl RpcService {
    pub(super) async fn handle_get_block_header_by_number(
        &self,
        request: proto::miden::node::v1::GetBlockHeaderByNumberRequest,
        _metadata: &tonic::metadata::MetadataMap,
        version: Version,
    ) -> tonic::Result<proto::miden::node::v1::GetBlockHeaderByNumberResponse> {
        debug!(
            "Getting block header by number",
            block.number = request.block_num(),
            request.include_mmr_proof = request.include_mmr_proof.unwrap_or_default()
        );

        let (block_header, mmr_proof, protocol_config) = self
            .state
            .read(move |view| {
                let block_num = request.block_num.map_or(view.block_num(), BlockNumber::from);
                if block_num > view.block_num() {
                    return Ok::<_, GetBlockHeaderError>((None, None, None));
                }
                let Some(header) = view.select_block_header(block_num)? else {
                    return Ok((None, None, None));
                };
                let proof = if request.include_mmr_proof.unwrap_or(false) {
                    Some(view.blockchain().open(block_num)?)
                } else {
                    None
                };
                let config = if request.include_protocol_config.unwrap_or(false) {
                    let commitment = header.protocol_config_commitment();
                    Some(
                        view.select_protocol_config(commitment)?
                            .ok_or(DatabaseError::ProtocolConfigNotFound(commitment))?,
                    )
                } else {
                    None
                };
                Ok((Some(header), proof, config))
            })
            .await
            .map_err(|err| match version {
                Version::V1 => super::get_block_header_error_to_status(err),
                Version::V2 => match err {
                    GetBlockHeaderError::DatabaseError(err) => v2_error::database(&err),
                    GetBlockHeaderError::MmrError(err) => v2_error::log_internal(&err),
                },
            })?;

        Ok(proto::miden::node::v1::GetBlockHeaderByNumberResponse {
            protocol_config: protocol_config.map(Into::into),
            block_header: block_header.map(Into::into),
            chain_length: mmr_proof.as_ref().map(|p| p.forest().num_leaves() as u32),
            mmr_path: mmr_proof.map(|p| Into::into(p.merkle_path())),
        })
    }
}
