use miden_node_proto::generated as proto;
use miden_node_tracing::{debug, error, instrument};
use miden_protocol::block::{BlockNumber, SignedBlock};
use miden_protocol::vm::ExecutionProof;

use super::error_codes::internal_error;
use super::v2_error::{self, Version};
use super::{RpcService, log_internal_error};

#[tonic::async_trait]
impl proto::server::miden_node_v1_node_service::GetBlockByNumber for RpcService {
    type Input = proto::miden::node::v1::GetBlockByNumberRequest;
    type Output = proto::miden::node::v1::GetBlockByNumberResponse;

    fn decode(
        request: proto::miden::node::v1::GetBlockByNumberRequest,
    ) -> tonic::Result<Self::Input> {
        Ok(request)
    }

    fn encode(
        output: Self::Output,
    ) -> tonic::Result<proto::miden::node::v1::GetBlockByNumberResponse> {
        Ok(output)
    }

    #[instrument(
        name = "get_block_by_number",
        fields(
            block.number = request.block_num,
            request.include_proof = request.include_proof.unwrap_or_default(),
        ),
    )]
    async fn handle(
        &self,
        request: Self::Input,
        _metadata: &tonic::metadata::MetadataMap,
        _extensions: &tonic::codegen::http::Extensions,
    ) -> tonic::Result<Self::Output> {
        self.handle_get_block_by_number(request, _metadata, Version::V1).await
    }
}

impl RpcService {
    pub(super) async fn handle_get_block_by_number(
        &self,
        request: proto::miden::node::v1::GetBlockByNumberRequest,
        _metadata: &tonic::metadata::MetadataMap,
        version: Version,
    ) -> tonic::Result<proto::miden::node::v1::GetBlockByNumberResponse> {
        debug!(
            "Getting block by number",
            block.number = request.block_num,
            request.include_proof = request.include_proof.unwrap_or_default()
        );

        let block_num = BlockNumber::from(request.block_num);
        let block = self
            .state
            .load_block(block_num)
            .await
            .map_err(|err| version.database(&err))?
            .map(|bytes| {
                miden_node_persistence::decode::<SignedBlock>(&bytes).map(Into::into).map_err(
                    |err| {
                        error!(err, "Failed to decode stored block", block.number = block_num);
                        match version {
                            Version::V1 => internal_error(format!(
                                "Failed to decode stored block {block_num}."
                            )),
                            Version::V2 => {
                                v2_error::internal("The node could not decode the requested block.")
                            },
                        }
                    },
                )
            })
            .transpose()?;
        let proof = if request.include_proof.unwrap_or_default() {
            self.state
                .load_proof(block_num)
                .await
                .map_err(|err| version.database(&err))?
                .map(|bytes| {
                    ExecutionProof::read_from_bytes(&bytes).map(Into::into).map_err(|err| {
                        match version {
                            Version::V1 => log_internal_error(&err),
                            Version::V2 => v2_error::log_internal(&err),
                        }
                    })
                })
                .transpose()?
        } else {
            None
        };

        Ok(proto::miden::node::v1::GetBlockByNumberResponse { block, proof })
    }
}
