use miden_node_proto::errors::{IntoV1Status, IntoV2Status};
use miden_node_proto::generated as proto;
use miden_node_tracing::{debug, error, instrument};
use miden_protocol::block::{BlockNumber, SignedBlock};
use miden_protocol::vm::ExecutionProof;
use tonic::Status;

use super::error_codes::internal_error;
use super::{RpcService, log_internal_error, v2_error};

#[tonic::async_trait]
impl proto::server::miden_node_v1_node_service::GetBlockByNumber for RpcService {
    type Error = BlockReadError;
    type Input = proto::miden::node::v1::GetBlockByNumberRequest;
    type Output = proto::miden::node::v1::GetBlockByNumberResponse;

    fn decode(
        request: proto::miden::node::v1::GetBlockByNumberRequest,
    ) -> Result<Self::Input, Self::Error> {
        Ok(request)
    }

    fn encode(
        output: Self::Output,
    ) -> Result<proto::miden::node::v1::GetBlockByNumberResponse, Self::Error> {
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
    ) -> Result<Self::Output, Self::Error> {
        debug!(
            "Getting block by number",
            block.number = request.block_num,
            request.include_proof = request.include_proof.unwrap_or_default()
        );

        let block_num = BlockNumber::from(request.block_num);
        let block = self
            .state
            .load_block(block_num)
            .await?
            .map(|bytes| {
                miden_node_persistence::decode::<SignedBlock>(&bytes).map(Into::into).map_err(
                    |err| {
                        error!(err, "Failed to decode stored block", block.number = block_num);
                        BlockReadError::CorruptBlock(block_num)
                    },
                )
            })
            .transpose()?;
        let proof = if request.include_proof.unwrap_or_default() {
            self.state
                .load_proof(block_num)
                .await?
                .map(|bytes| {
                    ExecutionProof::read_from_bytes(&bytes)
                        .map(Into::into)
                        .map_err(BlockReadError::CorruptProof)
                })
                .transpose()?
        } else {
            None
        };

        Ok(proto::miden::node::v1::GetBlockByNumberResponse { block, proof })
    }
}

#[derive(Debug, thiserror::Error)]
pub enum BlockReadError {
    #[error(transparent)]
    Database(#[from] miden_node_store::DatabaseError),
    #[error("Failed to decode stored block {0}.")]
    CorruptBlock(BlockNumber),
    #[error(transparent)]
    CorruptProof(miden_protocol::utils::serde::DeserializationError),
}

impl IntoV1Status for BlockReadError {
    fn into_v1_status(self) -> Status {
        match self {
            Self::Database(err) => super::database_error_to_status(&err),
            Self::CorruptBlock(_) => internal_error(self.to_string()),
            Self::CorruptProof(err) => log_internal_error(&err),
        }
    }
}

impl IntoV2Status for BlockReadError {
    fn into_v2_status(self) -> Status {
        match self {
            Self::Database(err) => v2_error::database(&err),
            Self::CorruptBlock(_) => {
                v2_error::internal("The node could not decode the requested block.")
            },
            Self::CorruptProof(err) => v2_error::log_internal(&err),
        }
        .into_v2_status()
    }
}
