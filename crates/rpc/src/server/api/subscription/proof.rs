use miden_node_proto::generated as proto;
use miden_node_tracing::{debug, instrument};
use miden_protocol::block::BlockNumber;
use miden_protocol::vm::ExecutionProof;

use super::super::RpcService;
use super::stream::{StreamError, StreamItem, SubscriptionStream};

#[tonic::async_trait]
impl proto::server::miden_node_v1_node_service::ProofSubscription for RpcService {
    type Error = StreamError;
    type Input = BlockNumber;
    type Item = StreamItem;
    type ItemStream = SubscriptionStream;

    fn decode(
        request: proto::miden::node::v1::ProofSubscriptionRequest,
    ) -> Result<Self::Input, Self::Error> {
        Ok(BlockNumber::from(request.block_from))
    }

    fn encode(
        event: Self::Item,
    ) -> Result<proto::miden::node::v1::ProofSubscriptionResponse, Self::Error> {
        let proof =
            ExecutionProof::read_from_bytes(&event.data).map_err(StreamError::CorruptProof)?;
        Ok(proto::miden::node::v1::ProofSubscriptionResponse {
            block_num: event.block.as_u32(),
            proof: Some(proof.into()),
            proven_chain_tip: event.tip.as_u32(),
        })
    }

    #[instrument(
        name = "proof_subscription",
        fields(
            block.from = input,
        ),
    )]
    async fn handle(
        &self,
        input: Self::Input,
        _metadata: &tonic::metadata::MetadataMap,
        _extensions: &tonic::codegen::http::Extensions,
    ) -> Result<Self::ItemStream, Self::Error> {
        debug!("Subscribing to block proofs");

        SubscriptionStream::proofs(self, input)
    }
}
