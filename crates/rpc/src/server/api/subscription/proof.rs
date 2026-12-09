use miden_node_proto::generated as proto;
use miden_node_tracing::{debug, instrument};
use miden_protocol::block::BlockNumber;
use miden_protocol::vm::ExecutionProof;

use super::super::v2_error::{self, Version};
use super::super::{RpcService, log_internal_error};
use super::stream::{StreamItem, SubscriptionStream};

#[tonic::async_trait]
impl proto::server::miden_node_v1_node_service::ProofSubscription for RpcService {
    type Input = BlockNumber;
    type Item = StreamItem;
    type ItemStream = SubscriptionStream;

    fn decode(
        request: proto::miden::node::v1::ProofSubscriptionRequest,
    ) -> tonic::Result<Self::Input> {
        Ok(BlockNumber::from(request.block_from))
    }

    fn encode(
        event: Self::Item,
    ) -> tonic::Result<proto::miden::node::v1::ProofSubscriptionResponse> {
        RpcService::encode_subscription_proof(&event, Version::V1)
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
    ) -> tonic::Result<Self::ItemStream> {
        debug!("Subscribing to block proofs");

        self.subscribe_proofs(input, Version::V1)
    }
}

impl RpcService {
    pub(in crate::server::api) fn subscribe_proofs(
        &self,
        from: BlockNumber,
        version: Version,
    ) -> tonic::Result<SubscriptionStream> {
        SubscriptionStream::proofs(self, from, version)
    }

    pub(in crate::server::api) fn encode_subscription_proof(
        event: &StreamItem,
        version: Version,
    ) -> tonic::Result<proto::miden::node::v1::ProofSubscriptionResponse> {
        let proof = ExecutionProof::read_from_bytes(&event.data).map_err(|err| match version {
            Version::V1 => log_internal_error(&err),
            Version::V2 => v2_error::log_internal(&err),
        })?;
        Ok(proto::miden::node::v1::ProofSubscriptionResponse {
            block_num: event.block.as_u32(),
            proof: Some(proof.into()),
            proven_chain_tip: event.tip.as_u32(),
        })
    }
}
