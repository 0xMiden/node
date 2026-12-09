use std::pin::Pin;
use std::sync::Arc;

use futures::{Stream, TryStreamExt};
use miden_node_proto::generated as proto;
use miden_node_tracing::{debug, error, instrument};
use miden_protocol::block::{BlockNumber, SignedBlock};

use super::super::RpcService;
use super::super::v2_error::{self, Version};
use super::stream::SubscriptionStream;

#[tonic::async_trait]
impl proto::server::miden_node_v1_node_service::BlockSubscription for RpcService {
    type Input = BlockNumber;
    type Item = proto::miden::node::v1::BlockSubscriptionResponse;
    type ItemStream = Pin<Box<dyn Stream<Item = tonic::Result<Self::Item>> + Send>>;

    fn decode(
        request: proto::miden::node::v1::BlockSubscriptionRequest,
    ) -> tonic::Result<Self::Input> {
        Ok(BlockNumber::from(request.block_from))
    }

    fn encode(
        event: Self::Item,
    ) -> tonic::Result<proto::miden::node::v1::BlockSubscriptionResponse> {
        Ok(event)
    }

    #[instrument(
        name = "block_subscription",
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
        self.subscribe_blocks(input, Version::V1)
    }
}

impl RpcService {
    pub(in crate::server::api) fn subscribe_blocks(
        &self,
        input: BlockNumber,
        version: Version,
    ) -> tonic::Result<
        Pin<
            Box<
                dyn Stream<Item = tonic::Result<proto::miden::node::v1::BlockSubscriptionResponse>>
                    + Send,
            >,
        >,
    > {
        debug!("Subscribing to blocks");

        let stream = SubscriptionStream::blocks(self, input, version)?;
        let state = Arc::clone(&self.state);
        Ok(Box::pin(futures::stream::try_unfold(
            (stream, state, None),
            move |(mut stream, state, previous)| async move {
                let Some(event) = stream.try_next().await? else {
                    return Ok(None);
                };
                let block =
                    miden_node_persistence::decode::<SignedBlock>(&event.data).map_err(|err| {
                        error!(err, "Failed to decode stored block", block.number = event.block);
                        match version {
                            Version::V1 => tonic::Status::internal(format!(
                                "Failed to decode stored block {}.",
                                event.block
                            )),
                            Version::V2 => {
                                v2_error::internal("The node could not decode a stored block.")
                            },
                        }
                    })?;
                let commitment = block.header().protocol_config_commitment();
                let protocol_config = if previous == Some(commitment) {
                    None
                } else {
                    Some(
                        super::super::load_protocol_config(&state, block.header(), version)
                            .await?
                            .into(),
                    )
                };
                let response = proto::miden::node::v1::BlockSubscriptionResponse {
                    block: Some(block.into()),
                    committed_chain_tip: event.tip.as_u32(),
                    protocol_config,
                };
                Ok(Some((response, (stream, state, Some(commitment)))))
            },
        )))
    }
}
