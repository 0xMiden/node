//! Catch-up from the configured full node's committed block stream.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, ensure};
use miden_node_proto::DecodeMessageExt;
use miden_node_proto::clients::{Builder, RpcClient};
use miden_node_proto::generated::miden::node::v1::{
    BlockSubscriptionRequest,
    BlockSubscriptionResponse,
};
use miden_node_tracing::{info, warn};
use miden_node_utils::clap::GrpcOptions;
use miden_node_utils::shutdown::CancellationToken;
use miden_protocol::block::BlockHeader;
use miden_protocol::transaction::{OrderedTransactionHeaders, TransactionHeader};
use tokio::time::timeout;
use tokio_stream::{Stream, StreamExt};
use tokio_util::task::TaskTracker;
use url::Url;

use super::index::ValidatorIndex;
use super::{SigningPauseGuard, ValidatorService};
use crate::db::ValidatorDbWriter;

pub(super) struct Recovery {
    client: RpcClient,
    timeout: Duration,
    stop: CancellationToken,
    tasks: TaskTracker,
}

impl ValidatorService {
    pub(crate) fn configure_recovery(
        &mut self,
        url: Url,
        grpc: GrpcOptions,
        stop: CancellationToken,
        tasks: TaskTracker,
    ) -> anyhow::Result<()> {
        ensure!(
            matches!(url.scheme(), "http" | "https") && url.host().is_some(),
            "invalid recovery RPC URL"
        );
        ensure!(
            !Duration::from(grpc.request_timeout).is_zero(),
            "recovery requires a positive gRPC timeout"
        );
        let client = Builder::new(url)
            .max_decoding_message_size(grpc.message_size.max_decoding_message_size.get())
            .with_timeout(grpc.request_timeout.into())
            .with_tls()?
            .without_metadata_version()
            .with_metadata_genesis(self.genesis_commitment)
            .with_otel_context_injection()
            .connect_lazy();
        self.recovery = Some(Recovery {
            client,
            timeout: grpc.request_timeout.into(),
            stop,
            tasks,
        });
        Ok(())
    }
}

impl Recovery {
    /// Transfers signing and backup exclusion to the worker before the triggering RPC returns.
    pub(super) fn start(
        &self,
        db: ValidatorDbWriter,
        index: Arc<ValidatorIndex>,
        parent: BlockHeader,
        guard: SigningPauseGuard,
    ) {
        let client = self.client.clone();
        let stop = self.stop.clone();
        let timeout = self.timeout;
        self.tasks.spawn(async move {
            let _guard = guard;
            if let Err(error) = catch_up(client, db, index, parent, stop, timeout).await {
                warn!(error, "Validator catch-up interrupted");
            }
        });
    }
}

async fn catch_up(
    mut client: RpcClient,
    db: ValidatorDbWriter,
    index: Arc<ValidatorIndex>,
    parent: BlockHeader,
    stop: CancellationToken,
    wait: Duration,
) -> anyhow::Result<()> {
    let from = parent.block_num().child().as_u32();
    let request = BlockSubscriptionRequest { block_from: from };
    let stream = tokio::select! {
        biased;
        () = stop.cancelled() => return Ok(()),
        response = timeout(wait, client.block_subscription(request)) => {
            response.context("timed out opening the committed block stream")??.into_inner()
        }
    };
    apply_stream(stream, &db, Some(index.as_ref()), parent, &stop, wait).await
}

/// Persists verified blocks until a block reaches the tip advertised in its response.
pub(super) async fn apply_stream(
    mut stream: impl Stream<Item = tonic::Result<BlockSubscriptionResponse>> + Unpin,
    db: &ValidatorDbWriter,
    index: Option<&ValidatorIndex>,
    mut parent: BlockHeader,
    stop: &CancellationToken,
    wait: Duration,
) -> anyhow::Result<()> {
    let mut previous_tip = parent.block_num();
    loop {
        let event = tokio::select! {
            biased;
            () = stop.cancelled() => return Ok(()),
            event = timeout(wait, stream.next()) => {
                event.context("timed out waiting for a committed block")?
                    .context("committed stream ended before recovery target")??
            }
        };
        let (block, tip, config) = event.decode_and_verify_with(&parent)?;
        let height = block.header().block_num();
        ensure!(
            tip >= previous_tip && tip >= height,
            "inconsistent committed stream tip {tip} at {height}"
        );
        previous_tip = tip;
        let expected_parent = parent.commitment();
        let tx_ids = block
            .body()
            .transactions()
            .iter()
            .flat_map(OrderedTransactionHeaders::as_slice)
            .map(TransactionHeader::id)
            .collect();
        parent = block.header().clone();
        db.store_verified_block(expected_parent, block, config)
            .await
            .with_context(|| format!("storing recovered block {height}"))?;
        if let Some(index) = index {
            index.record_signed_block(parent.clone(), tx_ids);
        }
        if height == tip {
            info!(
                "Validator catch-up complete",
                block.number = height,
                block.commitment = parent.commitment()
            );
            return Ok(());
        }
    }
}
