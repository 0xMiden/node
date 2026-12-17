use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use miden_node_proto::errors::{IntoV1Status, IntoV2Status};
use miden_node_proto::generated::miden::node::v2::ErrorReason;
use miden_node_store::DatabaseError;
use miden_node_tracing::error;
use miden_protocol::block::BlockNumber;
use miden_protocol::utils::serde::DeserializationError;
use tokio::sync::mpsc::error::SendTimeoutError;
use tokio::sync::{mpsc, watch};
use tokio_stream::wrappers::ReceiverStream;
use tonic::Status;

use super::super::stream_settings::{SEND_TIMEOUT, STREAM_BUFFER_SIZE};
use super::super::{RpcService, v2_error};

#[cfg(test)]
mod tests;

/// Maximum gap between tip and subscriber's requested starting block where the starting block is
/// greater than the tip.
const MAX_FUTURE_GAP_IN_SUBSCRIPTIONS: u32 = 100u32;

// STREAM
// ================================================================================================

/// A stream of either block or block proofs.
pub struct SubscriptionStream {
    inner: ReceiverStream<Result<StreamItem, StreamError>>,
}

impl tokio_stream::Stream for SubscriptionStream {
    type Item = Result<StreamItem, StreamError>;

    /// Polls the underlying receiver for the next subscription event or terminal status.
    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Pin::new(&mut self.get_mut().inner).poll_next(cx)
    }
}

/// Raw subscription payload plus the chain position that produced it.
pub struct StreamItem {
    /// Encoded block or proof bytes.
    pub data: Vec<u8>,
    /// Block number for `data`.
    pub block: BlockNumber,
    /// Chain tip observed when `data` was sent.
    pub tip: BlockNumber,
}

impl SubscriptionStream {
    /// Creates a stream of committed blocks starting at `from`.
    pub(super) fn blocks(
        rpc: &RpcService,
        from: BlockNumber,
    ) -> Result<SubscriptionStream, StreamError> {
        let store = Arc::clone(&rpc.state);

        Self::create(from, rpc.state.subscribe_committed_tip(), move |block| {
            let store = Arc::clone(&store);
            async move { store.load_block(block).await }
        })
    }

    /// Creates a stream of proven block proofs starting at `from`.
    pub(super) fn proofs(
        rpc: &RpcService,
        from: BlockNumber,
    ) -> Result<SubscriptionStream, StreamError> {
        let store = Arc::clone(&rpc.state);

        Self::create(from, rpc.state.subscribe_proven_tip(), move |block| {
            let store = Arc::clone(&store);
            async move { store.load_proof(block).await }
        })
    }

    /// Builds a subscription stream around a spawned producer task.
    fn create<GetData, Fut>(
        from: BlockNumber,
        chain_tip: watch::Receiver<BlockNumber>,
        get_data: GetData,
    ) -> Result<SubscriptionStream, StreamError>
    where
        GetData: Fn(BlockNumber) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Option<Vec<u8>>, DatabaseError>> + Send + 'static,
    {
        Self::validate_start(from, &chain_tip)?;

        // Keep one channel slot reserved for the terminal status. This prevents a full data buffer
        // from causing the terminal status to be dropped as well.
        let (tx, rx) = mpsc::channel(STREAM_BUFFER_SIZE.get() + 1);
        let terminal_permit = tx
            .clone()
            .try_reserve_owned()
            .expect("a newly created subscription channel must have capacity");
        let producer = SubscriptionProducer {
            next: from,
            chain_tip,
            tx,
            terminal_permit,
            get_data,
            lag_tracker: SubscriberLagTracker::default(),
        };
        producer.spawn();

        Ok(Self { inner: ReceiverStream::new(rx) })
    }

    /// Rejects subscriptions whose starting block is too far ahead of the current chain tip.
    fn validate_start(
        from: BlockNumber,
        chain_tip: &watch::Receiver<BlockNumber>,
    ) -> Result<(), StreamError> {
        let tip = *chain_tip.borrow();
        let max_start = tip.as_u32().saturating_add(MAX_FUTURE_GAP_IN_SUBSCRIPTIONS);
        if from.as_u32() > max_start {
            return Err(StreamError::StartTooFarAhead { from, tip, max_start });
        }

        Ok(())
    }
}

// PRODUCER
// ================================================================================================

/// Background task state that produces subscription events for one client.
struct SubscriptionProducer<GetData> {
    next: BlockNumber,
    chain_tip: watch::Receiver<BlockNumber>,
    tx: mpsc::Sender<Result<StreamItem, StreamError>>,
    terminal_permit: mpsc::OwnedPermit<Result<StreamItem, StreamError>>,
    get_data: GetData,
    lag_tracker: SubscriberLagTracker,
}

impl<GetData, Fut> SubscriptionProducer<GetData>
where
    GetData: Fn(BlockNumber) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<Option<Vec<u8>>, DatabaseError>> + Send + 'static,
{
    /// Spawns the producer task that feeds the receiver side of the subscription stream.
    fn spawn(self) {
        tokio::spawn(self.run());
    }

    /// Runs the producer until it reaches a terminal stream error, then reports that status.
    async fn run(mut self) {
        let err = self.produce_until_error().await;

        self.terminal_permit.send(Err(err));
    }

    /// Produces stream items until a terminal stream error occurs.
    async fn produce_until_error(&mut self) -> StreamError {
        loop {
            if let Err(err) = self.produce_next().await {
                return err;
            }
        }
    }

    /// Produces the next available stream item and advances the next block pointer.
    async fn produce_next(&mut self) -> Result<(), StreamError> {
        let tip = self.wait_for_next_block().await?;
        if !self.lag_tracker.record_and_check(self.next, tip) {
            return Err(StreamError::SlowSubscriber);
        }

        let data = self.load_data().await?;
        let event = StreamItem { data, block: self.next, tip };
        self.send_event(event).await?;

        self.next = self.next.child();
        Ok(())
    }

    /// Waits until `self.next` is included by the chain tip.
    async fn wait_for_next_block(&mut self) -> Result<BlockNumber, StreamError> {
        let next = self.next;

        tokio::select! {
            biased;

            () = self.tx.closed() => Err(StreamError::ConnectionClosed),
            result = self.chain_tip.wait_for(|tip| tip >= &next) => {
                result.map(|tip| *tip).map_err(|_| StreamError::ServerShutdown)
            },
        }
    }

    /// Loads the bytes for `self.next` from the stream-specific data source.
    async fn load_data(&self) -> Result<Vec<u8>, StreamError> {
        let block = self.next;
        let data = (self.get_data)(block)
            .await
            .inspect_err(|err| {
                error!(err, "failed to load data for stream", block.number = block);
            })
            .map_err(|_| StreamError::Internal)?;

        data.ok_or_else(|| {
            error!(
                anyhow::anyhow!("stream data not found for block {block}"),
                "stream data not found",
                block.number = block
            );
            StreamError::Internal
        })
    }

    /// Sends a stream item to the client while also observing server shutdown.
    async fn send_event(&mut self, event: StreamItem) -> Result<(), StreamError> {
        let send_result = tokio::select! {
            () = Self::wait_for_server_shutdown(&mut self.chain_tip) => {
                return Err(StreamError::ServerShutdown);
            },
            result = self.tx.send_timeout(Ok(event), SEND_TIMEOUT) => result,
        };

        send_result.map_err(|err| match err {
            SendTimeoutError::Timeout(_) => StreamError::SlowSubscriber,
            SendTimeoutError::Closed(_) => StreamError::ConnectionClosed,
        })
    }

    /// Waits for the chain-tip watcher to close, which is this stream's shutdown signal.
    async fn wait_for_server_shutdown(chain_tip: &mut watch::Receiver<BlockNumber>) {
        while chain_tip.changed().await.is_ok() {}
    }
}

#[derive(Debug)]
pub enum StreamError {
    StartTooFarAhead {
        from: BlockNumber,
        tip: BlockNumber,
        max_start: u32,
    },
    CorruptBlock(BlockNumber),
    CorruptProof(DeserializationError),
    ProtocolConfig(DatabaseError),
    ServerShutdown,
    ConnectionClosed,
    SlowSubscriber,
    Internal,
}

impl IntoV2Status for StreamError {
    fn into_v2_status(self) -> Status {
        use tonic::Code;
        match self {
            Self::StartTooFarAhead { from, tip, max_start } => v2_error::status(
                Code::OutOfRange,
                ErrorReason::SubscriptionStartTooFarAhead,
                "Choose a subscription start closer to the chain tip.",
                [
                    ("startBlock", from.to_string()),
                    ("chainTip", tip.to_string()),
                    ("maxStartBlock", max_start.to_string()),
                ],
                None,
            ),
            Self::CorruptBlock(_) => {
                v2_error::internal("The node could not decode a stored block.")
            },
            Self::CorruptProof(err) => v2_error::log_internal(&err),
            Self::ProtocolConfig(err) => v2_error::database(&err),
            Self::ServerShutdown => v2_error::simple(
                Code::Unavailable,
                ErrorReason::ServerShuttingDown,
                "The server is shutting down. Reconnect to resume the subscription.",
            ),
            Self::ConnectionClosed => v2_error::simple(
                Code::Aborted,
                ErrorReason::StreamAborted,
                "The client closed the stream.",
            ),
            Self::SlowSubscriber => v2_error::simple(
                Code::ResourceExhausted,
                ErrorReason::SubscriberTooSlow,
                "The subscriber fell behind. Reconnect from the first missing block.",
            ),
            Self::Internal => v2_error::internal("The node could not continue the subscription."),
        }
        .into_v2_status()
    }
}

impl IntoV1Status for StreamError {
    fn into_v1_status(self) -> Status {
        match self {
            Self::StartTooFarAhead { .. } => {
                Status::out_of_range("subscription starting block is too far ahead of chain tip")
            },
            Self::CorruptBlock(block) => {
                Status::internal(format!("Failed to decode stored block {block}."))
            },
            Self::CorruptProof(err) => super::super::log_internal_error(&err),
            Self::ProtocolConfig(err) => super::super::database_error_to_status(&err),
            Self::ServerShutdown => Status::unavailable("server is shutting down"),
            Self::ConnectionClosed => Status::aborted("client closed the stream"),
            Self::SlowSubscriber => {
                Status::resource_exhausted("client is too slow to keep up with the chain")
            },
            Self::Internal => Status::internal("internal error"),
        }
    }
}

// LAG TRACKER
// ================================================================================================

/// Tracks how far a subscriber falls behind the chain tip over time.
struct SubscriberLagTracker {
    previous_gap: u32,
    running_total: u32,
}

impl Default for SubscriberLagTracker {
    /// Creates a tracker with no accumulated lag.
    fn default() -> Self {
        Self { previous_gap: u32::MAX, running_total: 0 }
    }
}

impl SubscriberLagTracker {
    /// Maximum accumulated block-gap allowed before a subscriber is disconnected.
    const MAX_RUNNING_GAP: u32 = 100;

    /// Records the latest subscriber gap and returns whether it is still within the allowed limit.
    fn record_and_check(&mut self, current: BlockNumber, tip: BlockNumber) -> bool {
        let gap = tip.saturating_sub(current.as_u32()).as_u32();

        self.running_total = if gap > self.previous_gap {
            self.running_total + (gap - self.previous_gap)
        } else {
            self.running_total.saturating_sub(self.previous_gap - gap)
        };

        self.previous_gap = gap;

        self.running_total <= Self::MAX_RUNNING_GAP
    }
}
