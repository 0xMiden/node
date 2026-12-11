use std::num::NonZeroUsize;
use std::time::Duration;

use miden_node_proto::generated::miden::node::v2::ErrorReason;
use miden_node_store::read::Page;
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::SendTimeoutError;
use tokio_stream::wrappers::ReceiverStream;
use tonic::Code;
use tracing::Instrument;

use super::v2_error;

#[cfg(test)]
mod tests;

/// Loads bounded pages using the cursor returned by the preceding read.
pub(super) trait PageSource: Sized + Send + Sync + 'static {
    type Item: Send + 'static;
    type Cursor: Send + 'static;

    fn fetch_page(
        &self,
        cursor: Option<Self::Cursor>,
    ) -> impl Future<Output = tonic::Result<Page<Self::Item, Self::Cursor>>> + Send;
}

pub type SyncResponseStream<T> = ReceiverStream<tonic::Result<T>>;

/// Streams items from a paginated synchronization source.
pub(super) struct SyncStream<T: PageSource> {
    source: T,
    buffer_capacity: NonZeroUsize,
    send_timeout: Duration,
}

impl<T: PageSource> SyncStream<T> {
    pub(super) fn new(source: T, buffer_capacity: NonZeroUsize, send_timeout: Duration) -> Self {
        Self { source, buffer_capacity, send_timeout }
    }

    /// Reads the first page before opening the response so an initial query error fails the RPC.
    /// Later errors reach the client through the stream.
    ///
    /// Each page load must release its database view before yielding. A reserved channel slot lets
    /// the producer report a terminal error even when the data buffer is full.
    pub(super) async fn start(self) -> tonic::Result<SyncResponseStream<T::Item>> {
        let capacity = self
            .buffer_capacity
            .get()
            .checked_add(1)
            .expect("synchronization stream capacity has room for a terminal status");

        let first = self.fetch_page(None).await?;
        let (tx, rx) = mpsc::channel(capacity);
        if !first.items.is_empty() {
            let terminal = tx.clone().try_reserve_owned().expect("new stream has capacity");
            tokio::spawn(
                async move {
                    if let Err(status) = self.send_pages(first, tx).await {
                        terminal.send(Err(status));
                    }
                }
                .instrument(tracing::Span::current()),
            );
        }
        Ok(ReceiverStream::new(rx))
    }

    /// Fetches a page. Only an initial page without a continuation can be empty.
    ///
    /// The store reads ahead and returns a cursor for the first row it leaves for the next page.
    /// If that page is empty, reporting success would hide the missing row.
    async fn fetch_page(
        &self,
        cursor: Option<T::Cursor>,
    ) -> tonic::Result<Page<T::Item, T::Cursor>> {
        let is_continuation = cursor.is_some();
        let page = self.source.fetch_page(cursor).await?;
        if page.items.is_empty() && (is_continuation || page.next.is_some()) {
            return Err(v2_error::internal(
                "The node could not continue the synchronization stream.",
            ));
        }
        Ok(page)
    }

    /// Cancels pending page loads on disconnect and limits how long a blocked send can wait.
    async fn send_pages(
        &self,
        mut page: Page<T::Item, T::Cursor>,
        tx: mpsc::Sender<tonic::Result<T::Item>>,
    ) -> tonic::Result<()> {
        loop {
            for item in page.items {
                match tx.send_timeout(Ok(item), self.send_timeout).await {
                    Ok(()) => {},
                    Err(SendTimeoutError::Closed(_)) => return Ok(()),
                    Err(SendTimeoutError::Timeout(_)) => {
                        return Err(v2_error::simple(
                            Code::DeadlineExceeded,
                            ErrorReason::StreamSendTimeout,
                            "The client stopped consuming updates. Resume synchronization when ready.",
                        ));
                    },
                }
            }

            let Some(cursor) = page.next else {
                return Ok(());
            };
            page = tokio::select! {
                biased;
                () = tx.closed() => return Ok(()),
                result = self.fetch_page(Some(cursor)) => result?,
            };
        }
    }
}
