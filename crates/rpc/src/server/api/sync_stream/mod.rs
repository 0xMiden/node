use std::num::NonZeroUsize;
use std::time::Duration;

use futures::stream::BoxStream;
use futures::{StreamExt, TryStream, TryStreamExt, stream};
use miden_node_store::read::Page;
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::SendTimeoutError;
use tokio_stream::wrappers::ReceiverStream;
use tonic::Status;
use tracing::Instrument;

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

    /// Yields nonempty pages. An empty first page with no continuation means the query found no items.
    ///
    /// The store reads ahead and returns a cursor for the first row it leaves for the next page.
    /// If that page is empty, reporting success would hide the missing row.
    fn into_pages(self) -> impl TryStream<Ok = SyncPage<Self::Item>, Error = Status> + Send {
        stream::try_unfold(Some((self, None)), |scan| async move {
            let Some((source, cursor)) = scan else {
                return Ok(None);
            };
            let first_page = cursor.is_none();
            let Page { items, next } = source.fetch_page(cursor).await?;
            if first_page && items.is_empty() && next.is_none() {
                return Ok(None);
            }
            let continuation = next.map(|cursor| (source, Some(cursor)));
            Ok(Some((SyncPage::new(items)?, continuation)))
        })
    }
}

/// A nonempty page of synchronization items.
pub(super) struct SyncPage<T>(Vec<T>);

impl<T> SyncPage<T> {
    /// Rejects an empty page so an incomplete scan cannot appear to have finished successfully.
    pub(super) fn new(items: Vec<T>) -> tonic::Result<Self> {
        if items.is_empty() {
            return Err(Status::internal("synchronization paginator returned an empty page"));
        }
        Ok(Self(items))
    }
}

pub type SyncResponseStream<T> = ReceiverStream<tonic::Result<T>>;

/// Streams items from a paginated synchronization source.
pub(super) struct SyncStream<T: PageSource> {
    pages: BoxStream<'static, tonic::Result<SyncPage<T::Item>>>,
    buffer_capacity: NonZeroUsize,
    send_timeout: Duration,
}

impl<T: PageSource> SyncStream<T> {
    pub(super) fn new(source: T, buffer_capacity: NonZeroUsize, send_timeout: Duration) -> Self {
        Self {
            pages: source.into_pages().into_stream().boxed(),
            buffer_capacity,
            send_timeout,
        }
    }

    /// Reads the first page before opening the response so an initial query error fails the RPC.
    /// Later errors reach the client through the stream.
    ///
    /// Each page load must release its database view before yielding. A reserved channel slot lets
    /// the producer report a terminal error even when the data buffer is full.
    pub(super) async fn start(self) -> tonic::Result<SyncResponseStream<T::Item>> {
        let Self { mut pages, buffer_capacity, send_timeout } = self;
        let capacity = buffer_capacity
            .get()
            .checked_add(1)
            .expect("synchronization stream capacity has room for a terminal status");

        let first = pages.try_next().await?;
        let (tx, rx) = mpsc::channel(capacity);
        if let Some(first) = first {
            let terminal = tx.clone().try_reserve_owned().expect("new stream has capacity");
            let pages = stream::iter([Ok(first)]).chain(pages);
            tokio::spawn(
                async move {
                    if let Err(status) = send_pages(pages, tx, send_timeout).await {
                        terminal.send(Err(status));
                    }
                }
                .instrument(tracing::Span::current()),
            );
        }
        Ok(ReceiverStream::new(rx))
    }
}

/// Cancels pending page loads on disconnect and limits how long a blocked send can wait.
async fn send_pages<T>(
    pages: impl futures::Stream<Item = tonic::Result<SyncPage<T>>>,
    tx: mpsc::Sender<tonic::Result<T>>,
    send_timeout: Duration,
) -> tonic::Result<()> {
    let mut pages = std::pin::pin!(pages.take_until(tx.closed()));
    while let Some(page) = pages.try_next().await? {
        for item in page.0 {
            match tx.send_timeout(Ok(item), send_timeout).await {
                Ok(()) => {},
                Err(SendTimeoutError::Closed(_)) => return Ok(()),
                Err(SendTimeoutError::Timeout(_)) => {
                    return Err(Status::deadline_exceeded(
                        "synchronization client stopped consuming updates",
                    ));
                },
            }
        }
    }
    Ok(())
}
