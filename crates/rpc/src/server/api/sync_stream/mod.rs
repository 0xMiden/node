use std::time::Duration;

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

    /// An empty first page with no cursor completes the scan. A continuation cursor promises
    /// another item.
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

/// Reads the first page before opening the response, then sends later pages with backpressure.
///
/// Each page load must release its database view before yielding. A reserved channel slot lets
/// the producer report a terminal error even when the data buffer is full.
pub(super) async fn start<T: Send + 'static>(
    pages: impl TryStream<Ok = SyncPage<T>, Error = Status> + Send + 'static,
    buffer_capacity: usize,
    send_timeout: Duration,
) -> tonic::Result<SyncResponseStream<T>> {
    let capacity = buffer_capacity
        .checked_add(1)
        .filter(|_| buffer_capacity > 0)
        .ok_or_else(|| Status::internal("invalid synchronization stream buffer capacity"))?;

    let mut pages = Box::pin(pages.into_stream());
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
