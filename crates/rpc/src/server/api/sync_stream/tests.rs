use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use futures::{StreamExt, TryStreamExt, stream};
use miden_node_store::read::Page;
use tonic::{Code, Status};

use super::{PageSource, SyncPage, start};

struct TestPages<const N: usize>([tonic::Result<Vec<u32>>; N]);

impl<const N: usize> PageSource for TestPages<N> {
    type Item = u32;
    type Cursor = usize;

    fn fetch_page(
        &self,
        cursor: Option<usize>,
    ) -> impl Future<Output = tonic::Result<Page<u32, usize>>> {
        let index = cursor.unwrap_or(0);
        let items = self.0.get(index).cloned().unwrap_or_else(|| Ok(Vec::new()));
        std::future::ready(items.map(|items| Page {
            items,
            next: (index + 1 < N).then_some(index + 1),
        }))
    }
}

fn pages<const N: usize>(
    values: [tonic::Result<Vec<u32>>; N],
) -> impl futures::Stream<Item = tonic::Result<SyncPage<u32>>> {
    TestPages(values).into_pages().into_stream()
}

/// An empty result must complete successfully with no records.
#[tokio::test]
async fn empty_stream_completes() {
    let mut stream = start(pages([]), 1, Duration::from_secs(1)).await.unwrap();
    assert!(stream.next().await.is_none());
}

/// Page boundaries must not change result order or omit items under backpressure.
#[tokio::test]
async fn pages_preserve_every_item_in_order() {
    let mut stream = start(pages([Ok(vec![1, 2]), Ok(vec![3, 4])]), 1, Duration::from_secs(1))
        .await
        .unwrap();
    let mut items = Vec::new();
    while let Some(item) = stream.next().await {
        items.push(item.unwrap());
    }
    assert_eq!(items, [1, 2, 3, 4]);
}

/// Initial validation must fail before any stream data is exposed.
#[tokio::test]
async fn first_page_error_is_initial_status() {
    let result = start(
        pages([Err(Status::invalid_argument("unavailable target"))]),
        1,
        Duration::from_secs(1),
    )
    .await;
    assert_eq!(result.unwrap_err().code(), Code::InvalidArgument);
}

/// A page failure after valid data must terminate the stream with a failure.
#[tokio::test]
async fn later_page_error_follows_delivered_items() {
    let mut stream = start(
        pages([Ok(vec![1]), Err(Status::internal("database unavailable"))]),
        1,
        Duration::from_secs(1),
    )
    .await
    .unwrap();
    assert_eq!(stream.next().await.unwrap().unwrap(), 1);
    assert_eq!(stream.next().await.unwrap().unwrap_err().code(), Code::Internal);
    assert!(stream.next().await.is_none());
}

/// A full data buffer must not hide a stalled-reader failure behind successful completion.
#[tokio::test(start_paused = true)]
async fn stalled_reader_receives_terminal_error_even_when_buffer_is_full() {
    let mut stream = start(pages([Ok(vec![1, 2, 3])]), 1, Duration::from_secs(1)).await.unwrap();
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(2)).await;
    tokio::task::yield_now().await;
    assert_eq!(stream.next().await.unwrap().unwrap(), 1);
    assert_eq!(stream.next().await.unwrap().unwrap_err().code(), Code::DeadlineExceeded);
    assert!(stream.next().await.is_none());
}

/// Disconnected readers must not trigger more database work.
#[tokio::test]
async fn disconnect_prevents_next_page() {
    let loads = Arc::new(AtomicUsize::new(0));
    let pages = pages([Ok(vec![1, 2, 3]), Ok(vec![4])]).inspect({
        let loads = Arc::clone(&loads);
        move |_| {
            loads.fetch_add(1, Ordering::SeqCst);
        }
    });
    let stream = start(pages, 1, Duration::from_secs(1)).await.unwrap();
    tokio::task::yield_now().await;
    drop(stream);
    tokio::task::yield_now().await;
    assert_eq!(loads.load(Ordering::SeqCst), 1);
}

/// An invalid empty first page must fail before any stream data is exposed.
#[tokio::test]
async fn empty_first_page_is_an_initial_error() {
    let result = start(pages([Ok(vec![]), Ok(vec![1])]), 1, Duration::from_secs(1)).await;
    assert_eq!(result.unwrap_err().code(), Code::Internal);
}

/// An invalid empty continuation page must terminate the stream after any delivered items.
#[tokio::test]
async fn empty_continuation_page_is_a_terminal_error() {
    let mut stream =
        start(pages([Ok(vec![1]), Ok(vec![]), Ok(vec![2])]), 1, Duration::from_secs(1))
            .await
            .unwrap();
    assert_eq!(stream.next().await.unwrap().unwrap(), 1);
    assert_eq!(stream.next().await.unwrap().unwrap_err().code(), Code::Internal);
    assert!(stream.next().await.is_none());
}

/// Dropping a response must cancel an in-progress page load.
#[tokio::test]
async fn disconnect_cancels_pending_page() {
    let (started, loading) = tokio::sync::oneshot::channel();
    let (mut cancelled, blocked) = tokio::sync::oneshot::channel();
    let pending = stream::once(async move {
        started.send(()).unwrap();
        blocked.await.unwrap()
    });
    let mut stream = start(pages([Ok(vec![1])]).chain(pending), 1, Duration::from_secs(1))
        .await
        .unwrap();
    assert_eq!(stream.next().await.unwrap().unwrap(), 1);
    loading.await.unwrap();
    assert!(!cancelled.is_closed());
    drop(stream);
    cancelled.closed().await;
}
