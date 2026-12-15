use std::num::NonZeroUsize;
use std::time::Duration;

use futures::StreamExt;
use miden_node_proto::errors::IntoV2Status;
use miden_node_store::read::Page;
use tokio::sync::mpsc;
use tonic::Code;

use super::{PageSource, SyncError, SyncStream};

type TestPage = Result<Vec<u32>, fn() -> SyncError>;

struct TestPages<const N: usize>([TestPage; N]);

impl<const N: usize> PageSource for TestPages<N> {
    type Item = u32;
    type Cursor = usize;

    fn fetch_page(
        &self,
        cursor: Option<usize>,
    ) -> impl Future<Output = Result<Page<u32, usize>, SyncError>> {
        let index = cursor.unwrap_or(0);
        let items = self.0.get(index).cloned().unwrap_or_else(|| Ok(Vec::new()));
        std::future::ready(items.map_err(|err| err()).map(|items| Page {
            items,
            next: (index + 1 < N).then_some(index + 1),
        }))
    }
}

fn pages<const N: usize>(values: [TestPage; N]) -> SyncStream<TestPages<N>> {
    SyncStream::new(TestPages(values), NonZeroUsize::MIN, Duration::from_secs(1))
}

/// An empty result must complete successfully with no records.
#[tokio::test]
async fn empty_stream_completes() {
    let mut stream = pages([]).start().await.unwrap();
    assert!(stream.next().await.is_none());
}

/// Page boundaries must not change result order or omit items under backpressure.
#[tokio::test]
async fn pages_preserve_every_item_in_order() {
    let mut stream = pages([Ok(vec![1, 2]), Ok(vec![3, 4])]).start().await.unwrap();
    let mut items = Vec::new();
    while let Some(item) = stream.next().await {
        items.push(item.unwrap());
    }
    assert_eq!(items, [1, 2, 3, 4]);
}

/// Initial validation must fail before any stream data is exposed.
#[tokio::test]
async fn first_page_error_is_initial_status() {
    let result = pages([Err(|| SyncError::InvalidRequest("range"))]).start().await;
    assert_eq!(result.unwrap_err().into_v2_status().code(), Code::InvalidArgument);
}

/// A page failure after valid data must terminate the stream with a failure.
#[tokio::test]
async fn later_page_error_follows_delivered_items() {
    let mut stream = pages([
        Ok(vec![1]),
        Err(|| miden_node_store::DatabaseError::ReadSnapshotUnavailable.into()),
    ])
    .start()
    .await
    .unwrap();
    assert_eq!(stream.next().await.unwrap().unwrap(), 1);
    let status = stream.next().await.unwrap().unwrap_err().into_v2_status();
    assert_eq!(status.code(), Code::Unavailable);
    crate::tests::error_info(&status, "BACKEND_UNAVAILABLE");
    assert!(stream.next().await.is_none());
}

/// A full data buffer must not hide a stalled-reader failure behind successful completion.
#[tokio::test(start_paused = true)]
async fn stalled_reader_receives_terminal_error_even_when_buffer_is_full() {
    let mut stream = pages([Ok(vec![1, 2, 3])]).start().await.unwrap();
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(2)).await;
    tokio::task::yield_now().await;
    assert_eq!(stream.next().await.unwrap().unwrap(), 1);
    let status = stream.next().await.unwrap().unwrap_err().into_v2_status();
    assert_eq!(status.code(), Code::DeadlineExceeded);
    crate::tests::error_info(&status, "STREAM_SEND_TIMEOUT");
    assert!(stream.next().await.is_none());
}

struct BlockingPages {
    first: Vec<u32>,
    loads: mpsc::UnboundedSender<()>,
}

impl PageSource for BlockingPages {
    type Item = u32;
    type Cursor = ();

    async fn fetch_page(&self, cursor: Option<()>) -> Result<Page<u32, ()>, SyncError> {
        if cursor.is_some() {
            self.loads.send(()).unwrap();
            std::future::pending().await
        } else {
            Ok(Page {
                items: self.first.clone(),
                next: Some(()),
            })
        }
    }
}

/// Disconnected readers must not trigger more database work.
#[tokio::test]
async fn disconnect_prevents_next_page() {
    let (loads, mut observed) = mpsc::unbounded_channel();
    let source = BlockingPages { first: vec![1, 2, 3], loads };
    let stream = SyncStream::new(source, NonZeroUsize::MIN, Duration::from_secs(1))
        .start()
        .await
        .unwrap();
    tokio::task::yield_now().await;
    drop(stream);
    assert_eq!(observed.recv().await, None);
}

/// An invalid empty first page must fail before any stream data is exposed.
#[tokio::test]
async fn empty_first_page_is_an_initial_error() {
    let result = pages([Ok(vec![]), Ok(vec![1])]).start().await;
    assert_eq!(result.unwrap_err().into_v2_status().code(), Code::Internal);
}

/// An invalid empty continuation page must terminate the stream after any delivered items.
#[tokio::test]
async fn empty_continuation_page_is_a_terminal_error() {
    let mut stream = pages([Ok(vec![1]), Ok(vec![]), Ok(vec![2])]).start().await.unwrap();
    assert_eq!(stream.next().await.unwrap().unwrap(), 1);
    assert_eq!(
        stream.next().await.unwrap().unwrap_err().into_v2_status().code(),
        Code::Internal
    );
    assert!(stream.next().await.is_none());
}

/// A cursor promises another item even when the following page has no further cursor.
#[tokio::test]
async fn empty_final_page_after_cursor_is_a_terminal_error() {
    let mut stream = pages([Ok(vec![1]), Ok(vec![])]).start().await.unwrap();
    assert_eq!(stream.next().await.unwrap().unwrap(), 1);
    assert_eq!(
        stream.next().await.unwrap().unwrap_err().into_v2_status().code(),
        Code::Internal
    );
    assert!(stream.next().await.is_none());
}

/// Dropping a response must cancel an in-progress page load.
#[tokio::test]
async fn disconnect_cancels_pending_page() {
    let (loads, mut observed) = mpsc::unbounded_channel();
    let source = BlockingPages { first: vec![1], loads };
    let mut stream = SyncStream::new(source, NonZeroUsize::MIN, Duration::from_secs(1))
        .start()
        .await
        .unwrap();
    assert_eq!(stream.next().await.unwrap().unwrap(), 1);
    assert_eq!(observed.recv().await, Some(()));
    drop(stream);
    assert_eq!(observed.recv().await, None);
}
