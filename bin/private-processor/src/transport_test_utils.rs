use miden_node_proto::clients::{Builder, PrivateProcessorClient};
use miden_node_proto::prost::Message;
use tokio::net::TcpListener;
use tonic::{Code, Status};

use super::PrivateProcessor;

pub(super) fn serve(
    processor: PrivateProcessor,
    listener: TcpListener,
) -> (
    PrivateProcessorClient,
    tokio::sync::oneshot::Sender<()>,
    tokio::task::JoinHandle<anyhow::Result<()>>,
) {
    let url = format!("http://{}", listener.local_addr().unwrap()).parse().unwrap();
    let (stop, shutdown) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(processor.serve(listener, async {
        let _ = shutdown.await;
    }));
    let client = Builder::new(url)
        .without_tls()
        .without_metadata_version()
        .without_metadata_genesis()
        .without_otel_context_injection()
        .connect_lazy::<PrivateProcessorClient>();

    (client, stop, task)
}

pub(super) fn assert_transport_limit(error: &Status, limit: usize) {
    assert_eq!(error.code(), Code::OutOfRange);
    assert_eq!(
        error.message(),
        format!(
            "Error, decoded message length too large: found {} bytes, the limit is: {limit} bytes",
            limit + 1
        )
    );
}

// All payload lengths here use the same protobuf varint width, including the nested fields.
pub(super) fn sized_request<M: Message>(size: usize, build: impl Fn(usize) -> M) -> M {
    let overhead = build(size).encoded_len() - size;
    let message = build(size - overhead);
    assert_eq!(message.encoded_len(), size);
    message
}
