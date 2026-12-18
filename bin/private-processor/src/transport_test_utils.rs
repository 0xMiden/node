use miden_node_proto::clients::{Builder, PrivateProcessorClient};
use miden_node_proto::generated::miden::processor::v1::ProcessPrivateTransactionRequest;
use miden_node_proto::generated::submission::{
    ProvenTransactionSubmission,
    SealedTransactionInputs,
};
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

pub(super) async fn assert_replay_limit(client: &mut PrivateProcessorClient, limit: usize) {
    let submission = |len| ProcessPrivateTransactionRequest {
        submission: Some(ProvenTransactionSubmission {
            transaction: None,
            sealed_transaction_inputs: Some(SealedTransactionInputs {
                key_id: vec![],
                ciphertext: vec![0; len],
            }),
        }),
    };
    let request = sized_request(limit, submission);
    let error = client.process_private_transaction(request).await.unwrap_err();
    assert_eq!(error.code(), Code::InvalidArgument);
    let ty = std::any::type_name::<ProvenTransactionSubmission>();
    let missing = format!("field {ty}::transaction is missing");
    assert_eq!(
        error.message(),
        format!(
            "failed to decode: transaction: {missing}\ncaused by: transaction: {missing}\ncaused by: {missing}"
        )
    );
    let oversized = sized_request(limit + 1, submission);
    let error = client.process_private_transaction(oversized).await.unwrap_err();
    assert_transport_limit(&error, limit);
}
