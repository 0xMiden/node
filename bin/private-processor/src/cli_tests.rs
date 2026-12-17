use miden_node_private_record::EncodedGoldenOperatorKey;
use miden_node_proto::clients::{Builder, PrivateProcessorClient};
use miden_node_proto::generated::miden::processor::v1::ProcessPrivateTransactionRequest;
use miden_node_proto::generated::submission::{
    ProvenTransactionSubmission,
    SealedTransactionInputs,
};
use miden_node_proto::prost::Message;
use miden_node_utils::grpc::DEFAULT_MAX_DECODING_MESSAGE_SIZE;
use tonic::Code;

use super::*;

#[tokio::test]
async fn replay_enforces_default_and_configured_cli_limits() {
    check_replay_limit(None).await;
    check_replay_limit(Some(5 * 1024 * 1024)).await;
}

async fn check_replay_limit(configured: Option<usize>) {
    let limit = configured.unwrap_or(DEFAULT_MAX_DECODING_MESSAGE_SIZE);
    let submission = |len| ProcessPrivateTransactionRequest {
        submission: Some(ProvenTransactionSubmission {
            transaction: None,
            sealed_transaction_inputs: Some(SealedTransactionInputs {
                key_id: vec![],
                ciphertext: vec![0; len],
            }),
        }),
    };
    // These lengths use the same protobuf varint width for all nested messages.
    let overhead = submission(limit).encoded_len() - limit;
    let request = submission(limit - overhead);
    assert_eq!(request.encoded_len(), limit);
    let (_, commitment) = EncodedGoldenOperatorKey::from_bytes(include_bytes!(
        "../../../scripts/testdata/insecure-storage-key/validator-1/storage-key.bundle"
    ))
    .unwrap()
    .decode()
    .unwrap()
    .export_sealing_bundle();
    let mut args = vec![
        "miden-private-processor",
        "--address",
        "127.0.0.1:0",
        "--genesis-commitment",
        &Word::empty().to_hex(),
        "--signing-key.hex",
        &"0a".repeat(32),
        "--encryption-key.hex",
        &"0b".repeat(32),
        "--sealing-key-path",
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../scripts/testdata/insecure-storage-key/sealing-key-v1.bundle"
        ),
        "--sealing-key-commitment",
        &commitment.to_string(),
    ]
    .into_iter()
    .map(str::to_owned)
    .collect::<Vec<_>>();
    if let Some(size) = configured {
        args.push(format!("--grpc.max-decoding-message-size={size}"));
    }
    let options = Options::try_parse_from(args).unwrap();
    let (processor, listener) = start(options).await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap()).parse().unwrap();
    let (stop, shutdown) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(processor.serve(listener, async {
        let _ = shutdown.await;
    }));
    let mut client = Builder::new(url)
        .without_tls()
        .without_metadata_version()
        .without_metadata_genesis()
        .without_otel_context_injection()
        .connect_lazy::<PrivateProcessorClient>();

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
    let oversized = submission(limit - overhead + 1);
    assert_eq!(oversized.encoded_len(), limit + 1);
    let error = client.process_private_transaction(oversized).await.unwrap_err();
    assert_eq!(error.code(), Code::OutOfRange);
    assert_eq!(
        error.message(),
        format!(
            "Error, decoded message length too large: found {} bytes, the limit is: {limit} bytes",
            limit + 1
        )
    );
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}
