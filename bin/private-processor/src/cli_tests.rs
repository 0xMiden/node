use miden_node_private_record::EncodedGoldenOperatorKey;
use miden_node_utils::grpc::DEFAULT_MAX_DECODING_MESSAGE_SIZE;

use super::transport_test_utils::{assert_replay_limit, serve};
use super::*;

#[tokio::test]
async fn replay_enforces_default_and_configured_cli_limits() {
    for limit in [None, Some(3 * 1024 * 1024), Some(5 * 1024 * 1024)] {
        check_replay_limit(limit).await;
    }
}

#[tokio::test]
async fn cli_rejects_reused_key_material() {
    let mut options = options(None);
    options.encryption_key.clone_from(&options.signing_key);
    let error = start(options).await.err().expect("identical keys must fail");
    assert_eq!(error.to_string(), "use distinct signing and encryption keys");
}

fn options(configured: Option<usize>) -> Options {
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
    Options::try_parse_from(args).unwrap()
}

async fn check_replay_limit(configured: Option<usize>) {
    let limit = configured.unwrap_or(DEFAULT_MAX_DECODING_MESSAGE_SIZE);
    let (processor, listener) = start(options(configured)).await.unwrap();
    let (mut client, stop, task) = serve(processor, listener);
    assert_replay_limit(&mut client, limit).await;
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}
