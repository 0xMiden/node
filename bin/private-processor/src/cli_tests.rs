use miden_node_private_record::test_operator_keys;
use miden_node_proto::VerifyWith;
use miden_node_proto::domain::encryption::TrustedTransactionEncryptionState;
use miden_node_proto::generated::miden::processor::v1 as wire;
use miden_node_utils::genesis::GenesisBlock;
use miden_node_utils::grpc::DEFAULT_MAX_DECODING_MESSAGE_SIZE;
use miden_protocol::block::{BlockSignatures, SignedBlock};
use miden_testing::MockChainBuilder;

use super::transport_test_utils::{assert_replay_limit, serve};
use super::*;

fn options(root: &std::path::Path, extra: &[&str]) -> Options {
    let (bundle, commitment) = test_operator_keys()[0].export_sealing_bundle();
    let path = root.join("sealing.bundle");
    fs_err::write(&path, bundle.to_bytes()).unwrap();
    Options::try_parse_from(
        [
            "miden-private-processor",
            "--address",
            "127.0.0.1:0",
            "--sealing-key-path",
            path.to_str().unwrap(),
            "--sealing-key-commitment",
            &commitment.to_string(),
        ]
        .into_iter()
        .chain(extra.iter().copied()),
    )
    .unwrap()
}

#[tokio::test]
async fn replay_enforces_default_and_configured_cli_limits() {
    let root = tempfile::tempdir().unwrap();
    for limit in [None, Some(3 * 1024 * 1024), Some(5 * 1024 * 1024)] {
        let genesis = Word::empty().to_hex();
        let mut args = vec!["--genesis-commitment", &genesis];
        let size;
        if let Some(value) = limit {
            size = format!("--grpc.max-decoding-message-size={value}");
            args.push(&size);
        }
        let (processor, listener) =
            start(options(root.path(), &args), SigningKey::new(), KeyExchangeKey::new())
                .await
                .unwrap();
        let (mut client, stop, task) = serve(processor, listener);
        assert_replay_limit(&mut client, limit.unwrap_or(DEFAULT_MAX_DECODING_MESSAGE_SIZE)).await;
        stop.send(()).unwrap();
        task.await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn genesis_file_binds_attestation_to_advertised_identity() -> anyhow::Result<()> {
    let root = tempfile::tempdir()?;
    let chain = MockChainBuilder::new().build()?;
    let (header, body, ..) = chain.latest_block().into_parts();
    let signatures = BlockSignatures::new(Vec::new())?;
    let commitment = header.commitment();
    let genesis = GenesisBlock::new(
        SignedBlock::new(header, body, signatures)?,
        chain.protocol_config().clone(),
    )?;
    let path = root.path().join("genesis.dat");
    fs_err::write(&path, miden_node_persistence::encode(&genesis))?;
    let opts = options(root.path(), &["--genesis", path.to_str().unwrap()]);
    let signing_key = SigningKey::new();
    let public_key = signing_key.public_key();
    let (processor, listener) = start(opts, signing_key, KeyExchangeKey::new()).await?;
    let (mut client, stop, task) = serve(processor, listener);
    let status = client.status(wire::StatusRequest {}).await?.into_inner();
    assert_eq!(status.processor_public_key, Some((&public_key).into()));
    let key = client
        .get_transaction_encryption_key(wire::GetTransactionEncryptionKeyRequest {})
        .await?
        .into_inner()
        .key
        .unwrap();
    key.verify_with(TrustedTransactionEncryptionState::new(commitment, &[public_key]))
        .unwrap();
    stop.send(()).unwrap();
    task.await??;
    Ok(())
}

#[tokio::test]
async fn rejects_incorrect_sealing_commitment() {
    let root = tempfile::tempdir().unwrap();
    let mut opts = options(root.path(), &["--genesis-commitment", &Word::empty().to_hex()]);
    let actual = opts.sealing_key_commitment;
    opts.sealing_key_commitment = DkgOutputCommitment::from_bytes([0; 32]);
    let error = start(opts, SigningKey::new(), KeyExchangeKey::new())
        .await
        .err()
        .expect("mismatched commitment");
    assert_eq!(
        error.to_string(),
        format!(
            "sealing bundle DKG output commitment mismatch: expected {}, got {actual}",
            "00".repeat(32)
        )
    );
}
