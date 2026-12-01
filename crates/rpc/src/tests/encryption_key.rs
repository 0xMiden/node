use miden_protocol::crypto::dsa::ecdsa_k256_keccak::SigningKey;

use super::*;

async fn advance_tip(store: &mut TestStore, signer_seed: u8, validator_seed: u8) {
    let signer = SigningKey::read_from_bytes(&[signer_seed; 32]).unwrap();
    let next = SigningKey::read_from_bytes(&[validator_seed; 32]).unwrap();
    let header = store.state.view().get_block_header(None, false).await.unwrap().0.unwrap();
    let config = store
        .state
        .view()
        .get_protocol_config(header.protocol_config_commitment())
        .await
        .unwrap()
        .unwrap();
    let validators = ValidatorConfig::new(vec![next.public_key()], 1).unwrap();
    let (header, body, _) =
        next_sync_test_block(store, &config, Some(validators)).await.into_parts();
    let sig = signer.sign(header.commitment());
    let block = SignedBlock::new(header, body, BlockSignatures::new(vec![sig]).unwrap()).unwrap();
    store.writer.apply_block(block, None).await.unwrap();
}

async fn get(client: &mut RpcClient) -> tonic::Result<proto::submission::TransactionEncryptionKey> {
    Ok(client
        .get_transaction_encryption_key(
            proto::miden::node::v1::GetTransactionEncryptionKeyRequest {},
        )
        .await?
        .into_inner()
        .key
        .unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn encryption_key_refreshes_at_activation_and_retains_schedule_after_failure() {
    let mut store = TestStore::start().await;
    let genesis = store.genesis_commitment();
    let announced = signed_key_at(genesis, 7, 1, Some((2, 1)));
    let (tx, keys) = tokio::sync::watch::channel(Some(announced.clone()));
    let (validator, _, _, _server) = start_key_validator(keys, None).await;
    let rpc = full_node(&store, vec![validator]);
    let get = || lookup(&rpc);
    assert_eq!(get().await.unwrap(), announced);
    advance_tip(&mut store, 7, 7).await;
    tx.send_replace(Some(signed_key_at(genesis, 7, 1, None)));
    assert_eq!(get().await.unwrap_err().code(), tonic::Code::Unavailable);
    let promoted = signed_key_at(genesis, 7, 2, None);
    tx.send_replace(Some(promoted.clone()));
    assert_eq!(get().await.unwrap(), promoted);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn encryption_key_checks_latest_signer_during_lookup_and_on_cache_hit() {
    let store = TestStore::start().await;
    let genesis = store.genesis_commitment();
    let (tx, keys) = tokio::sync::watch::channel(None);
    let (validator, calls, _, _server) = start_key_validator(keys, None).await;
    let (mut client, mut store, _source) =
        start_source_rpc_with_store(dummy_client(), vec![validator], store, None).await;
    let old = signed_key_at(genesis, 7, 1, None);
    let first = get(&mut client);
    let (result, ()) = tokio::join!(first, async {
        while calls.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
        advance_tip(&mut store, 7, 8).await;
        tx.send_replace(Some(old));
    });
    assert_eq!(result.unwrap_err().code(), tonic::Code::Unavailable);
    let new = signed_key_at(genesis, 8, 1, None);
    tx.send_replace(Some(new.clone()));
    assert_eq!(get(&mut client).await.unwrap(), new);
    advance_tip(&mut store, 8, 7).await;
    assert_eq!(get(&mut client).await.unwrap_err().code(), tonic::Code::Unavailable);
}

fn full_node(store: &TestStore, validators: Vec<ValidatorClient>) -> RpcService {
    let mut rpc = RpcService::new(
        Arc::clone(&store.state),
        RpcBackend::full_node(
            dummy_client(),
            Some(PreAuthSubmission::new(validators, dummy_client()).unwrap()),
        ),
        None,
        NonZeroUsize::MIN,
        None,
    );
    rpc.set_genesis_commitment(store.genesis_commitment()).unwrap();
    rpc
}

async fn lookup(rpc: &RpcService) -> tonic::Result<proto::submission::TransactionEncryptionKey> {
    rpc.get_transaction_encryption_key(Request::new(
        proto::miden::node::v1::GetTransactionEncryptionKeyRequest {},
    ))
    .await
    .map(|response| response.into_inner().key.unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn encryption_key_discovers_and_preserves_a_new_announcement() {
    let mut store = TestStore::start().await;
    let genesis = store.genesis_commitment();
    let original = signed_key_at(genesis, 7, 1, None);
    let announced = signed_key_at(genesis, 7, 1, Some((2, 1)));
    let (tx, keys) = tokio::sync::watch::channel(Some(original.clone()));
    let (validator, _, _, _server) = start_key_validator(keys, None).await;
    let mut rpc = full_node(&store, vec![validator]);
    rpc.configure_encryption_key_cache(Duration::ZERO, Duration::from_secs(2));
    assert_eq!(lookup(&rpc).await.unwrap(), original);
    tx.send_replace(Some(announced.clone()));
    assert_eq!(lookup(&rpc).await.unwrap(), announced);
    tx.send_replace(Some(original.clone()));
    assert_eq!(lookup(&rpc).await.unwrap_err().code(), tonic::Code::Unavailable);
    tx.send_replace(Some(announced.clone()));
    assert_eq!(lookup(&rpc).await.unwrap(), announced);
    advance_tip(&mut store, 7, 7).await;
    let replacement = signed_key_at(genesis, 7, 2, None);
    tx.send_replace(Some(replacement.clone()));
    assert_eq!(lookup(&rpc).await.unwrap(), replacement);
    tx.send_replace(Some(original));
    assert_eq!(lookup(&rpc).await.unwrap_err().code(), tonic::Code::Unavailable);
}

#[tokio::test]
async fn encryption_key_skips_past_activation_on_cold_lookup() {
    let store = TestStore::start().await;
    let genesis = store.genesis_commitment();
    let outdated = signed_key_at(genesis, 7, 1, Some((2, 0)));
    let (stale, count, _, _server) = start_validator(outdated, None).await;
    let (tx, keys) = tokio::sync::watch::channel(None);
    let (slow, _, _, _other) = start_key_validator(keys, None).await;
    let rpc = full_node(&store, vec![stale, slow]);
    let expected = signed_key_at(genesis, 7, 2, None);
    let (result, ()) = tokio::join!(lookup(&rpc), async {
        while count.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
        tx.send_replace(Some(expected.clone()));
    });
    assert_eq!(result.unwrap(), expected);
}

pub(crate) async fn service_after_signer_change()
-> (RpcService, proto::submission::TransactionEncryptionKey, ValidatorConfig) {
    let mut store = TestStore::start().await;
    let stale = signed_key_at(store.genesis_commitment(), 7, 1, None);
    let validators = store
        .state
        .view()
        .get_block_header(None, false)
        .await
        .unwrap()
        .0
        .unwrap()
        .validator_config()
        .clone();
    advance_tip(&mut store, 7, 8).await;
    (full_node(&store, vec![dummy_client()]), stale, validators)
}

#[tokio::test]
async fn stalled_encryption_key_refresh_returns_unavailable_on_public_rpc() {
    let (_tx, keys) = tokio::sync::watch::channel(None);
    let (validator, _, _, _server) = start_key_validator(keys, None).await;
    let options = GrpcOptions {
        request_timeout: Duration::from_millis(250),
        ..GrpcOptions::test()
    };
    let (mut client, _, _store, _rpc) = start_rpc_with_validator(false, options, validator).await;
    assert_eq!(get(&mut client).await.unwrap_err().code(), tonic::Code::Unavailable);
}
