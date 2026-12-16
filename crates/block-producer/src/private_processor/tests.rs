use std::collections::BTreeSet;

use miden_node_private_record::EncodedGoldenOperatorKey;
use miden_node_store::GenesisState;
use miden_node_utils::fee::{test_fee_params, test_protocol_config};
use miden_private_processor::PrivateProcessor;
use miden_protocol::block::code_tree::CodeTree;
use miden_protocol::block::{BlockCodePatch, ValidatorConfig};
use miden_protocol::code::ProcedureRoot;
use miden_protocol::crypto::dsa::ecdsa_k256_keccak::SigningKey;
use miden_protocol::crypto::dsa::eddsa_25519_sha512::KeyExchangeKey;
use tokio::net::TcpListener;

use super::*;

async fn start(genesis: Word, shutdown: CancellationToken) -> Processor {
    let operator = EncodedGoldenOperatorKey::from_bytes(include_bytes!(
        "../../../../scripts/testdata/insecure-storage-key/validator-1/storage-key.bundle"
    ))
    .unwrap()
    .decode()
    .unwrap();
    let service = PrivateProcessor::new(
        genesis,
        SigningKey::new(),
        KeyExchangeKey::new(),
        operator.sealing_bundle(),
    )
    .await
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap()).parse().unwrap();
    tokio::spawn(service.serve(listener, shutdown.cancelled_owned()));
    Processor::new(url, Duration::from_secs(10), 1024 * 1024).unwrap()
}

fn patch(value: u32) -> BlockCodePatch {
    let package = miden_protocol::testing::assembler::assemble_test_package(
        "processor-test",
        "test::registry",
        &format!("pub proc entry push.{value} drop end"),
    );
    BlockCodePatch::new(package.mast_forest().clone()).unwrap()
}

async fn status(processor: &Processor) -> wire::StatusResponse {
    processor
        .client
        .clone()
        .status(wire::StatusRequest {})
        .await
        .unwrap()
        .into_inner()
}

#[tokio::test]
async fn paged_updates_and_restart_preserve_the_sequencers_proposal() {
    let directory = tempfile::tempdir().unwrap();
    let genesis = GenesisState::new(
        vec![],
        test_fee_params(),
        0,
        ValidatorConfig::new(vec![SigningKey::new().public_key()], 1).unwrap(),
        test_protocol_config(),
    )
    .into_block()
    .unwrap();
    let commitment = genesis.inner().header().commitment();
    State::bootstrap(genesis, directory.path()).await.unwrap();
    let shutdown = CancellationToken::new();
    let (state, writer, _proof, task) =
        State::load(directory.path(), miden_node_utils::clap::StorageOptions::default())
            .await
            .unwrap()
            .start(shutdown.clone());
    let mut processor = start(commitment, shutdown.clone()).await;
    let (_, root, forest) = state.code_snapshot();
    processor.propose(4.into(), Word::empty(), Arc::clone(&forest));
    processor.hydrate(&state).await.unwrap();
    let replacement = Word::from([123u32; 4]);
    processor.propose(4.into(), replacement, Arc::clone(&forest));
    processor
        .sync(&state, BlockNumber::GENESIS, |n| state.code_patches(n))
        .await
        .unwrap();
    processor.clone().confirmed_only().hydrate(&state).await.unwrap();
    assert_eq!(status(&processor).await.pending_block_commitment, Some(replacement.into()));

    let page = |next: u64| {
        let number = u32::try_from(next).unwrap();
        let mut roots: BTreeSet<_> =
            forest.procedure_digests().map(ProcedureRoot::from_raw).collect();
        for i in 1..=number {
            roots.extend(patch(9000 + i).created_procedures());
        }
        CommittedCodePatch {
            block_num: number.into(),
            patch: patch(9000 + number),
            root: CodeTree::with_entries(roots).unwrap().root(),
        }
    };
    processor
        .sync(&state, 2.into(), |n| std::future::ready(Ok(vec![page(n)])))
        .await
        .unwrap();
    assert_eq!(
        status(&processor).await.confirmed_code_tree_root,
        Some(page(2).root.as_word().into())
    );

    // The new process has no earlier pages. Its rejection must trigger a global snapshot.
    processor.client = start(commitment, shutdown.clone()).await.client;
    processor
        .sync(&state, 3.into(), |n| {
            assert_eq!(n, 3);
            std::future::ready(Ok(vec![page(n)]))
        })
        .await
        .unwrap();
    let recovered = status(&processor).await;
    assert_eq!(recovered.confirmed_code_tree_root, Some(root.as_word().into()));
    assert_eq!(recovered.pending_block_commitment, Some(replacement.into()));
    shutdown.cancel();
    writer.stop(task).await;
}
