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

async fn publish(state: &State, writer: &mut miden_node_store::state::BlockWriter, value: u32) {
    use miden_protocol::block::{BlockBody, BlockHeader, BlockSignatures, SignedBlock};
    use miden_protocol::crypto::merkle::mmr::Mmr;
    use miden_protocol::transaction::PublicTransactionLogs;

    let headers = state
        .read(|view| {
            view.select_block_headers((0..=view.block_num().as_u32()).map(BlockNumber::from))
        })
        .await
        .unwrap();
    let parent = headers.last().unwrap();
    let mut mmr = Mmr::new();
    for header in &headers {
        mmr.add(header.commitment()).unwrap();
    }
    let forest = state.code_snapshot().2;
    let patch = patch(value);
    let mut roots: BTreeSet<_> = forest.procedure_digests().map(ProcedureRoot::from_raw).collect();
    roots.extend(patch.created_procedures());
    let root = CodeTree::with_entries(roots).unwrap().root();
    let body =
        BlockBody::new(vec![], vec![], vec![], vec![], PublicTransactionLogs::default(), patch)
            .unwrap();
    let header = BlockHeader::new(
        parent.commitment(),
        parent.block_num().child(),
        mmr.peaks().hash_peaks(),
        parent.account_root(),
        parent.nullifier_root(),
        root,
        body.compute_block_note_tree().root(),
        body.compute_transactions_commitment(),
        parent.validator_config().clone(),
        parent.fee_parameters().clone(),
        parent.protocol_config_commitment(),
        None,
        parent.timestamp() + 1,
    );
    let signed = SignedBlock::new_unchecked(header, body, BlockSignatures::new(vec![]).unwrap());
    writer.apply_block(signed, None).await.unwrap();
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

async fn bootstrap(directory: &tempfile::TempDir) -> Word {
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
    commitment
}

#[tokio::test]
async fn retry_journal_authenticates_each_setup_and_repairs_invalid_entries() {
    use miden_node_private_record::test_signed_record;
    let directory = tempfile::tempdir().unwrap();
    let genesis = bootstrap(&directory).await;
    let shutdown = CancellationToken::new();
    let (state, writer, _proof, task) =
        State::load(directory.path(), miden_node_utils::clap::StorageOptions::default())
            .await
            .unwrap()
            .start(shutdown.clone());
    let tx = crate::test_utils::MockProvenTxBuilder::with_account_index(1).build();
    let save = |signed| results::retain(&state, (&tx).into(), signed);
    let mut invalid = test_signed_record(&tx, genesis, 1, 1);
    invalid.record[0] ^= 1;
    assert!(save(invalid.clone()).await.is_err());
    let first = save(test_signed_record(&tx, genesis, 1, 1)).await.unwrap();
    let corrected = save(test_signed_record(&tx, genesis, 1, 2)).await.unwrap();
    let rotated = save(test_signed_record(&tx, genesis, 2, 2)).await.unwrap();
    assert_ne!(first, corrected);
    assert_ne!(corrected, rotated);
    assert_eq!(save(test_signed_record(&tx, genesis, 1, 2)).await.unwrap(), corrected);
    let db = rusqlite::Connection::open(state.processor_results_path()).unwrap();
    for bytes in [invalid.encode_to_vec(), vec![0xff]] {
        db.execute("UPDATE results SET signed_record = ?1", [bytes]).unwrap();
        let fresh = test_signed_record(&tx, genesis, 1, 1);
        assert_eq!(save(fresh.clone()).await.unwrap().result, Some(fresh));
    }
    shutdown.cancel();
    writer.stop(task).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn paged_updates_and_restart_preserve_the_sequencers_proposal() {
    let directory = tempfile::tempdir().unwrap();
    let commitment = bootstrap(&directory).await;
    let shutdown = CancellationToken::new();
    let (state, mut writer, _proof, task) =
        State::load(directory.path(), miden_node_utils::clap::StorageOptions::default())
            .await
            .unwrap()
            .start(shutdown.clone());
    let mut processor = start(commitment, shutdown.clone()).await;
    processor.propose(4.into(), Word::empty(), Arc::clone(patch(1001).mast()));
    processor.hydrate(&state).await.unwrap();
    let replacement = Word::from([123u32; 4]);
    processor.propose(4.into(), replacement, Arc::clone(patch(1002).mast()));
    processor.sync(&state, BlockNumber::GENESIS, 1).await.unwrap();
    processor.clone().confirmed_only().hydrate(&state).await.unwrap();
    assert_eq!(status(&processor).await.pending_block_commitment, Some(replacement.into()));

    publish(&state, &mut writer, 9001).await;
    publish(&state, &mut writer, 9002).await;
    processor.sync(&state, 2.into(), 1).await.unwrap();
    assert_eq!(
        status(&processor).await.confirmed_code_tree_root,
        Some(state.code_snapshot().1.as_word().into())
    );

    // The cold processor cannot apply the third patch without the two earlier pages.
    processor.client = start(commitment, shutdown.clone()).await.client;
    publish(&state, &mut writer, 9003).await;
    processor.sync(&state, 3.into(), 1).await.unwrap();
    let (_, root, _) = state.code_snapshot();
    let recovered = status(&processor).await;
    assert_eq!(recovered.confirmed_code_tree_root, Some(root.as_word().into()));
    assert_eq!(recovered.pending_block_commitment, Some(replacement.into()));
    shutdown.cancel();
    writer.stop(task).await;
}
