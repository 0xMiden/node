use std::collections::BTreeSet;

use miden_node_private_record::EncodedGoldenOperatorKey;
use miden_node_proto::VerifyWith;
use miden_node_proto::domain::encryption::{
    TransactionInputsSealer,
    TrustedTransactionEncryptionState,
};
use miden_node_store::GenesisState;
use miden_node_utils::fee::{test_fee_params, test_protocol_config};
use miden_private_processor::PrivateProcessor;
use miden_protocol::block::code_tree::CodeTree;
use miden_protocol::block::{BlockCodePatch, ValidatorConfig};
use miden_protocol::code::ProcedureRoot;
use miden_protocol::crypto::dsa::ecdsa_k256_keccak::SigningKey;
use miden_protocol::crypto::dsa::eddsa_25519_sha512::KeyExchangeKey;
use miden_protocol::utils::serde::Deserializable;
use miden_testing::{Auth, MockChainBuilder};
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
        SigningKey::read_from_bytes(&[10; 32]).unwrap(),
        KeyExchangeKey::read_from_bytes(&[11; 32]).unwrap(),
        operator.sealing_bundle(),
    )
    .await
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap()).parse().unwrap();
    tokio::spawn(service.serve(listener, shutdown.cancelled_owned()));
    Processor::new(url, Duration::from_secs(10), 1024 * 1024).unwrap()
}

struct Proposal {
    reference: Word,
    forest: Arc<MastForest>,
    submission: wire::ProcessPrivateTransactionRequest,
}

impl Proposal {
    async fn new(auth: Auth, processor: &Processor, genesis: Word) -> Self {
        use miden_protocol::asset::FungibleAsset;
        use miden_protocol::note::NoteType;
        use miden_protocol::testing::account_id::{
            ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET,
            ACCOUNT_ID_SENDER,
        };

        let mut builder = MockChainBuilder::new();
        let wallet = builder.add_existing_wallet(auth).unwrap();
        let asset =
            FungibleAsset::new(ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET.try_into().unwrap(), 100).unwrap();
        let note = builder
            .add_p2id_note(
                ACCOUNT_ID_SENDER.try_into().unwrap(),
                wallet.id(),
                &[asset.into()],
                NoteType::Private,
            )
            .unwrap();
        let chain = builder.build().unwrap();
        let executed = Box::pin(
            chain
                .build_transaction(wallet.id())
                .authenticated_input_note(note)
                .build()
                .unwrap()
                .execute_provable(),
        )
        .await
        .unwrap();
        let inputs = executed.executed_transaction().tx_inputs().clone();
        let tx = miden_tx::LocalTransactionProver::default().prove(executed).unwrap();
        let signer = SigningKey::read_from_bytes(&[10; 32]).unwrap();
        let key = processor
            .encryption_key()
            .await
            .unwrap()
            .verify_with(TrustedTransactionEncryptionState::new(genesis, &[signer.public_key()]))
            .unwrap();
        let sealed = TransactionInputsSealer::new(key).seal(tx.id(), &inputs).unwrap();
        Self {
            reference: tx.ref_block_commitment(),
            forest: Arc::clone(chain.code_registry().mast()),
            submission: wire::ProcessPrivateTransactionRequest {
                submission: Some(ProvenTransactionSubmission {
                    transaction: Some((&tx).into()),
                    sealed_transaction_inputs: Some(sealed),
                }),
            },
        }
    }

    async fn replay(&self, processor: &Processor) -> tonic::Result<()> {
        let response = processor
            .client
            .clone()
            .process_private_transaction(self.submission.clone())
            .await?;
        assert!(response.into_inner().result.is_some());
        Ok(())
    }

    async fn assert_missing(&self, processor: &Processor, current: Word) {
        let error = self.replay(processor).await.unwrap_err();
        assert!(sync_required(&error), "{error}");
        let details = wire::CodeSyncRequired::decode(error.details()).unwrap();
        assert_eq!(details.pending_block_commitment, Some(current.into()));
        assert_eq!(
            details.confirmed_code_tree_root,
            status(processor).await.confirmed_code_tree_root
        );
    }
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
    .into_block_with_empty_registry()
    .unwrap();
    let commitment = genesis.inner().header().commitment();
    State::bootstrap(genesis, directory.path()).await.unwrap();
    commitment
}

fn capture_journal_events<T>(attempt: impl FnOnce() -> T) -> (T, Vec<serde_json::Value>) {
    use std::io::Seek;

    use tracing_subscriber::util::SubscriberInitExt;

    let mut log = tempfile::tempfile().unwrap();
    let subscriber = tracing_subscriber::fmt()
        .json()
        .without_time()
        .with_max_level(miden_node_tracing::Level::INFO)
        .with_writer(log.try_clone().unwrap())
        .finish();
    let guard = subscriber.set_default();
    let result = attempt();
    drop(guard);
    log.rewind().unwrap();
    let events = serde_json::Deserializer::from_reader(log)
        .into_iter::<serde_json::Value>()
        .map(Result::unwrap)
        .filter(|event| {
            matches!(
                event["fields"]["message"].as_str(),
                Some(
                    "Verified signed processor journal entry"
                        | "Invalid signed processor journal entry"
                )
            )
        })
        .collect();
    (result, events)
}

/// Read the journal key from the event used by the operator recovery procedure.
fn capture_recovery_key<T>(
    level: &str,
    message: &str,
    attempt: impl FnOnce() -> T,
) -> (T, [Vec<u8>; 4]) {
    let (result, events) = capture_journal_events(attempt);
    let [event] = events.as_slice() else {
        panic!("expected one journal event, got {events:?}")
    };
    assert_eq!(event["level"], level);
    let fields = &event["fields"];
    assert_eq!(fields["message"], message);
    let key = ["journal.digest", "journal.writer", "journal.epoch", "journal.setup"]
        .map(|name| hex::decode(fields[name].as_str().unwrap()).unwrap());
    (result, key)
}

#[test]
fn journal_rejects_stores_without_wal() {
    let error = results::Journal::open(":memory:".into()).unwrap_err().to_string();
    assert_eq!(error, "expected WAL for :memory:, SQLite returned memory");
}

fn journal_processor() -> Processor {
    Processor::new("http://127.0.0.1:1".parse().unwrap(), Duration::from_secs(1), 1024).unwrap()
}

#[tokio::test]
async fn concurrent_retries_share_one_result_while_a_reader_holds_a_snapshot() {
    use miden_node_private_record::test_signed_record;

    let directory = tempfile::tempdir().unwrap();
    let genesis = bootstrap(&directory).await;
    let shutdown = CancellationToken::new();
    let (state, writer, _proof, task) =
        State::load(directory.path(), miden_node_utils::clap::StorageOptions::default())
            .await
            .unwrap()
            .start(shutdown.clone());
    let processor = journal_processor();
    let replica = processor.clone().confirmed_only();
    let (a, b) = tokio::try_join!(processor.journal(&state), replica.journal(&state)).unwrap();
    assert!(Arc::ptr_eq(a, b));
    let reader = rusqlite::Connection::open(state.processor_results_path()).unwrap();
    reader.execute_batch("BEGIN; SELECT * FROM results;").unwrap();
    let tx = crate::test_utils::MockProvenTxBuilder::with_account_index(1).build();
    let save = async |client: &Processor| {
        client
            .retain(&state, (&tx).into(), test_signed_record(&tx, genesis, 1, 3))
            .await
            .unwrap()
    };
    let (first, retry) = tokio::join!(save(&processor), save(&replica));
    assert_eq!(retry, first);
    reader.execute_batch("COMMIT").unwrap();
    drop((reader, processor, replica));
    assert_eq!(save(&journal_processor()).await, first);
    shutdown.cancel();
    writer.stop(task).await;
}

#[tokio::test]
async fn startup_rejects_a_journal_from_another_store() {
    let processor = journal_processor();
    let directory = tempfile::tempdir().unwrap();
    let other = tempfile::tempdir().unwrap();
    bootstrap(&directory).await;
    let genesis = bootstrap(&other).await;
    let shutdown = CancellationToken::new();
    let (state, writer, _proof, task) =
        State::load(directory.path(), miden_node_utils::clap::StorageOptions::default())
            .await
            .unwrap()
            .start(shutdown.clone());
    processor.journal(&state).await.unwrap();
    let (other_state, other_writer, _other_proof, other_task) =
        State::load(other.path(), miden_node_utils::clap::StorageOptions::default())
            .await
            .unwrap()
            .start(shutdown.clone());
    let expected = format!(
        "processor journal already open at {}, requested {}",
        state.processor_results_path().display(),
        other_state.processor_results_path().display(),
    );
    let tx = crate::test_utils::MockProvenTxBuilder::with_account_index(1).build();
    let record = miden_node_private_record::test_signed_record(&tx, genesis, 1, 3);
    let error = processor.retain(&other_state, (&tx).into(), record).await.unwrap_err();
    assert_eq!(error.to_string(), expected);
    let stop = CancellationToken::new();
    stop.cancel();
    let error = processor.run(Arc::clone(&other_state), stop).await.unwrap_err();
    assert_eq!(error.to_string(), expected);
    shutdown.cancel();
    writer.stop(task).await;
    other_writer.stop(other_task).await;
}

#[rstest::rstest]
#[case::at_expiry(BlockNumber::from(10))]
#[case::skipped_expiry(BlockNumber::from(11))]
fn journal_prunes_expired_entries_and_keeps_unexpired_neighbors(#[case] next_write: BlockNumber) {
    use miden_node_private_record::{PrivateRecordChainId, test_signed_record};
    use miden_protocol::transaction::ProvenTransaction;

    use crate::test_utils::MockProvenTxBuilder;

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("results.sqlite3");
    let genesis = Word::from([42u32; 4]);
    let early = MockProvenTxBuilder::with_account_index(1)
        .expiration_block_num(10.into())
        .build();
    let later = MockProvenTxBuilder::with_account_index(2)
        .expiration_block_num(12.into())
        .build();
    let journal = results::Journal::open(path.clone()).unwrap();
    let save = |tx: &ProvenTransaction, tip| {
        journal
            .retain_in_journal(
                tip,
                PrivateRecordChainId::new(genesis.as_bytes()),
                tx.into(),
                test_signed_record(tx, genesis, 1, 3),
            )
            .unwrap()
    };
    let original = save(&early, BlockNumber::GENESIS);
    let neighbor = save(&later, BlockNumber::GENESIS);
    let db = rusqlite::Connection::open(&path).unwrap();
    let rows = || {
        db.prepare("SELECT expires, signed_record FROM results ORDER BY expires")
            .unwrap()
            .query_map([], |row| {
                Ok((BlockNumber::from(row.get::<_, u32>(0)?), row.get::<_, Vec<u8>>(1)?))
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap()
    };
    assert_eq!(save(&early, 9.into()), original);
    let early_row = (early.expiration_block_num(), original.result.unwrap().encode_to_vec());
    let later_row =
        (later.expiration_block_num(), neighbor.result.as_ref().unwrap().encode_to_vec());
    assert_eq!(rows(), [early_row, later_row.clone()]);
    assert_eq!(save(&later, next_write), neighbor);
    assert_eq!(rows(), [later_row]);
}

#[test]
fn retry_journal_authenticates_each_setup_and_preserves_invalid_entries() {
    use miden_node_private_record::{
        PrivateRecordChainId,
        RecordVerificationError,
        test_signed_record,
    };

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("results.sqlite3");
    let genesis = Word::from([43u32; 4]);
    let tx = crate::test_utils::MockProvenTxBuilder::with_account_index(1).build();
    let journal = results::Journal::open(path.clone()).unwrap();
    let save = |signed| {
        journal.retain_in_journal(
            BlockNumber::GENESIS,
            PrivateRecordChainId::new(genesis.as_bytes()),
            (&tx).into(),
            signed,
        )
    };
    let mut invalid = test_signed_record(&tx, genesis, 1, 3);
    invalid.signature = test_signed_record(&tx, genesis, 1, 3).signature;
    let err = save(invalid.clone()).unwrap_err();
    assert_eq!(
        err.downcast_ref::<RecordVerificationError>(),
        Some(&RecordVerificationError::InvalidSignature)
    );

    let (first, inserted) =
        capture_journal_events(|| save(test_signed_record(&tx, genesis, 1, 3)).unwrap());
    assert!(inserted.is_empty(), "fresh insertion emitted {inserted:?}");
    let corrected = save(test_signed_record(&tx, genesis, 1, 4)).unwrap();
    let rotated = save(test_signed_record(&tx, genesis, 2, 4)).unwrap();
    assert_ne!(first, corrected);
    assert_ne!(corrected, rotated);
    let original = first.result.as_ref().unwrap().encode_to_vec();
    let db = rusqlite::Connection::open(&path).unwrap();
    for (bytes, signature_error) in [(invalid.encode_to_vec(), true), (vec![0xff], false)] {
        let changed = db
            .execute(
                "UPDATE results SET signed_record = ?1 WHERE signed_record = ?2",
                rusqlite::params![bytes, original],
            )
            .unwrap();
        assert_eq!(changed, 1);
        let retry = test_signed_record(&tx, genesis, 1, 3);
        let (error, [digest, writer, epoch, setup]) =
            capture_recovery_key("WARN", "Invalid signed processor journal entry", || {
                save(retry).unwrap_err()
            });
        assert_eq!(
            error.to_string(),
            format!("restore the signed processor result for transaction {} from backup", tx.id())
        );
        if signature_error {
            assert_eq!(
                error.downcast_ref::<RecordVerificationError>(),
                Some(&RecordVerificationError::InvalidSignature)
            );
        }
        let stored: Vec<u8> = db
            .query_row("SELECT signed_record FROM results WHERE digest = ?1 AND writer = ?2 AND epoch = ?3 AND setup = ?4",
                rusqlite::params![digest, writer, epoch, setup], |row| row.get(0))
            .unwrap();
        assert_eq!(stored, bytes);
        let restored = db.execute(
            "UPDATE results SET signed_record = ?5 WHERE digest = ?1 AND writer = ?2 AND epoch = ?3 AND setup = ?4",
            rusqlite::params![digest, writer, epoch, setup, original],
        ).unwrap();
        assert_eq!(restored, 1);
        let retry = test_signed_record(&tx, genesis, 1, 3);
        let (reused, verified_key) =
            capture_recovery_key("INFO", "Verified signed processor journal entry", || {
                save(retry).unwrap()
            });
        assert_eq!(verified_key, [digest, writer, epoch, setup]);
        assert_eq!(reused, first);
        assert_eq!(save(test_signed_record(&tx, genesis, 1, 4)).unwrap(), corrected);
        assert_eq!(save(test_signed_record(&tx, genesis, 2, 4)).unwrap(), rotated);
    }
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
    let first = Proposal::new(Auth::basic_ecdsa(), &processor, commitment).await;
    let second = Proposal::new(Auth::IncrNonce, &processor, commitment).await;
    processor.propose(4.into(), first.reference, Arc::clone(&first.forest));
    processor.hydrate(&state).await.unwrap();
    first.replay(&processor).await.unwrap();
    let replacement = second.reference;
    processor.propose(4.into(), replacement, Arc::clone(&first.forest));
    processor.sync(&state, BlockNumber::GENESIS, NonZeroU32::MIN).await.unwrap();
    second.assert_missing(&processor, replacement).await;
    processor.propose(4.into(), replacement, Arc::clone(&second.forest));
    processor.sync(&state, BlockNumber::GENESIS, NonZeroU32::MIN).await.unwrap();
    processor.clone().confirmed_only().hydrate(&state).await.unwrap();
    assert_eq!(status(&processor).await.pending_block_commitment, Some(replacement.into()));

    first.assert_missing(&processor, replacement).await;
    second.replay(&processor).await.unwrap();

    publish(&state, &mut writer, 9001).await;
    publish(&state, &mut writer, 9002).await;
    processor.sync(&state, 2.into(), NonZeroU32::MIN).await.unwrap();
    assert_eq!(
        status(&processor).await.confirmed_code_tree_root,
        Some(state.code_snapshot().1.as_word().into())
    );

    // The cold processor cannot apply the third patch without the two earlier pages.
    processor.client = start(commitment, shutdown.clone()).await.client;
    publish(&state, &mut writer, 9003).await;
    processor.sync(&state, 3.into(), NonZeroU32::MIN).await.unwrap();
    let (_, root, _) = state.code_snapshot();
    let recovered = status(&processor).await;
    assert_eq!(recovered.confirmed_code_tree_root, Some(root.as_word().into()));
    assert_eq!(recovered.pending_block_commitment, Some(replacement.into()));
    first.assert_missing(&processor, replacement).await;
    second.replay(&processor).await.unwrap();
    shutdown.cancel();
    writer.stop(task).await;
}
