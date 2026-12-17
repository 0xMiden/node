use miden_node_proto::prost::Message;
use miden_protocol::Word;
use miden_protocol::block::BlockNumber;

use super::Journal;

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
    let error = Journal::open(":memory:".into()).unwrap_err().to_string();
    assert_eq!(error, "expected WAL for :memory:, SQLite returned memory");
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
    let journal = Journal::open(path.clone()).unwrap();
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
    let journal = Journal::open(path.clone()).unwrap();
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
