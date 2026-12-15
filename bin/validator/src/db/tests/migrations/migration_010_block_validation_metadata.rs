use miden_protocol::block::{BlockBody, BlockNumber, BlockSignatures, SignedBlock};
use miden_protocol::note::Note;
use miden_protocol::transaction::{PublicTransactionLogs, RawOutputNote};

use super::*;

#[tokio::test]
async fn migration_backfills_block_notes_from_existing_blocks() {
    let temp_dir = tempfile::tempdir().unwrap();
    let db_path = temp_dir.path().join("validator.sqlite3");
    crate::db::migrations::migrator()
        .unwrap()
        .create_database(&db_path)
        .unwrap()
        .migrate_to(9)
        .unwrap();

    let config = test_protocol_config();
    let genesis = genesis_block(&config);
    let note_1 = Note::mock_noop(Word::from([11_u32, 0, 0, 0]));
    let note_2 = Note::mock_noop(Word::from([22_u32, 0, 0, 0]));
    let out_1 = RawOutputNote::Full(note_1.clone()).into_output_note().unwrap();
    let out_2 = RawOutputNote::Full(note_2.clone()).into_output_note().unwrap();

    let body_1 = BlockBody::new_unchecked(
        vec![],
        vec![vec![(0_usize, out_1), (1_usize, out_2)]],
        vec![],
        vec![],
        PublicTransactionLogs::default(),
    );
    let mock_header = BlockHeader::mock(1, None, None, &[]);
    let header_1 = BlockHeader::new(
        genesis.header().commitment(),
        BlockNumber::from(1),
        mock_header.chain_commitment(),
        mock_header.account_root(),
        mock_header.nullifier_root(),
        genesis.header().code_tree_root(),
        body_1.compute_block_note_tree().root(),
        body_1.compute_transactions_commitment(),
        genesis.header().validator_config().clone(),
        genesis.header().fee_parameters().clone(),
        genesis.header().protocol_config_commitment(),
        None,
        genesis.header().timestamp() + 1,
    );
    let block_1 =
        SignedBlock::new_unchecked(header_1, body_1, BlockSignatures::new(vec![]).unwrap());

    let legacy = open_with_pool_size(&db_path, NonZeroUsize::new(2).unwrap()).unwrap();
    let genesis_clone = genesis.clone();
    let block_1_clone = block_1.clone();
    legacy
        .writer
        .write("seed v009 blocks", move |tx| {
            queries::insert_block(tx, &genesis_clone, None)?;
            queries::insert_block(tx, &block_1_clone, None)?;
            Ok::<_, DatabaseError>(())
        })
        .await
        .unwrap();
    drop(legacy);

    migrate(&db_path).unwrap();

    let db = load(db_path).await.unwrap();
    let loaded = db
        .load_note_creation_blocks(vec![note_1.id(), note_2.id()], BlockNumber::from(1))
        .await
        .unwrap();
    assert_eq!(loaded.get(&note_1.id()), Some(&BlockNumber::from(1)));
    assert_eq!(loaded.get(&note_2.id()), Some(&BlockNumber::from(1)));

    // Querying with max_block_num before block 1 excludes notes created in block 1.
    let before = db
        .load_note_creation_blocks(vec![note_1.id()], BlockNumber::GENESIS)
        .await
        .unwrap();
    assert!(before.is_empty());
}

#[tokio::test]
async fn migration_rolls_back_on_corrupt_block_data() {
    let temp_dir = tempfile::tempdir().unwrap();
    let db_path = temp_dir.path().join("validator.sqlite3");
    crate::db::migrations::migrator()
        .unwrap()
        .create_database(&db_path)
        .unwrap()
        .migrate_to(9)
        .unwrap();

    let config = test_protocol_config();
    let genesis = genesis_block(&config);
    let legacy = open_with_pool_size(&db_path, NonZeroUsize::new(2).unwrap()).unwrap();
    let header = genesis.header().clone();
    legacy
        .writer
        .write("seed corrupt block", move |tx| {
            let corrupt = b"not a valid signed block".to_vec();
            tx.execute(
                "INSERT INTO blocks (block_num, block_header, block_data) VALUES (?1, ?2, ?3)",
                &[&header.block_num(), &header, &corrupt],
            )?;
            Ok::<_, DatabaseError>(())
        })
        .await
        .unwrap();
    drop(legacy);

    let err = migrate(&db_path).expect_err("corrupt block_data must fail migration 010");
    let DatabaseError::Migration(migration_err) = err else {
        panic!("expected DatabaseError::Migration, got {err:?}");
    };
    let mut chain = Vec::new();
    let mut current: Option<&dyn std::error::Error> = Some(migration_err.as_ref());
    while let Some(source) = current {
        chain.push(source.to_string());
        current = source.source();
    }
    assert!(
        chain.iter().any(|msg| msg == "failed to decode block 0"),
        "expected exact decode context in migration error chain, got {chain:?}",
    );

    // Reopening at version 9 must verify the exact v009 schema hash, proving rollback left no new
    // columns or tables behind.
    crate::db::migrations::migrator()
        .unwrap()
        .open_database(&db_path)
        .unwrap()
        .migrate_to(9)
        .expect("database must remain cleanly at schema version 9 after rollback");

    // Repairing the corrupt block allows migration 010 to succeed on retry.
    let repaired = open_with_pool_size(&db_path, NonZeroUsize::new(2).unwrap()).unwrap();
    let genesis_clone = genesis.clone();
    repaired
        .writer
        .write("repair corrupt block", move |tx| {
            tx.execute(
                "UPDATE blocks SET block_data = ?1 WHERE block_num = ?2",
                &[&genesis_clone, &genesis_clone.header().block_num()],
            )?;
            Ok::<_, DatabaseError>(())
        })
        .await
        .unwrap();
    drop(repaired);

    migrate(&db_path).expect("migration 010 should succeed once corrupt block is repaired");
    let db = load(db_path).await.unwrap();
    assert_eq!(db.load_chain_tip().await.unwrap(), Some(genesis.header().clone()));
}
