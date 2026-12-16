use super::*;

#[test]
fn migrate_rejects_missing_database() {
    let temp_dir = tempfile::tempdir().expect("failed to create temp directory");
    let db_path = temp_dir.path().join("validator.sqlite3");

    let err = migrate(db_path.clone()).expect_err("missing database should fail");

    assert!(matches!(err, DatabaseError::Migration(_)), "unexpected error: {err:?}");
    assert!(!db_path.exists());
}

#[tokio::test]
async fn repeated_migration_preserves_validator_state() {
    let temp_dir = tempfile::tempdir().unwrap();
    let path = temp_dir.path().join("validator.sqlite3");
    let config = test_protocol_config();
    let genesis = genesis_block(&config);
    bootstrap(path.clone(), NonZeroUsize::new(2).unwrap(), genesis.clone(), config.clone())
        .await
        .unwrap();

    let db = load(path.clone()).await.unwrap();
    let id = TransactionId::from_raw(Word::from([1u32, 2, 3, 4]));
    let record = private_record(id, 1);
    let metadata = ValidatedTransactionMetadata {
        account_id: AccountId::try_from(
            miden_protocol::testing::account_id::ACCOUNT_ID_PRIVATE_SENDER,
        )
        .unwrap(),
        ref_block_num: BlockNumber::GENESIS,
        ref_block_commitment: genesis.header().commitment(),
        expiration_block_num: BlockNumber::from(25),
    };
    db.insert_validated_transaction(record.clone(), metadata).await.unwrap();
    let header = protocol_config_history::header_at(genesis.header(), 1, &config);
    db.insert_legacy_signed_block(block_with_header(header.clone()), config.clone(), vec![id])
        .await
        .unwrap();
    drop(db);

    migrate(&path).unwrap();
    migrate(&path).unwrap();

    let db = load(path).await.unwrap();
    assert_eq!(db.load_chain_tip().await.unwrap(), Some(header));
    assert_eq!(db.load_protocol_config(config.to_commitment()).await.unwrap(), Some(config));
    assert_eq!(db.load_private_record(id).await.unwrap(), Some(record));
    assert_eq!(db.load_validated_transactions(vec![id]).await.unwrap()[&id], [metadata]);
    assert_eq!(
        db.read("signing progress", |tx| tx.signing_progress()).await.unwrap(),
        Some((1, 2))
    );
}
