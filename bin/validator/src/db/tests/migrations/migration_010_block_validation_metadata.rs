use super::*;
use crate::db::migrations::migrator;

fn database_at_version_009(directory: &Path) -> PathBuf {
    let path = directory.join("validator.sqlite3");
    migrator().unwrap().create_database(&path).unwrap().migrate_to(9).unwrap();
    path
}

#[tokio::test]
async fn empty_database_can_be_migrated_repeatedly() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_at_version_009(directory.path());

    migrate(&path).unwrap();
    migrate(&path).unwrap();
    let db = load(path).await.unwrap();
    assert!(db.load_chain_tip().await.unwrap().is_none());
}

#[tokio::test]
async fn migration_rejects_even_genesis_and_preserves_the_block() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_at_version_009(directory.path());
    let db = open_with_pool_size(&path, NonZeroUsize::new(2).unwrap()).unwrap();
    let genesis = genesis_block(&test_protocol_config());
    let block = genesis.clone();
    db.writer
        .write("store genesis", move |tx| queries::insert_block(tx, &block, None))
        .await
        .unwrap();
    drop(db);

    migrate(&path).expect_err("genesis requires a block note index");
    let db = migrate_to_v9(&path);
    assert_eq!(db.load_block(BlockNumber::GENESIS).await.unwrap(), Some(genesis));
}

#[tokio::test]
async fn migration_rejects_and_preserves_validated_transactions_without_blocks() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_at_version_009(directory.path());
    let db = open_with_pool_size(&path, NonZeroUsize::new(2).unwrap()).unwrap();
    let id = TransactionId::from_raw(Word::from([1u32, 2, 3, 4]));
    let record = private_record(id, 1);
    db.insert_validated_private_transaction(record.clone()).await.unwrap();
    drop(db);

    migrate(&path).expect_err("validated transactions require metadata");
    let db = migrate_to_v9(&path);
    assert_eq!(db.load_private_record(id).await.unwrap(), Some(record));
}
