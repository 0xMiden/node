use anyhow::Result;
use miden_node_db::migration::{SchemaHash, SchemaHashes};
use rusqlite::Connection;

use super::*;
use crate::db::queries::VALID_FOREVER;

const EXPECTED_SCHEMA_HASHES: [SchemaHash; 15] = [
    SchemaHash::from_hex("cc92cb332410e6f63036b52cf953acb446c142d5c0fbbdbd6d3b4f466510b210"),
    SchemaHash::from_hex("7c783947d0bb2c9745d28f4bdcf329f84ad970c36aa07ea85441e62718d8bbbb"),
    SchemaHash::from_hex("e026a70464e897ae9a217f45c80d72341b1bfb757200e57e41145348473a9961"),
    SchemaHash::from_hex("a581a13b00e4aa1d4539459e2b351c0585fad33c5a876f830c9b943adac92dea"),
    SchemaHash::from_hex("34bd293251a2647715dd91fa245bcd98d635e8070871b4f8335b3a3db364fc1e"),
    SchemaHash::from_hex("cce37dcaef2f20597016e89e8b3e109b486149a66f1590137c5f9b7ccc8e3ad4"),
    SchemaHash::from_hex("cce37dcaef2f20597016e89e8b3e109b486149a66f1590137c5f9b7ccc8e3ad4"),
    SchemaHash::from_hex("93db886dab52c2175a4572a23823fe3a05138d7f7d08ea55cd5e60ee6d4ec3a8"),
    SchemaHash::from_hex("baaeabe602a81b84ef7161f781fd571750b7baf4afe028cf85ded57d6ca3b373"),
    SchemaHash::from_hex("a04651b1907a2ac3ac35106475510faa5ef0f596c7a10d335bd1313764369e92"),
    SchemaHash::from_hex("985ac87b975392c87f2487cbb1f40c0b865f80c0e277e258c913b17a58098901"),
    SchemaHash::from_hex("a33a2de2e51265644c95e339851cf3f4015c2d799c9410ab955eb889086a9c06"),
    SchemaHash::from_hex("d94882c05f694d178ae0a0b7016bdc70abb43dbc73e9ac3ed696d5f55c15853c"),
    SchemaHash::from_hex("a5deb4529e8629c106a9880647536277243aa2c5cb0df7635249feb44aaf76f0"),
    SchemaHash::from_hex("7f924eb13361ddc9156a538bfec9bbc90da91ee05738861c4a471c7cc6a2efb8"),
];

#[test]
fn migration_schema_hashes_are_stable() -> Result<()> {
    let migrator = migrator()?;

    pretty_assertions::assert_eq!(migrator.schema_hashes(), SchemaHashes(&EXPECTED_SCHEMA_HASHES));
    Ok(())
}

#[test]
fn migration_012_recovers_private_note_commitment_from_transaction_header() -> Result<()> {
    use miden_protocol::Word;
    use miden_protocol::note::Note;
    use miden_protocol::utils::serde::Serializable;

    let dir = tempfile::tempdir()?;
    let path = dir.path().join("store.sqlite3");
    let migrator = migrator()?;
    migrator.create_database(&path)?.migrate_to(11)?;
    let conn = Connection::open(&path)?;
    let private = Note::mock_noop(Word::from([1_u32; 4]));
    let erased = Note::mock_noop(Word::from([2_u32; 4]));
    conn.execute(
        "INSERT INTO transactions (transaction_id, account_id, block_num, initial_state_commitment,
         final_state_commitment, input_notes, output_notes, size_in_bytes, logs_commitment,
         code_patch_commitment, transaction_index)
         VALUES (X'01', X'02', 1, X'', X'', X'', ?1, 0, zeroblob(32), zeroblob(32), 0)",
        [miden_node_persistence::encode(&vec![*erased.header(), *private.header()])],
    )?;
    conn.execute(
        "INSERT INTO notes (committed_at, batch_index, note_index, note_id, note_type, sender, tag,
         network_note_type, attachment, inclusion_path) VALUES (1, 0, 0, ?1, 0, X'', 0, 0, X'', X'')",
        [private.id().as_word().to_bytes()],
    )?;
    migrator.open_database(&path)?.migrate_to(12)?;
    let stored: Vec<u8> =
        conn.query_row("SELECT details_commitment FROM notes", [], |row| row.get(0))?;
    assert_eq!(stored, private.details_commitment().as_word().to_bytes());
    Ok(())
}

#[test]
fn migration_010_starts_with_empty_validator_transition_history() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("store.sqlite3");
    let migrator = migrator()?;
    migrator.create_database(&path)?.migrate_to(9)?;
    let conn = rusqlite::Connection::open(&path)?;
    conn.execute(
        "INSERT INTO block_headers (block_num, block_header, signature, commitment)
         VALUES (119, X'01', X'02', X'03')",
        [],
    )?;
    migrate_database(&path)?;
    let count: u32 =
        conn.query_row("SELECT COUNT(*) FROM validator_transitions", [], |row| row.get(0))?;
    assert_eq!(count, 0);
    Ok(())
}

/// Builds a version-3 database with versioned `is_latest` rows and verifies that migration
/// `004_validity_intervals` backfills each row's `valid_until` with its successor's `block_num` (or
/// the open sentinel).
#[test]
fn migration_004_validity_intervals_backfills_valid_until() -> Result<()> {
    let temp_dir = tempfile::tempdir()?;
    let database_filepath = temp_dir.path().join("store.sqlite3");

    {
        let conn = Connection::open(&database_filepath)?;
        conn.execute_batch(include_str!("../001_initial.sql"))?;
        conn.execute_batch(include_str!("../002_index_optimizations.sql"))?;
        conn.execute_batch(include_str!("../003_block_headers_without_rowid.sql"))?;
        // One account updated at block 5, a vault key updated at block 5, a vault key written once,
        // and a storage-map key updated at block 5.
        conn.execute_batch(
            "INSERT INTO accounts \
                 (account_id, network_account_type, block_num, account_commitment, is_latest, \
                  created_at_block) \
             VALUES (X'aa', 0, 1, X'01', 0, 1), (X'aa', 0, 5, X'02', 1, 1); \
             INSERT INTO account_vault_assets \
                 (account_id, block_num, vault_key, asset, is_latest) \
             VALUES (X'aa', 1, X'0b', X'01', 0), (X'aa', 5, X'0b', X'02', 1), \
                    (X'aa', 1, X'0c', X'03', 1); \
             INSERT INTO account_storage_map_values \
                 (account_id, block_num, slot_name, key, value, is_latest) \
             VALUES (X'aa', 1, 'slot', X'0d', X'01', 0), (X'aa', 5, 'slot', X'0d', X'02', 1); \
             PRAGMA user_version = 3;",
        )?;
    }

    migrator()?.open_database(&database_filepath)?.migrate_to(4)?;

    let conn = Connection::open(&database_filepath)?;

    let accounts = conn
        .prepare("SELECT block_num, valid_until FROM accounts ORDER BY block_num ASC")?
        .query_map([], |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)))?
        .collect::<Result<Vec<_>, _>>()?;
    pretty_assertions::assert_eq!(accounts, vec![(1, 5), (5, VALID_FOREVER)]);

    let vault = conn
        .prepare(
            "SELECT vault_key, block_num, valid_until FROM account_vault_assets \
             ORDER BY vault_key ASC, block_num ASC",
        )?
        .query_map([], |row| {
            Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, i64>(1)?, row.get::<_, i64>(2)?))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    pretty_assertions::assert_eq!(
        vault,
        vec![
            (vec![0x0b], 1, 5),
            (vec![0x0b], 5, VALID_FOREVER),
            (vec![0x0c], 1, VALID_FOREVER),
        ]
    );

    let storage = conn
        .prepare(
            "SELECT block_num, valid_until FROM account_storage_map_values ORDER BY block_num ASC",
        )?
        .query_map([], |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)))?
        .collect::<Result<Vec<_>, _>>()?;
    pretty_assertions::assert_eq!(storage, vec![(1, 5), (5, VALID_FOREVER)]);

    Ok(())
}

#[test]
fn migration_015_backfills_account_sizes_at_each_update() -> Result<()> {
    use miden_protocol::Word;
    use miden_protocol::account::{
        AccountStorageHeader,
        StorageSlotHeader,
        StorageSlotName,
        StorageSlotType,
    };

    let directory = tempfile::tempdir()?;
    let path = directory.path().join("sizes.sqlite3");
    {
        let migrator = migrator()?;
        let mut database = migrator.create_database(&path)?;
        database.migrate_to(14)?;
    }
    let map: StorageSlotName = "test::map".parse()?;
    let value =
        StorageSlotHeader::new("test::value".parse()?, StorageSlotType::Value, Word::empty());
    let first = AccountStorageHeader::new(vec![
        value.clone(),
        StorageSlotHeader::new(map.clone(), StorageSlotType::Map, Word::empty()),
    ])?;
    let last = AccountStorageHeader::new(vec![value])?;
    {
        let conn = rusqlite::Connection::open(&path)?;
        for (block, header, until) in [(0_i64, first, 5_i64), (5, last, VALID_FOREVER)] {
            conn.execute(
                "INSERT INTO accounts (account_id, network_account_type, block_num, account_commitment,
                 code_commitment, nonce, storage_header, vault_root, created_at_block, valid_until)
                 VALUES (X'aa', 0, ?1, zeroblob(32), zeroblob(32), 1, ?2, zeroblob(32), 0, ?3)",
                (block, miden_node_persistence::encode(&header), until),
            )?;
        }
        conn.execute_batch(
            "INSERT INTO account_storage_map_values VALUES
             (X'aa', 0, 'test::map', X'01', X'0100000000000000000000000000000000000000000000000000000000000000', 9223372036854775807),
             (X'aa', 0, 'test::map', X'02', zeroblob(32), 9223372036854775807),
             (X'aa', 0, 'removed::map', X'03', X'01', 9223372036854775807);
             INSERT INTO account_vault_assets VALUES
             (X'aa', 0, X'01', X'01', 5), (X'aa', 5, X'01', NULL, 9223372036854775807);
             INSERT INTO accounts (account_id, network_account_type, block_num, account_commitment,
                 created_at_block, valid_until)
             VALUES (X'bb', 0, 0, zeroblob(32), 0, 9223372036854775807);",
        )?;
    }
    migrate_database(&path)?;
    let conn = rusqlite::Connection::open(&path)?;
    let counts = conn.prepare("SELECT block_num, storage_slots, storage_map_entries, vault_assets FROM accounts WHERE account_id = X'aa' ORDER BY block_num")?
        .query_map([], |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?, row.get::<_, i64>(2)?, row.get::<_, i64>(3)?)))?
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(counts, vec![(0, 2, 1, 1), (5, 1, 0, 0)]);
    let private_counts = conn.query_row(
        "SELECT storage_slots, storage_map_entries, vault_assets FROM accounts WHERE account_id = X'bb'",
        [],
        |row| Ok((row.get::<_, Option<i64>>(0)?, row.get::<_, Option<i64>>(1)?, row.get::<_, Option<i64>>(2)?)),
    )?;
    assert_eq!(private_counts, (None, None, None));
    Ok(())
}
