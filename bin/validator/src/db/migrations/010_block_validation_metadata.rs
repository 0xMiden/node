use anyhow::Context;
use miden_node_db::Transaction;
use miden_protocol::block::SignedBlock;
use miden_protocol::crypto::utils::Serializable;

/// Adds nullable transaction validation metadata columns and a flat block note index.
///
/// Existing rows in `validated_transactions` keep `NULL` metadata so blocks referencing them
/// remain accepted. Existing rows in `blocks` are scanned to backfill `block_notes`.
pub fn migrate(tx: &Transaction<'_>) -> anyhow::Result<()> {
    tx.execute_batch(
        "ALTER TABLE validated_transactions
            ADD COLUMN account_id BLOB
            CHECK (account_id IS NULL OR length(account_id) = 15);
         ALTER TABLE validated_transactions
            ADD COLUMN ref_block_num BIGINT
            CHECK (ref_block_num IS NULL OR ref_block_num BETWEEN 0 AND 0xFFFFFFFF);
         ALTER TABLE validated_transactions
            ADD COLUMN ref_block_commitment BLOB
            CHECK (ref_block_commitment IS NULL OR length(ref_block_commitment) = 32);
         ALTER TABLE validated_transactions
            ADD COLUMN expiration_block_num BIGINT
            CHECK (expiration_block_num IS NULL OR expiration_block_num BETWEEN 0 AND 0xFFFFFFFF);

         CREATE TABLE block_notes (
             block_num BIGINT NOT NULL REFERENCES blocks(block_num) ON DELETE CASCADE,
             note_id   BLOB   NOT NULL CHECK (length(note_id) = 32),
             PRIMARY KEY (note_id, block_num)
         ) WITHOUT ROWID;

         CREATE INDEX idx_block_notes_block_num
         ON block_notes(block_num);",
    )?;

    backfill_block_notes(tx)?;
    Ok(())
}

/// Populates `block_notes` from every block already persisted in `blocks`.
fn backfill_block_notes(tx: &Transaction<'_>) -> anyhow::Result<()> {
    let mut select_blocks =
        tx.prepare("SELECT block_num, block_data FROM blocks ORDER BY block_num")?;
    let mut insert_note =
        tx.prepare("INSERT OR IGNORE INTO block_notes (block_num, note_id) VALUES (?1, ?2)")?;
    let mut rows = select_blocks.query([])?;
    while let Some(row) = rows.next()? {
        let block_num: i64 = row.get(0)?;
        let block_bytes: Vec<u8> = row.get(1)?;
        let block: SignedBlock = miden_node_persistence::decode(&block_bytes)
            .with_context(|| format!("failed to decode block {block_num}"))?;
        for (_, note) in block.body().output_notes() {
            let note_id = note.id().to_bytes();
            insert_note.execute((block_num, note_id))?;
        }
    }
    Ok(())
}
