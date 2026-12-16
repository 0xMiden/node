use anyhow::ensure;
use miden_node_db::Transaction;

/// Adds transaction validation metadata and the block note index to an empty validator database.
///
/// Both tables must cover the full history used for block validation.
pub fn migrate(tx: &Transaction<'_>) -> anyhow::Result<()> {
    let has_data: bool = tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM blocks) OR EXISTS (SELECT 1 FROM validated_transactions)",
        [],
        |row| row.get(0),
    )?;
    ensure!(
        !has_data,
        "cannot migrate a validator database containing blocks or validated transactions. \
         Bootstrap the validator in a new data directory."
    );

    tx.execute_batch(
        "CREATE TABLE validated_transaction_metadata (
             transaction_id       BLOB   NOT NULL REFERENCES validated_transactions(id) ON DELETE CASCADE,
             ref_block_num        BIGINT NOT NULL CHECK (ref_block_num BETWEEN 0 AND 0xFFFFFFFF),
             ref_block_commitment BLOB   NOT NULL CHECK (length(ref_block_commitment) = 32),
             account_id           BLOB   NOT NULL CHECK (length(account_id) = 15),
             expiration_block_num BIGINT NOT NULL CHECK (expiration_block_num BETWEEN 0 AND 0xFFFFFFFF),
             PRIMARY KEY (transaction_id, ref_block_num, ref_block_commitment, expiration_block_num)
         ) WITHOUT ROWID;

         CREATE TABLE block_notes (
             block_num BIGINT NOT NULL REFERENCES blocks(block_num) ON DELETE CASCADE,
             note_id   BLOB   NOT NULL CHECK (length(note_id) = 32),
             PRIMARY KEY (note_id, block_num)
         ) WITHOUT ROWID;

         CREATE INDEX idx_block_notes_block_num
         ON block_notes(block_num);",
    )?;

    Ok(())
}
