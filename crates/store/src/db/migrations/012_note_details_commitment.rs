use anyhow::{Context, Result};
use miden_node_db::Transaction;
use miden_protocol::note::NoteHeader;
use miden_protocol::utils::serde::Serializable;

/// Restores the details commitment for committed notes from their transaction output headers.
pub fn migrate(tx: &Transaction<'_>) -> Result<()> {
    tx.execute_batch(
        "ALTER TABLE notes ADD COLUMN details_commitment BLOB CHECK (length(details_commitment) = 32)",
    )?;
    let mut transactions = tx.prepare("SELECT block_num, output_notes FROM transactions")?;
    let mut update = tx.prepare(
        "UPDATE notes SET details_commitment = ?1 WHERE committed_at = ?2 AND note_id = ?3",
    )?;
    let mut rows = transactions.query([])?;
    while let Some(row) = rows.next()? {
        let block: u32 = row.get(0)?;
        let headers: Vec<NoteHeader> = miden_node_persistence::decode(row.get_ref(1)?.as_blob()?)?;
        for header in headers {
            update.execute((
                header.details_commitment().as_word().to_bytes(),
                block,
                header.id().as_word().to_bytes(),
            ))?;
        }
    }
    tx.execute_batch("ALTER TABLE notes ALTER COLUMN details_commitment SET NOT NULL")
        .context("every committed note must have a matching transaction output header")?;
    Ok(())
}
