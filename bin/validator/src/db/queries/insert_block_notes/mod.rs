//! Records the output note ids created by a stored block.

use miden_node_db::sqlite::WriteTx;
use miden_node_db::{DatabaseError, SqlTypeConvert};
use miden_protocol::block::BlockNumber;
use miden_protocol::note::NoteId;

const SQL: &str = include_str!("insert_block_notes.sql");

/// Inserts each output note id created in `block_num` into `block_notes`.
pub fn insert_block_notes(
    tx: &WriteTx<'_>,
    block_num: BlockNumber,
    note_ids: impl IntoIterator<Item = NoteId>,
) -> Result<(), DatabaseError> {
    let raw_height = block_num.to_raw_sql();
    for note_id in note_ids {
        tx.execute(SQL, &[&raw_height, &note_id])?;
    }
    Ok(())
}
