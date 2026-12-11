//! Looks up the creation block height of a set of output notes.

use std::collections::HashMap;

use miden_node_db::sqlite::{InList, ReadTx};
use miden_node_db::{DatabaseError, SqlTypeConvert};
use miden_protocol::block::BlockNumber;
use miden_protocol::note::NoteId;

const SQL: &str = include_str!("load_note_creation_blocks.sql");

/// Returns the earliest block height at or before `max_block_num` that created each note id.
pub fn load_note_creation_blocks(
    tx: &ReadTx<'_>,
    note_ids: &[NoteId],
    max_block_num: BlockNumber,
) -> Result<HashMap<NoteId, BlockNumber>, DatabaseError> {
    if note_ids.is_empty() {
        return Ok(HashMap::new());
    }
    let ids = InList::from_values(note_ids);
    let max_height = max_block_num.to_raw_sql();
    let rows = tx.query(SQL, &[&ids, &max_height], |row| {
        Ok((row.get::<NoteId>(0)?, row.get::<BlockNumber>(1)?))
    })?;
    Ok(rows.into_iter().collect())
}
