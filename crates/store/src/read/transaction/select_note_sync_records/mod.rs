//! Returns note sync records for a set of note ids.

use miden_node_db::sqlite::InList;
use miden_node_utils::limiter::{QueryParamLimiter, QueryParamNoteCommitmentLimit};
use miden_protocol::block::BlockNumber;
use miden_protocol::note::NoteId;

use super::ReadTransaction;
use crate::db::NoteSyncRecord;
use crate::db::queries::note_row::note_sync_record_from_row;
use crate::errors::DatabaseError;

const SQL: &str = include_str!("select_note_sync_records.sql");

impl ReadTransaction<'_> {
    /// Returns the requested output notes committed in this block.
    ///
    /// # Parameters
    ///
    /// - `block` is the transaction's inclusion block.
    /// - `note_ids` contains the output note IDs to look up, up to 1000 per call.
    ///
    /// # Returns
    ///
    /// A vector of matching [`NoteSyncRecord`]s. Erased outputs have no record in the block.
    /// The vector is empty if none of the requested IDs match.
    pub(crate) fn select_note_sync_records(
        &self,
        block: BlockNumber,
        note_ids: &[NoteId],
    ) -> Result<Vec<NoteSyncRecord>, DatabaseError> {
        QueryParamNoteCommitmentLimit::check(note_ids.len())?;
        let note_ids = InList::from_values(note_ids);
        Ok(self.inner.query(SQL, &[&block, &note_ids], note_sync_record_from_row)?)
    }
}
