use miden_protocol::block::BlockNumber;
use std::ops::RangeInclusive;
use std::num::NonZeroUsize;
use std::ops::RangeInclusive;

use miden_protocol::block::BlockNumber;

use super::ReadTransaction;
use crate::{DatabaseError, NoteSyncCursor, NoteSyncPage};

impl ReadTransaction<'_> {
    /// Reads one bounded page of sync notes results at the requested target.
    pub fn note_sync_page(
        &self,
        tags: Vec<u32>,
        range: RangeInclusive<BlockNumber>,
        cursor: Option<NoteSyncCursor>,
        limit: NonZeroUsize,
    ) -> Result<NoteSyncPage, DatabaseError> {
        crate::db::queries::note_sync_page(self.inner, tags, range, cursor, limit)
    }
}
