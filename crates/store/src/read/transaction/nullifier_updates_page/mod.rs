use miden_protocol::block::BlockNumber;
use std::ops::RangeInclusive;
use std::num::NonZeroUsize;
use std::ops::RangeInclusive;

use miden_protocol::block::BlockNumber;

use super::ReadTransaction;
use crate::read::Page;
use crate::{DatabaseError, NullifierCursor, NullifierInfo};

impl ReadTransaction<'_> {
    /// Reads one bounded page of sync nullifiers results at the requested target.
    pub fn nullifier_updates_page(
        &self,
        prefixes: Vec<u16>,
        range: RangeInclusive<BlockNumber>,
        cursor: Option<NullifierCursor>,
        limit: NonZeroUsize,
    ) -> Result<Page<NullifierInfo, NullifierCursor>, DatabaseError> {
        crate::db::queries::nullifier_updates_page(self.inner, prefixes, range, cursor, limit)
    }
}
