use std::ops::RangeInclusive;

use miden_protocol::block::{BlockCodePatch, BlockNumber};

use super::ReadTransaction;
use crate::DatabaseError;

impl ReadTransaction<'_> {
    /// Returns the genesis patch and subsequent non-empty patches within the range in block order.
    pub fn select_block_code_patches(
        &self,
        range: RangeInclusive<BlockNumber>,
    ) -> Result<Vec<BlockCodePatch>, DatabaseError> {
        Ok(self
            .inner
            .query(include_str!("query.sql"), &[range.start(), range.end()], |row| row.get(0))?)
    }
}
