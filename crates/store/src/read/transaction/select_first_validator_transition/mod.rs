use std::ops::RangeInclusive;

use miden_protocol::block::BlockNumber;

use super::ReadTransaction;
use crate::DatabaseError;

const SQL: &str = include_str!("query.sql");

impl ReadTransaction<'_> {
    /// Returns the first block after the start of `block_range` and through its end whose header
    /// carries a new validator configuration.
    ///
    /// Returns `None` if the validator configuration does not change within the range.
    pub fn select_first_validator_transition(
        &self,
        block_range: RangeInclusive<BlockNumber>,
    ) -> Result<Option<BlockNumber>, DatabaseError> {
        let (block_from, block_to) = block_range.into_inner();
        Ok(self
            .inner
            .query(SQL, &[&block_from, &block_to], |row| row.get::<BlockNumber>(0))?
            .into_iter()
            .next())
    }
}
