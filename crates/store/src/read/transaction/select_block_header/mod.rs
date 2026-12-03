use miden_protocol::block::{BlockHeader, BlockNumber};

use super::ReadTransaction;
use crate::DatabaseError;

const SQL: &str = include_str!("query.sql");

impl ReadTransaction<'_> {
    /// Returns the header stored at `block_num`, or `None` if it is absent.
    ///
    /// Callers resolve requests for the latest block using the view's snapshot height.
    pub fn select_block_header(
        &self,
        block_num: BlockNumber,
    ) -> Result<Option<BlockHeader>, DatabaseError> {
        Ok(self.inner.query(SQL, &[&block_num], |row| row.get(0))?.into_iter().next())
    }
}

#[cfg(test)]
mod tests;
