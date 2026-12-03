use miden_protocol::block::BlockHeader;

use super::ReadTransaction;
use crate::DatabaseError;

const SQL: &str = include_str!("query.sql");

impl ReadTransaction<'_> {
    /// Returns the latest block header visible to this transaction, or `None` if the database
    /// contains no blocks.
    ///
    /// Read acquisition, startup, and the block writer use this to learn the database's tip.
    /// Callers of [`State::read`](crate::state::State::read) use the view's snapshot height
    /// instead, which is why this is not public.
    pub(crate) fn select_chain_tip(&self) -> Result<Option<BlockHeader>, DatabaseError> {
        Ok(self.inner.query(SQL, &[], |row| row.get(0))?.into_iter().next())
    }
}

#[cfg(test)]
mod tests;
