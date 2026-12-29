use std::num::NonZeroUsize;
use std::ops::RangeInclusive;

use miden_node_code_registry::CommittedCodePatch;
use miden_protocol::Word;
use miden_protocol::block::BlockNumber;
use miden_protocol::block::code_tree::CodeTreeRoot;

use super::ReadTransaction;
use crate::DatabaseError;
use crate::read::Page;

impl ReadTransaction<'_> {
    /// Returns one page of committed patches within the range in block order.
    pub fn block_code_patches_page(
        &self,
        range: RangeInclusive<BlockNumber>,
        cursor: Option<BlockNumber>,
        limit: NonZeroUsize,
    ) -> Result<Page<CommittedCodePatch, BlockNumber>, DatabaseError> {
        let start = cursor.unwrap_or(*range.start());
        let fetch_limit = i64::try_from(limit.get().saturating_add(1)).unwrap_or(i64::MAX);
        let rows = self.inner.query(
            include_str!("query.sql"),
            &[&start, range.end(), &fetch_limit],
            |row| {
                Ok(CommittedCodePatch {
                    block_num: row.get(0)?,
                    root: CodeTreeRoot::from_raw(row.get::<Word>(1)?),
                    patch: row.get(2)?,
                })
            },
        )?;
        Ok(Page::from_overflow(rows, limit, |row| row.block_num))
    }
}
