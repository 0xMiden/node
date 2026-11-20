use miden_protocol::block::BlockNumber;
use std::ops::RangeInclusive;
use std::num::NonZeroUsize;
use std::ops::RangeInclusive;

use miden_protocol::account::AccountId;
use miden_protocol::block::BlockNumber;

use super::ReadTransaction;
use crate::read::Page;
use crate::{DatabaseError, TransactionCursor, TransactionRecord};

impl ReadTransaction<'_> {
    /// Reads one bounded page of sync transactions results at the requested target.
    pub fn transaction_records_page(
        &self,
        ids: Vec<AccountId>,
        range: RangeInclusive<BlockNumber>,
        cursor: Option<TransactionCursor>,
        limit: NonZeroUsize,
    ) -> Result<Page<TransactionRecord, TransactionCursor>, DatabaseError> {
        crate::db::queries::transaction_records_page(self.inner, ids, range, cursor, limit)
    }
}
