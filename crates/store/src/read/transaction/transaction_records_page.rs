use miden_protocol::block::BlockNumber;
use std::ops::RangeInclusive;
use std::num::NonZeroUsize;
use std::ops::RangeInclusive;

use miden_protocol::account::AccountId;
use miden_protocol::block::BlockNumber;

use super::ReadTransaction;
use crate::db::TransactionRecordsPage;
use crate::{DatabaseError, TransactionCursor};

impl ReadTransaction<'_> {
    /// Reads one bounded page of sync transactions results at the requested target.
    pub fn transaction_records_page(
        &self,
        ids: Vec<AccountId>,
        range: RangeInclusive<BlockNumber>,
        cursor: Option<TransactionCursor>,
        limit: NonZeroUsize,
    ) -> Result<TransactionRecordsPage, DatabaseError> {
        crate::db::queries::transaction_records_page(self.inner, ids, range, cursor, limit)
    }
}
