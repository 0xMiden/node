use std::num::NonZeroUsize;
use std::ops::RangeInclusive;

use miden_protocol::account::AccountId;
use miden_protocol::block::BlockNumber;

use super::ReadTransaction;
use crate::db::queries;
use crate::{AccountVaultCursor, AccountVaultValuesPage, DatabaseError};

impl ReadTransaction<'_> {
    /// Returns one page of final vault values for keys changed within the range.
    pub fn account_vault_updates_page(
        &self,
        account: AccountId,
        range: RangeInclusive<BlockNumber>,
        cursor: Option<&AccountVaultCursor>,
        page_size: NonZeroUsize,
    ) -> Result<AccountVaultValuesPage, DatabaseError> {
        queries::account_vault_updates_page(self.inner, account, range, cursor, page_size)
    }
}
