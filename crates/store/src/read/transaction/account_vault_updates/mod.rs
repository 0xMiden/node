use std::num::NonZeroUsize;
use std::ops::RangeInclusive;

use miden_protocol::account::AccountId;
use miden_protocol::block::BlockNumber;

use super::ReadTransaction;
use crate::{AccountVaultCursor, AccountVaultValuesPage, DatabaseError};

impl ReadTransaction<'_> {
    /// Reads a bounded page of squashed account vault updates.
    pub fn account_vault_updates_page(
        &self,
        account: AccountId,
        range: RangeInclusive<BlockNumber>,
        cursor: Option<&AccountVaultCursor>,
        page_size: NonZeroUsize,
    ) -> Result<AccountVaultValuesPage, DatabaseError> {
        crate::db::queries::account_vault_updates_page(
            self.inner, account, range, cursor, page_size,
        )
    }
}
