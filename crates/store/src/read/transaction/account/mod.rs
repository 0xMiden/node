use miden_protocol::account::{AccountHeader, AccountId, AccountStorageHeader};

use super::ReadTransaction;
use crate::{DatabaseError, ScopedBlockNum};

impl ReadTransaction<'_> {
    /// Loads the public account and storage headers at a retained height.
    pub fn account_headers(
        &self,
        account: AccountId,
        block: ScopedBlockNum,
    ) -> Result<(AccountHeader, AccountStorageHeader), DatabaseError> {
        crate::db::queries::account_headers(self.inner, account, block)
    }
}
