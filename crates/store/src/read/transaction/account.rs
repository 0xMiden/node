use miden_protocol::account::{AccountHeader, AccountId, AccountStorageHeader};
use miden_protocol::block::BlockNumber;

use super::ReadTransaction;
use crate::DatabaseError;

impl ReadTransaction<'_> {
    /// Loads the public account and storage headers at a retained height.
    pub fn account_headers(
        &self,
        account: AccountId,
        block: BlockNumber,
    ) -> Result<(AccountHeader, AccountStorageHeader), DatabaseError> {
        crate::db::queries::account_headers(self.inner, account, block)
    }
}

impl ReadTransaction<'_> {
    /// Looks up the header pair used to validate a witness request at a tree-scoped height.
    pub fn select_account_headers(
        &self,
        account: AccountId,
        block: ScopedBlockNum,
    ) -> Result<Option<(AccountHeader, AccountStorageHeader)>, DatabaseError> {
        self.select_account_header_with_storage_header(account, *block)
    }
}
