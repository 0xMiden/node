use miden_protocol::block::BlockNumber;
use miden_node_proto::domain::account::AccountSyncState;
use miden_protocol::Word;
use miden_protocol::account::{AccountCode, AccountHeader, AccountId, AccountStorageHeader};

use super::ReadTransaction;
use crate::{AccountSize, DatabaseError};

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
    /// Looks up the header pair used to validate a witness request at a historical height.
    pub fn select_account_headers(
        &self,
        account: AccountId,
        block: BlockNumber,
    ) -> Result<Option<(AccountHeader, AccountStorageHeader)>, DatabaseError> {
        self.select_account_header_with_storage_header(account, block)
    }
}

impl ReadTransaction<'_> {
    /// Returns live public-account counts at a retained height.
    pub fn account_size(
        &self,
        account: AccountId,
        block: BlockNumber,
    ) -> Result<AccountSize, DatabaseError> {
        crate::db::queries::account_size(self.inner, account, block)
    }

    /// Loads the complete public-account state at a retained height.
    pub fn account_state(
        &self,
        account: AccountId,
        block: BlockNumber,
    ) -> Result<AccountSyncState, DatabaseError> {
        crate::db::queries::account_state(self.inner, account, block)
    }

    /// Returns the account code visible at its commitment.
    pub fn account_code(&self, commitment: Word) -> Result<Option<AccountCode>, DatabaseError> {
        crate::db::queries::account_code(self.inner, commitment)
    }
}
