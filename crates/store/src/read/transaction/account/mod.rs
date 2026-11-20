use miden_node_proto::domain::account::AccountSyncState;
use miden_protocol::Word;
use miden_protocol::account::{AccountCode, AccountHeader, AccountId, AccountStorageHeader};

use miden_protocol::block::BlockNumber;

use super::ReadTransaction;
use crate::db::queries::{load_full_account_at, select_account_size};
use crate::{AccountSize, DatabaseError};

impl ReadTransaction<'_> {
    /// Looks up the header pair used to validate a witness request at a historical height.
    pub fn select_account_headers(
        &self,
        account: AccountId,
        block: BlockNumber,
    ) -> Result<Option<(AccountHeader, AccountStorageHeader)>, DatabaseError> {
        self.select_account_header_with_storage_header(account, block)
    }

    /// Returns live public-account counts at a retained height.
    pub fn account_size(
        &self,
        account: AccountId,
        block: BlockNumber,
    ) -> Result<AccountSize, DatabaseError> {
        self.check_public_account_history(account, block)?;
        select_account_size(self.inner, account, block)?
            .ok_or(DatabaseError::AccountNotFoundInDb(account))
    }

    /// Loads the complete public-account state at a retained height.
    pub fn account_state(
        &self,
        account: AccountId,
        block: BlockNumber,
    ) -> Result<AccountSyncState, DatabaseError> {
        self.check_public_account_history(account, block)?;
        load_full_account_at(self.inner, account, block)
    }

    /// Returns the account code visible at its commitment.
    pub fn account_code(&self, commitment: Word) -> Result<Option<AccountCode>, DatabaseError> {
        self.select_account_code(commitment)
    }

    /// Loads the public account and storage headers at a retained height.
    pub fn account_headers(
        &self,
        account: AccountId,
        block: BlockNumber,
    ) -> Result<(AccountHeader, AccountStorageHeader), DatabaseError> {
        self.check_public_account_history(account, block)?;
        self.select_account_header_with_storage_header(account, block)?
            .ok_or(DatabaseError::AccountNotFoundInDb(account))
    }

    fn check_public_account_history(
        &self,
        account: AccountId,
        block: BlockNumber,
    ) -> Result<(), DatabaseError> {
        if !account.is_public() {
            return Err(DatabaseError::AccountNotPublic(account));
        }
        self.check_account_history_target(block)
    }
}
