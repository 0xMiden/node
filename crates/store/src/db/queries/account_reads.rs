use miden_node_db::sqlite::ReadTx;
use miden_protocol::account::{AccountHeader, AccountId, AccountStorageHeader};
use miden_protocol::block::BlockNumber;

use super::check_account_history_target;
use crate::DatabaseError;
use crate::read::ReadTransaction;

/// Returns public-account headers at a retained, tip-scoped block without loading entries or code.
pub fn account_headers(
    tx: &ReadTx<'_>,
    account: AccountId,
    block: BlockNumber,
) -> Result<(AccountHeader, AccountStorageHeader), DatabaseError> {
    check_public_account(tx, account, block)?;
    ReadTransaction::new(tx)
        .select_account_header_with_storage_header(account, block)?
        .ok_or(DatabaseError::AccountNotFoundInDb(account))
}

pub(super) fn check_public_account(
    tx: &ReadTx<'_>,
    account: AccountId,
    block: BlockNumber,
) -> Result<(), DatabaseError> {
    if !account.is_public() {
        return Err(DatabaseError::AccountNotPublic(account));
    }
    check_account_history_target(tx, block)
}
