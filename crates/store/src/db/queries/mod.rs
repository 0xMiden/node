//! Database query functions for the store, on the `miden-node-db` SQLite framework.
//!
//! Each function takes a [`ReadTx`](miden_node_db::sqlite::ReadTx) or
//! [`WriteTx`](miden_node_db::sqlite::WriteTx) and is driven from a [`Db`](crate::db::Db) method
//! through [`DbReader::read`](miden_node_db::sqlite::DbReader::read) /
//! [`DbWriter::write`](miden_node_db::sqlite::DbWriter::write). One module per query, holding the
//! function and the `.sql` file it executes.
//!
//! Paginated queries are types that implement [`Paginated`](crate::db::pagination::Paginated)
//! rather than functions, and are driven through [`Db::pages`](crate::db::Db::pages).

use miden_node_db::DatabaseError;
use miden_node_db::sqlite::{DbValue, DbValueRef, FromSqlValue, ToSqlValue};

mod account_reads;
pub use account_reads::{account_code, account_headers, account_size, account_state};

mod account_size;
pub use account_size::AccountSize;
pub(crate) use account_size::{select_account_size, update_account_size};

// SHARED COLUMN TYPES
// =================================================================================================

/// Sentinel `valid_until` value marking a row as the current, open-ended version of its key.
///
/// Account, vault asset, and storage-map inserts bind this value when opening a new validity
/// interval. Account upserts spell it out in predicates that require a current-row partial index
/// so SQLite can match the index when preparing the statement.
pub(crate) const VALID_FOREVER: i64 = i64::MAX;

/// Classifies accounts for database storage based on whether they are network accounts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i64)]
pub(crate) enum NetworkAccountType {
    /// Not a network account.
    None = 0,
    /// A network account.
    Network = 1,
}

impl ToSqlValue for NetworkAccountType {
    fn to_sql_value(&self) -> DbValue {
        DbValue::integer(*self as i64)
    }
}

impl FromSqlValue for NetworkAccountType {
    fn from_sql_value(value: DbValueRef<'_>) -> Result<Self, DatabaseError> {
        match value.as_i64()? {
            0 => Ok(Self::None),
            1 => Ok(Self::Network),
            other => Err(DatabaseError::deserialization(
                "NetworkAccountType",
                InvalidNetworkAccountType(other),
            )),
        }
    }
}

#[derive(Debug, thiserror::Error)]
#[error("invalid network account type value {0}")]
struct InvalidNetworkAccountType(i64);

// BLOCK QUERIES
// =================================================================================================

mod insert_transaction_logs;
pub(crate) use insert_transaction_logs::{PreparedTransactionLogs, insert_transaction_logs};

mod insert_block_header;
pub(crate) use insert_block_header::insert_block_header;

mod select_all_block_header_commitments;
pub(crate) use select_all_block_header_commitments::select_all_block_header_commitments;

// PROTOCOL CONFIG QUERIES
// =================================================================================================

mod insert_protocol_config;
pub(crate) use insert_protocol_config::insert_protocol_config;

// NOTE QUERIES
// =================================================================================================

mod insert_note_scripts;
pub(crate) use insert_note_scripts::insert_note_scripts;

mod insert_notes;
pub(crate) use insert_notes::insert_notes;

pub(crate) mod note_row;

// NULLIFIER QUERIES
// =================================================================================================

mod insert_nullifiers_for_block;
pub(crate) use insert_nullifiers_for_block::insert_nullifiers_for_block;

#[cfg(test)]
mod select_all_nullifiers;
#[cfg(test)]
pub(crate) use select_all_nullifiers::select_all_nullifiers;

mod select_nullifiers_paged;
pub(crate) use select_nullifiers_paged::NullifiersPaged;

// TRANSACTION QUERIES
// =================================================================================================

mod insert_transactions;
pub(crate) use insert_transactions::insert_transactions;

// ACCOUNT QUERIES
// =================================================================================================

mod insert_storage_map_value;
pub(crate) use insert_storage_map_value::insert_storage_map_value;

mod insert_vault_asset;
pub(crate) use insert_vault_asset::insert_vault_asset;

mod prune_history;
pub use prune_history::HISTORICAL_BLOCK_RETENTION;
pub(crate) use prune_history::prune_history;

mod upsert_accounts;
pub(crate) use upsert_accounts::{AccountRow, upsert_accounts};
pub use upsert_accounts::{PrecomputedPublicAccountState, PrecomputedPublicAccountStates};

mod select_account_commitments_paged;
pub(crate) use select_account_commitments_paged::AccountCommitmentsPaged;

mod select_public_account_ids_paged;
pub(crate) use select_public_account_ids_paged::PublicAccountIdsPaged;

mod select_public_account_state_roots_paged;
pub(crate) use select_public_account_state_roots_paged::PublicAccountStateRootsPaged;

mod account_row;

mod check_account_history_target;
pub(crate) use check_account_history_target::check_account_history_target;

mod select_account_vault_updates_v2;
pub(crate) use select_account_vault_updates_v2::account_vault_updates_page;

mod select_account;
pub(crate) use select_account::select_account;

#[cfg(test)]
mod select_all_accounts;
#[cfg(test)]
pub(crate) use select_all_accounts::select_all_accounts;

mod select_full_account;
pub(crate) use select_full_account::select_full_account;

mod select_latest_storage;
pub(crate) use select_latest_storage::select_latest_storage;

// BLOCK APPLICATION
// =================================================================================================

mod apply_block;
pub(crate) use apply_block::apply_block;

mod select_account_storage_map_updates_v2;
pub use select_account_storage_map_updates_v2::{
    StorageMapCursor,
    StorageMapUpdatesPage,
    account_storage_map_updates_page,
};

mod select_note_sync_page;
pub(crate) use select_note_sync_page::note_sync_page;
pub use select_note_sync_page::{NoteSyncCursor, NoteSyncPage};

mod select_transactions_by_id;
pub use select_transactions_by_id::TransactionsByIdPage;
pub(crate) use select_transactions_by_id::transactions_by_id_page;

mod transaction_page;
pub(crate) mod transaction_record;

mod select_transactions_records_page;
pub(crate) use select_transactions_records_page::transaction_records_page;
pub use select_transactions_records_page::{TransactionCursor, TransactionRecordsPage};

mod select_nullifier_updates_page;
pub(crate) use select_nullifier_updates_page::nullifier_updates_page;
pub use select_nullifier_updates_page::{NullifierCursor, NullifierUpdatesPage};

mod load_full_account_at;
pub(crate) use load_full_account_at::load_full_account_at;
