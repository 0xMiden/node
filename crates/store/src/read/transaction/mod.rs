use miden_node_db::sqlite::ReadTx;

mod account;
mod account_history;
mod account_storage_map_updates;
mod account_vault_updates;
mod filter_network_accounts;
mod note_sync_page;
mod nullifier_updates_page;
mod select_account_code;
mod select_account_header_with_storage_header;
mod select_account_storage_map_values_paged;
pub use select_account_storage_map_values_paged::StorageMapValue;
mod select_account_vault_assets;
mod select_block_code_patches;
mod select_block_header;
mod select_block_header_and_signatures;
mod select_block_headers;
mod select_chain_tip;
mod select_existing_note_ids;
mod select_first_validator_transition;
mod select_note_ids_by_nullifier;
mod select_note_inclusion_proofs;
mod select_note_script_by_root;
mod select_note_sync_records;
mod select_note_sync_updates;
#[cfg(test)]
pub(crate) use select_note_sync_updates::{NOTE_SYNC_BLOCK_OVERHEAD_BYTES, NOTE_SYNC_RECORD_BYTES};
mod select_notes_by_id;
mod select_notes_since_block_by_tag;
mod select_nullifiers_by_prefix;
mod select_protocol_config;
mod select_protocol_config_commitment_at;
mod select_storage_map_at_block;
mod select_transaction_logs;
mod select_transactions_records;
mod select_vault_at_block;

mod transaction_records_page;
mod transactions_by_id_page;

/// Typed storage queries within a single read-only database snapshot.
pub struct ReadTransaction<'a> {
    inner: &'a ReadTx<'a>,
}

impl<'a> ReadTransaction<'a> {
    pub(crate) fn new(inner: &'a ReadTx<'a>) -> Self {
        Self { inner }
    }
}
