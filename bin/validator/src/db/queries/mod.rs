//! Database query functions for the validator.
//!
//! Each query lives in its own directory holding the query function and the `.sql` file it reads
//! with `include_str!`. Every function takes a [`ReadTx`](miden_node_db::sqlite::ReadTx) or
//! [`WriteTx`](miden_node_db::sqlite::WriteTx) and is driven from a call site through a
//! [`ValidatorDbReader`](super::ValidatorDbReader) or [`ValidatorDbWriter`](super::ValidatorDbWriter)
//! method, which is the only way the rest of the crate reaches the database.

mod private_record_row;

mod protocol_config;
pub use protocol_config::{
    insert as insert_protocol_config,
    load as load_protocol_config,
    load_before as load_protocol_config_commitment_before,
};

mod count_validated_transactions;
pub use count_validated_transactions::count_validated_transactions;

mod delete_block;
pub use delete_block::delete_block;

mod insert_block;
pub use insert_block::insert_block;

mod insert_block_notes;
pub use insert_block_notes::insert_block_notes;

mod insert_validated_private_transaction;
#[cfg(test)]
pub use insert_validated_private_transaction::insert_validated_private_transaction;
pub use insert_validated_private_transaction::{
    InsertValidatedTransactionResult,
    insert_validated_transaction,
};

mod link_block_transactions;
pub use link_block_transactions::link_block_transactions;

mod list_validated_transactions;
pub use list_validated_transactions::{
    ListTransactionsParams,
    ListedTransaction,
    ListedTransactionsPage,
    list_validated_transactions,
};

mod load_block_commitments;
pub use load_block_commitments::load_block_commitments;

mod load_block_header;
pub use load_block_header::load_block_header;

mod load_note_creation_blocks;
pub use load_note_creation_blocks::load_note_creation_blocks;

mod load_private_record;
pub use load_private_record::load_private_record;

mod load_private_records_by_key_epoch;
pub use load_private_records_by_key_epoch::load_private_records_by_key_epoch;

mod load_private_records_by_setup_context;
pub use load_private_records_by_setup_context::load_private_records_by_setup_context;

mod load_recent_block_headers;
pub use load_recent_block_headers::load_recent_block_headers;

mod load_validated_transactions;
pub use load_validated_transactions::load_validated_transactions;

#[cfg(test)]
mod transaction_exists;
#[cfg(test)]
pub use transaction_exists::transaction_exists;

mod load_block;
pub use load_block::load_block;

mod load_block_backup;
pub use load_block_backup::load_block_backup;

mod prune_proving_inputs;
pub use prune_proving_inputs::prune_proving_inputs;

mod record_signed_height;
pub use record_signed_height::record_signed_height;
