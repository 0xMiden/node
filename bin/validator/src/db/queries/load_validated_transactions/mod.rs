//! Loads validation metadata for a batch of transactions.

use std::collections::HashMap;

use miden_node_db::DatabaseError;
use miden_node_db::sqlite::{InList, ReadTx};
use miden_node_tracing::{instrument, miden_span_record};
use miden_protocol::transaction::TransactionId;

use crate::db::ValidatedTransactionMetadata;

const SQL: &str = include_str!("load_validated_transactions.sql");

/// Groups validated submissions by transaction ID, omitting IDs with no metadata.
#[instrument(name = "load_transaction_metadata", fields(transaction.count = tx_ids.len()))]
pub fn load_validated_transactions(
    tx: &ReadTx<'_>,
    tx_ids: &[TransactionId],
) -> Result<HashMap<TransactionId, Vec<ValidatedTransactionMetadata>>, DatabaseError> {
    if tx_ids.is_empty() {
        return Ok(HashMap::new());
    }
    let ids = InList::from_values(tx_ids);
    let rows = tx.query(SQL, &[&ids], |row| {
        let id = row.get::<TransactionId>(0)?;
        let metadata = ValidatedTransactionMetadata {
            account_id: row.get(1)?,
            ref_block_num: row.get(2)?,
            ref_block_commitment: row.get(3)?,
            expiration_block_num: row.get(4)?,
        };
        Ok((id, metadata))
    })?;
    let metadata_count = rows.len();
    let mut grouped: HashMap<TransactionId, Vec<ValidatedTransactionMetadata>> = HashMap::new();
    for (id, metadata) in rows {
        grouped.entry(id).or_default().push(metadata);
    }
    miden_span_record!(
        transaction.matched.count = grouped.len(),
        transaction.metadata.count = metadata_count
    );
    Ok(grouped)
}
