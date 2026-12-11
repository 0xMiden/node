//! Loads validation metadata for a batch of transaction ids.

use std::collections::HashMap;

use miden_node_db::DatabaseError;
use miden_node_db::sqlite::{InList, ReadTx};
use miden_protocol::Word;
use miden_protocol::account::AccountId;
use miden_protocol::block::BlockNumber;
use miden_protocol::transaction::TransactionId;

use crate::db::ValidatedTransactionMetadata;

const SQL: &str = include_str!("load_validated_transactions.sql");

/// Loads the validation metadata for every transaction id in `tx_ids` that exists in
/// `validated_transactions`.
///
/// An absent key means the transaction has not been validated. A key mapped to `None` means the
/// transaction was validated before migration 010 and has no stored metadata.
pub fn load_validated_transactions(
    tx: &ReadTx<'_>,
    tx_ids: &[TransactionId],
) -> Result<HashMap<TransactionId, Option<ValidatedTransactionMetadata>>, DatabaseError> {
    if tx_ids.is_empty() {
        return Ok(HashMap::new());
    }
    let ids = InList::from_values(tx_ids);
    let rows = tx.query(SQL, &[&ids], |row| {
        let id = row.get::<TransactionId>(0)?;
        let account_id = row.get::<Option<AccountId>>(1)?;
        let ref_block_num = row.get::<Option<BlockNumber>>(2)?;
        let ref_block_commitment = row.get::<Option<Word>>(3)?;
        let expiration_block_num = row.get::<Option<BlockNumber>>(4)?;
        let metadata = match (account_id, ref_block_num, ref_block_commitment, expiration_block_num)
        {
            (
                Some(account_id),
                Some(ref_block_num),
                Some(ref_block_commitment),
                Some(expiration_block_num),
            ) => Some(ValidatedTransactionMetadata {
                account_id,
                ref_block_num,
                ref_block_commitment,
                expiration_block_num,
            }),
            _ => None,
        };
        Ok((id, metadata))
    })?;
    Ok(rows.into_iter().collect())
}
