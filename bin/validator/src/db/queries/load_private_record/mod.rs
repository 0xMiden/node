//! Reads one encrypted private record by transaction id.

use miden_node_db::DatabaseError;
use miden_node_db::sqlite::ReadTx;
use miden_protocol::transaction::TransactionId;

use crate::StoredPrivateRecord;
use crate::db::queries::private_record_row::private_record_from_row;

const SQL: &str = include_str!("load_private_record.sql");

/// Loads the encrypted private record of `transaction_id`, or `None` if the transaction has not
/// been validated by this validator.
pub fn load_private_record(
    tx: &ReadTx<'_>,
    transaction_id: TransactionId,
    hash: miden_protocol::Word,
) -> Result<Option<StoredPrivateRecord>, DatabaseError> {
    let record = tx
        .query(SQL, &[&transaction_id, &hash], private_record_from_row)?
        .into_iter()
        .next();
    if let Some(record) = &record
        && miden_protocol::Hasher::hash(&miden_node_persistence::encode(record)) != hash
    {
        return Err(DatabaseError::deserialization(
            "StoredPrivateRecord",
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("record hash mismatch for transaction {transaction_id}"),
            ),
        ));
    }
    Ok(record)
}
