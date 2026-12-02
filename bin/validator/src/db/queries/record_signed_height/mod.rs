use miden_node_db::DatabaseError;
use miden_node_db::sqlite::WriteTx;
use miden_protocol::block::BlockNumber;

const SQL: &str = include_str!("record_signed_height.sql");

/// Counts a newly signed height once, including when the validator signs a replacement block.
pub fn record_signed_height(tx: &WriteTx<'_>, height: BlockNumber) -> Result<(), DatabaseError> {
    tx.execute(SQL, &[&height])?;
    Ok(())
}
