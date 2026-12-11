//! Loads a contiguous window of recent block headers up to a maximum height.

use miden_node_db::sqlite::ReadTx;
use miden_node_db::{DatabaseError, SqlTypeConvert};
use miden_protocol::block::{BlockHeader, BlockNumber};

const SQL: &str = include_str!("load_recent_block_headers.sql");

/// Loads up to `limit` most recent block headers at or below `max_block_num`, ordered ascending by
/// block number.
pub fn load_recent_block_headers(
    tx: &ReadTx<'_>,
    max_block_num: BlockNumber,
    limit: u32,
) -> Result<Vec<BlockHeader>, DatabaseError> {
    let max_height = max_block_num.to_raw_sql();
    let limit = i64::from(limit);
    let mut headers = tx.query(SQL, &[&max_height, &limit], |row| row.get::<BlockHeader>(0))?;
    headers.reverse();
    Ok(headers)
}
