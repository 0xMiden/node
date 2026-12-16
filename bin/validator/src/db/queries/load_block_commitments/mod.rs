//! Loads block commitments for a batch of block heights.

use std::collections::{BTreeSet, HashMap};

use miden_node_db::DatabaseError;
use miden_node_db::sqlite::{InList, ReadTx};
use miden_protocol::Word;
use miden_protocol::block::{BlockHeader, BlockNumber};

const SQL: &str = include_str!("load_block_commitments.sql");

/// Returns the header commitment for every requested block height present in `blocks`.
pub fn load_block_commitments(
    tx: &ReadTx<'_>,
    block_nums: &BTreeSet<BlockNumber>,
) -> Result<HashMap<BlockNumber, Word>, DatabaseError> {
    if block_nums.is_empty() {
        return Ok(HashMap::new());
    }
    let heights = InList::from_values(block_nums);
    let rows = tx.query(SQL, &[&heights], |row| {
        let block_num = row.get::<BlockNumber>(0)?;
        let header = row.get::<BlockHeader>(1)?;
        Ok((block_num, header.commitment()))
    })?;
    Ok(rows.into_iter().collect())
}
