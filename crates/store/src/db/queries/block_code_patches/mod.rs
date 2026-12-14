//! Records the genesis patch and subsequent non-empty patches in block order.

use miden_node_db::sqlite::WriteTx;
use miden_protocol::block::BlockNumber;
use miden_protocol::block::code_tree::{CodePatch, CodeTreeRoot};

use crate::errors::DatabaseError;

pub(crate) fn insert_block_code_patch(
    tx: &WriteTx<'_>,
    height: BlockNumber,
    root: CodeTreeRoot,
    patch: &CodePatch,
) -> Result<(), DatabaseError> {
    tx.execute(include_str!("insert.sql"), &[&height, &root.as_word(), patch])?;
    Ok(())
}
