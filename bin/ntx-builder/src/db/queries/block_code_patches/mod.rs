use miden_node_db::DatabaseError;
use miden_node_db::sqlite::WriteTx;
use miden_protocol::block::BlockHeader;
use miden_protocol::block::code_tree::CodePatch;

pub(crate) fn insert_block_code_patch(
    tx: &WriteTx<'_>,
    header: &BlockHeader,
    patch: &CodePatch,
) -> Result<(), DatabaseError> {
    tx.execute(
        include_str!("insert.sql"),
        &[&header.block_num(), &header.code_tree_root().as_word(), patch],
    )?;
    Ok(())
}
