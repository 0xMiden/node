use miden_node_code_registry::{CodePatchReader, CommittedCodePatch};
use miden_node_db::DatabaseError;
use miden_node_db::sqlite::WriteTx;
use miden_protocol::Word;
use miden_protocol::block::code_tree::CodeTreeRoot;
use miden_protocol::block::{BlockCodePatch, BlockHeader, BlockNumber};

use crate::db::NtxDbReader;

pub(crate) fn insert_block_code_patch(
    tx: &WriteTx<'_>,
    header: &BlockHeader,
    patch: &BlockCodePatch,
) -> Result<(), DatabaseError> {
    tx.execute(
        include_str!("insert.sql"),
        &[&header.block_num(), &header.code_tree_root().as_word(), patch],
    )?;
    Ok(())
}

impl CodePatchReader for NtxDbReader {
    type Error = DatabaseError;

    async fn find_code_patch_height(
        &self,
        root: CodeTreeRoot,
    ) -> Result<Option<BlockNumber>, Self::Error> {
        self.reader
            .read("find code patch height", move |tx| {
                Ok(tx
                    .query(include_str!("find_root.sql"), &[&root.as_word()], |row| row.get(0))?
                    .into_iter()
                    .next())
            })
            .await
    }

    async fn next_patch_chunk(
        &self,
        next_block: u64,
        limit: u32,
    ) -> Result<Vec<CommittedCodePatch>, Self::Error> {
        let next_block = i64::try_from(next_block).unwrap_or(i64::MAX);
        self.reader
            .read("read code patches", move |tx| {
                tx.query(include_str!("page.sql"), &[&next_block, &limit], |row| {
                    Ok(CommittedCodePatch {
                        block_num: row.get(0)?,
                        root: CodeTreeRoot::from_raw(row.get::<Word>(1)?),
                        patch: row.get(2)?,
                    })
                })
            })
            .await
    }
}
