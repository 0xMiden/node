//! Reads registry changes from retained signed blocks, independently of proving input retention.

use std::io;

use miden_node_code_registry::{CodePatchReader, CommittedCodePatch};
use miden_node_db::DatabaseError;
use miden_protocol::block::code_tree::CodeTreeRoot;
use miden_protocol::block::{BlockHeader, BlockNumber};

use super::{ReadTransaction, ValidatorDbReader};

struct ConfirmedBlocks<'a> {
    db: &'a ValidatorDbReader,
    through: BlockNumber,
}

impl ValidatorDbReader {
    /// Bounds every page by the same confirmed height, even if recovery advances the chain.
    pub(crate) fn confirmed_blocks(
        &self,
        through: BlockNumber,
    ) -> impl CodePatchReader<Error = DatabaseError> + '_ {
        ConfirmedBlocks { db: self, through }
    }
}

impl CodePatchReader for ConfirmedBlocks<'_> {
    type Error = DatabaseError;

    async fn find_code_patch_height(
        &self,
        root: CodeTreeRoot,
    ) -> Result<Option<BlockNumber>, DatabaseError> {
        let through = self.through;
        self.db
            .read("find_code_patch_height", move |tx| {
                for height in (0..=through.as_u32()).rev() {
                    let header = tx.confirmed_header(height.into())?;
                    if header.code_tree_root() == root {
                        return Ok(Some(header.block_num()));
                    }
                }
                Ok(None)
            })
            .await
    }

    async fn next_patch_chunk(
        &self,
        next_block: u64,
        limit: u32,
    ) -> Result<Vec<CommittedCodePatch>, DatabaseError> {
        let through = self.through;
        if next_block > through.as_u64() || limit == 0 {
            return Ok(Vec::new());
        }
        self.db
            .read("read_code_patches", move |tx| {
                let start = u32::try_from(next_block).expect("bounded by confirmed height");
                let mut previous = BlockNumber::from(start)
                    .parent()
                    .map(|height| tx.confirmed_header(height))
                    .transpose()?
                    .map(|header| header.code_tree_root());
                let mut patches = Vec::new();
                for height in start..=through.as_u32() {
                    let block_num = BlockNumber::from(height);
                    let root = tx.confirmed_header(block_num)?.code_tree_root();
                    if previous == Some(root) {
                        continue;
                    }
                    let patch =
                        tx.select_code_patch(block_num)?.ok_or_else(|| missing_block(block_num))?;
                    patches.push(CommittedCodePatch { block_num, root, patch });
                    previous = Some(root);
                    if patches.len() == limit as usize {
                        break;
                    }
                }
                Ok(patches)
            })
            .await
    }
}

impl ReadTransaction<'_> {
    fn confirmed_header(&self, height: BlockNumber) -> Result<BlockHeader, DatabaseError> {
        self.select_block_header(height)?.ok_or_else(|| missing_block(height))
    }
}

fn missing_block(height: BlockNumber) -> DatabaseError {
    io::Error::new(io::ErrorKind::InvalidData, format!("missing confirmed block {height}")).into()
}
