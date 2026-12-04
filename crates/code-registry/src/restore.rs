use std::error::Error;
use std::future::Future;
use std::io;
use std::path::Path;
use std::sync::Arc;

use miden_node_tracing::spawn::spawn_blocking_in_current_span;
use miden_node_tracing::{error, instrument, warn};
use miden_protocol::block::code_tree::{CodePatch, CodeTreeRoot};
use miden_protocol::block::{BlockHeader, BlockNumber};

use crate::{CodeRegistry, CodeRegistryError};

const PAGE_SIZE: u32 = 16;

/// A committed patch and the code tree root recorded for its block.
pub struct CommittedCodePatch {
    pub block_num: BlockNumber,
    pub root: CodeTreeRoot,
    pub patch: CodePatch,
}

/// Reads committed patches for code registry startup.
///
/// Implementations read from the same committed tip throughout [`CodeRegistry::restore`].
pub trait CodePatchReader: Sync {
    type Error: Error + Send + Sync + 'static;

    /// Finds the latest stored patch that produces the checkpoint root.
    fn find_code_patch_height(
        &self,
        root: CodeTreeRoot,
    ) -> impl Future<Output = Result<Option<BlockNumber>, Self::Error>> + Send;

    /// Reads up to `limit` patches in block order starting at `next_block`, inclusive. An empty
    /// chunk marks the end of replay.
    ///
    /// The cursor can advance one past the maximum block number after reading the final patch.
    fn next_patch_chunk(
        &self,
        next_block: u64,
        limit: u32,
    ) -> impl Future<Output = Result<Vec<CommittedCodePatch>, Self::Error>> + Send;
}

/// A failure to restore the code registry to the committed tip.
#[derive(Debug, thiserror::Error)]
pub enum CodeRegistryRestoreError<E: Error + 'static> {
    #[error("failed to read the committed code patches")]
    Read(#[source] E),
    #[error("failed to replay the code patch for block {block_num}")]
    Replay {
        block_num: BlockNumber,
        #[source]
        source: CodeRegistryError,
    },
    #[error(
        "loaded code root {actual} differs from committed code root {expected} at block {block_num}"
    )]
    RootMismatch {
        block_num: BlockNumber,
        expected: CodeTreeRoot,
        actual: CodeTreeRoot,
    },
}

impl CodeRegistry {
    /// Restores the code registry from committed patches and verifies its root against the tip
    /// header.
    ///
    /// The method rebuilds the checkpoint's code tree from its MAST forest and replays patches
    /// after the matching block. If it cannot load or locate the checkpoint, it replays from
    /// genesis. Replay builds witness history from its starting point. After verifying the tip,
    /// the method refreshes the checkpoint if needed and logs any save failure.
    #[instrument(
        name = "code_registry.sync",
        level = "info",
        fields(path = path, block.number = tip.block_num())
    )]
    pub async fn restore<R: CodePatchReader>(
        path: &Path,
        reader: &R,
        tip: &BlockHeader,
    ) -> Result<Arc<Self>, CodeRegistryRestoreError<R::Error>> {
        let checkpoint = Self::load_checkpoint(path, reader).await.inspect_err(|err| {
            error!(
                err,
                "Failed to restore code registry checkpoint, rebuilding from genesis",
                path = path
            );
        });
        let rebuild_from_genesis = checkpoint.is_err();
        let (mut registry, mut next_block) = checkpoint.unwrap_or_default();
        let checkpoint_root = registry.root();

        loop {
            let rows = reader
                .next_patch_chunk(next_block, PAGE_SIZE)
                .await
                .map_err(CodeRegistryRestoreError::Read)?;
            if rows.is_empty() {
                break;
            }
            for row in rows {
                registry.apply_patch(row.block_num, &row.patch, row.root).map_err(|source| {
                    CodeRegistryRestoreError::Replay { block_num: row.block_num, source }
                })?;
                next_block = row.block_num.as_u64() + 1;
            }
        }

        let block_num = tip.block_num();
        let expected = tip.code_tree_root();
        let actual = registry.root();
        if actual != expected {
            return Err(CodeRegistryRestoreError::RootMismatch { block_num, expected, actual });
        }

        if rebuild_from_genesis || actual != checkpoint_root {
            let checkpoint = registry.checkpoint();
            let destination = path.to_path_buf();
            if let Err(err) =
                spawn_blocking_in_current_span(move || checkpoint.save(&destination)).await
            {
                warn!(err, "Code registry checkpoint refresh task failed", path = path);
            }
        }

        Ok(registry)
    }

    async fn load_checkpoint<R: CodePatchReader>(
        path: &Path,
        reader: &R,
    ) -> io::Result<(Arc<Self>, u64)> {
        let checkpoint = Self::from_checkpoint(path, Self::DEFAULT_HISTORY_DEPTH)?;
        let root = checkpoint.root();
        let next_block = reader
            .find_code_patch_height(root)
            .await
            .map_err(io::Error::other)?
            .map(|block_num| block_num.as_u64() + 1)
            // A store created before the patch index may have no genesis entry.
            .or_else(|| (root == Self::default().root()).then_some(BlockNumber::GENESIS.as_u64()))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "no committed block matches the checkpoint root",
                )
            })?;
        Ok((Arc::new(checkpoint), next_block))
    }
}
