use std::error::Error;
use std::future::Future;
use std::io;
use std::path::Path;
use std::sync::Arc;

use miden_node_tracing::spawn::spawn_blocking_in_current_span;
use miden_node_tracing::{error, info, instrument, warn};
use miden_protocol::block::code_tree::CodeTreeRoot;
use miden_protocol::block::{BlockCodePatch, BlockHeader, BlockNumber};

use crate::{CodeRegistry, CodeRegistryError};

const PAGE_SIZE: u32 = 16;

/// A committed patch and the code tree root recorded for its block.
pub struct CommittedCodePatch {
    pub block_num: BlockNumber,
    pub root: CodeTreeRoot,
    pub patch: BlockCodePatch,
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
    /// The method restores the checkpoint's witness history, rebuilds its code tree from the
    /// MAST forest, and replays patches after the matching block. If it cannot load or locate the
    /// checkpoint, it rebuilds from genesis. After verifying the tip, it refreshes the checkpoint
    /// if needed and logs any save failure.
    pub async fn restore<R: CodePatchReader>(
        path: &Path,
        reader: &R,
        tip: &BlockHeader,
    ) -> Result<Arc<Self>, CodeRegistryRestoreError<R::Error>> {
        Self::restore_with_history(path, reader, tip, Self::DEFAULT_HISTORY_DEPTH).await
    }

    /// Restores the registry with the requested witness retention. Consumers that only resolve
    /// executable code can use zero to avoid retaining historical tree changes.
    #[instrument(
        name = "code_registry.sync",
        level = "info",
        fields(path = path, block.number = tip.block_num())
    )]
    pub async fn restore_with_history<R: CodePatchReader>(
        path: &Path,
        reader: &R,
        tip: &BlockHeader,
        history_depth: u32,
    ) -> Result<Arc<Self>, CodeRegistryRestoreError<R::Error>> {
        let (registry, next_block, rebuilt) =
            match Self::load_checkpoint(path, reader, history_depth).await {
                Ok((registry, next)) => (registry, next, false),
                Err(err) => {
                    if err.kind() == io::ErrorKind::NotFound {
                        info!("Building the code registry from genesis", path = path);
                    } else {
                        error!(
                            err,
                            "Failed to restore code registry checkpoint, rebuilding from genesis",
                            path = path
                        );
                    }
                    (Arc::new(Self::with_history(history_depth)), 0, true)
                },
            };
        let checkpoint_root = registry.root();

        let registry = registry.replay(reader, next_block, tip).await?;
        if rebuilt || registry.root() != checkpoint_root {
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

    /// Applies committed patches from `next_block` through the reader's fixed tip and verifies the
    /// resulting root before the caller publishes the registry.
    pub async fn replay<R: CodePatchReader>(
        self: Arc<Self>,
        reader: &R,
        mut next_block: u64,
        tip: &BlockHeader,
    ) -> Result<Arc<Self>, CodeRegistryRestoreError<R::Error>> {
        let mut registry = self;
        loop {
            let rows = reader
                .next_patch_chunk(next_block, PAGE_SIZE)
                .await
                .map_err(CodeRegistryRestoreError::Read)?;
            let Some(last) = rows.last() else { break };
            next_block = last.block_num.as_u64() + 1;
            registry = spawn_blocking_in_current_span(move || {
                for row in rows {
                    registry.apply_patch(row.block_num, &row.patch, row.root).map_err(
                        |source| CodeRegistryRestoreError::Replay {
                            block_num: row.block_num,
                            source,
                        },
                    )?;
                }
                Ok::<_, CodeRegistryRestoreError<R::Error>>(registry)
            })
            .await
            .unwrap_or_else(|err| std::panic::resume_unwind(err.into_panic()))?;
        }

        let block_num = tip.block_num();
        let expected = tip.code_tree_root();
        let actual = registry.root();
        if actual != expected {
            return Err(CodeRegistryRestoreError::RootMismatch { block_num, expected, actual });
        }

        Ok(registry)
    }

    async fn load_checkpoint<R: CodePatchReader>(
        path: &Path,
        reader: &R,
        history_depth: u32,
    ) -> io::Result<(Arc<Self>, u64)> {
        let checkpoint = Self::from_checkpoint(path, history_depth)?;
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
