//! Abstraction to synchronize state modifications.
//!
//! The [State] provides data access and modifications methods, its main purpose is to ensure that
//! data is atomically written, and that reads are consistent.

mod block_lifecycle;
mod bootstrap;
mod disk_monitor;
mod lifecycle;
mod loader;
mod replica;
mod snapshot;
mod snapshots;
mod tip;
mod writer;

use std::sync::Arc;

pub use lifecycle::LoadedState;
use miden_node_code_registry::CodeRegistryError;
use miden_protocol::MastForest;
use miden_protocol::block::BlockNumber;
use miden_protocol::block::code_tree::{CodeTreeRoot, CodeWitness};
use miden_protocol::code::ProcedureRoot;
pub use replica::{BlockCache, BlockNotification, ProofCache, ProofNotification};
pub(crate) use snapshot::StateSnapshot;
pub(crate) use snapshots::RecentSnapshots;
use tokio::sync::watch;
pub use writer::{BlockWriter, ProofWriter, WriterTask};

use crate::blocks::BlockStore;
use crate::data_directory::DataDirectory;
use crate::db::Db;
use crate::proven_tip::ProvenTipWriter;

// CHAIN STATE
// ================================================================================================

/// The rollup state, read-only.
///
/// Mutations go through the [`BlockWriter`] and [`ProofWriter`] capabilities returned by
/// [`LoadedState::start`]; every holder of this type can only query and subscribe.
///
/// Reads use [`State::read`] to acquire matching database and tree snapshots. This type also
/// exposes chain-tip queries, subscriptions, and block-store access.
pub struct State {
    /// Root directory containing the store's on-disk data.
    data_directory: DataDirectory,

    /// The database which stores block headers, nullifiers, notes, and the latest states of
    /// accounts.
    db: Arc<Db>,

    /// The block store which stores full block contents for all blocks.
    block_store: Arc<BlockStore>,

    /// Recent immutable tree generations, shared with the block writer.
    ///
    /// Readers look up the generation matching their SQLite transaction's tip and keep it alive
    /// after cache eviction.
    snapshots: Arc<RecentSnapshots>,

    /// The latest proven-in-sequence block number, updated by the proof scheduler or `apply_proof`.
    proven_tip: ProvenTipWriter,

    /// Watch sender fired after each block is committed. Replicas subscribe via
    /// `subscribe_committed_tip()` to be woken when new blocks arrive.
    committed_tip_tx: Arc<watch::Sender<BlockNumber>>,

    /// FIFO cache of recent committed blocks for replica subscriptions. When a subscriber needs a
    /// block that has been evicted, it falls back to loading from the block store.
    pub(crate) block_cache: BlockCache,

    /// FIFO cache of recent block proofs for replica subscriptions. When a subscriber needs a proof
    /// that has been evicted, it falls back to loading from the block store.
    pub(crate) proof_cache: ProofCache,
}

impl State {
    /// Model the interval between publishing a snapshot and notifying tip subscribers. Only this
    /// test reader loses notifications. The block writer keeps its original channel.
    #[cfg(feature = "testing")]
    pub fn freeze_tip_notifications(&mut self) {
        self.committed_tip_tx = Arc::new(watch::Sender::new(self.committed_tip()));
    }

    /// Returns a consistent height, commitment and executable code for processor hydration.
    pub fn code_snapshot(&self) -> (BlockNumber, CodeTreeRoot, Arc<MastForest>) {
        let snapshot = self.snapshots.latest();
        (
            snapshot.latest_block_num(),
            snapshot.code_registry.root(),
            snapshot.code_registry.forest(),
        )
    }

    /// Find where to resume a processor's interrupted registry transfer.
    pub async fn code_patch_height(
        &self,
        root: CodeTreeRoot,
    ) -> Result<Option<BlockNumber>, crate::DatabaseError> {
        use miden_node_code_registry::CodePatchReader;
        self.db.find_code_patch_height(root).await
    }

    /// Reads the next page of published code. Callers bound it by their observed committed tip.
    pub async fn code_patches(
        &self,
        next: u64,
        limit: std::num::NonZeroU32,
    ) -> Result<Vec<miden_node_code_registry::CommittedCodePatch>, crate::DatabaseError> {
        use miden_node_code_registry::CodePatchReader;
        self.db.next_patch_chunk(next, limit.get()).await
    }

    /// Returns presence or absence proofs at a root retained by the latest published snapshot.
    pub fn code_witnesses(
        &self,
        root: CodeTreeRoot,
        procedures: &[ProcedureRoot],
    ) -> Result<Vec<CodeWitness>, CodeRegistryError> {
        let snapshot = self.snapshots.latest();
        snapshot
            .code_registry
            .witnesses_at(snapshot.latest_block_num(), root, procedures)
    }

    /// Resolves a registered procedure using the latest published snapshot.
    pub fn resolve_code(&self, procedure: &ProcedureRoot) -> Option<Arc<MastForest>> {
        self.snapshots.latest().code_registry.resolve(procedure)
    }

    /// Runs caller-owned read logic against matching database and tree snapshots.
    ///
    /// The closure runs on a blocking worker and releases its read resources before this method
    /// returns. If SQLite is ahead of the trees, the read releases the connection and waits up to
    /// 500 ms for the next tree publication before retrying. Once started, the closure
    /// runs to completion.
    pub async fn read<R, E, F>(&self, read: F) -> Result<R, E>
    where
        F: FnOnce(crate::read::ReadView<'_>) -> Result<R, E> + Send + 'static,
        R: Send + 'static,
        E: From<crate::DatabaseError> + Send + 'static,
    {
        let snapshots = Arc::clone(&self.snapshots);
        crate::read::acquire::read(
            self.db.reader(),
            move |block_num| snapshots.get(block_num).unwrap_or_else(|| snapshots.latest()),
            self.subscribe_committed_tip(),
            read,
        )
        .await
    }

    /// Returns the validator quorum from the latest committed header without database I/O.
    pub fn validator_quorum(&self) -> u16 {
        self.snapshots.latest().validator_config.quorum()
    }

    /// Reads membership and quorum from the same committed snapshot.
    pub fn validator_config(&self) -> miden_protocol::block::ValidatorConfig {
        self.snapshots.latest().validator_config.clone()
    }
}
