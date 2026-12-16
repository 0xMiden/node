//! Consistent store reads composed by the caller.

use std::ops::Deref;

use miden_crypto::merkle::smt::RocksDbSnapshotStorage;
use miden_node_code_registry::CodeRegistry;
use miden_protocol::block::nullifier_tree::NullifierTree;
use miden_protocol::block::{BlockNumber, Blockchain};
use miden_protocol::crypto::merkle::smt::LargeSmt;

use crate::{AccountTreeWithHistory, DatabaseError};

pub(crate) mod acquire;
mod snapshot;
mod transaction;

pub use snapshot::StateSnapshot;
#[cfg(test)]
pub(crate) use transaction::{NOTE_SYNC_BLOCK_OVERHEAD_BYTES, NOTE_SYNC_RECORD_BYTES};
pub use transaction::{ReadTransaction, StorageMapValue};

pub use crate::account_state_forest::{AccountStorageMapResult, WitnessError};
pub use crate::db::pagination::Page;

/// A read-only database transaction and tree snapshot at the same committed block.
///
/// The store lends this view to a synchronous closure on a blocking worker. All database reads
/// share one SQLite transaction, and neither the transaction nor the snapshot can escape the closure.
///
/// The view dereferences to its [`ReadTransaction`], so database queries are called on it
/// directly. The snapshot block and trees have accessors, and [`Self::snapshot`] gives the
/// remaining snapshot operations.
pub struct ReadView<'a> {
    tx: ReadTransaction<'a>,
    code_registry: &'a CodeRegistry,
    snapshot: StateSnapshot<'a>,
}

impl<'a> ReadView<'a> {
    /// Returns the block the view reads at.
    pub fn block_num(&self) -> BlockNumber {
        self.snapshot.block_num
    }

    /// Validates a target against the committed tip and account history retained in this view.
    pub fn check_retained_account_target(&self, target: BlockNumber) -> Result<(), DatabaseError> {
        self.snapshot.check_range_within_tip(&(target..=target))?;
        self.tx.check_account_history_target(target)
    }

    /// Returns the blockchain up to and including the view's block.
    pub fn blockchain(&self) -> &'a Blockchain {
        self.snapshot.blockchain
    }

    /// Returns the account tree at the view's block.
    pub fn account_tree(&self) -> &'a AccountTreeWithHistory<RocksDbSnapshotStorage> {
        self.snapshot.account_tree
    }

    /// Returns the code registry at the view's block.
    pub fn code_registry(&self) -> &'a CodeRegistry {
        self.code_registry
    }

    /// Returns the nullifier tree at the view's block.
    pub fn nullifier_tree(&self) -> &'a NullifierTree<LargeSmt<RocksDbSnapshotStorage>> {
        self.snapshot.nullifier_tree
    }

    /// Returns the tree snapshot at the view's block.
    pub fn snapshot(&self) -> &StateSnapshot<'a> {
        &self.snapshot
    }
}

impl<'a> Deref for ReadView<'a> {
    type Target = ReadTransaction<'a>;

    fn deref(&self) -> &ReadTransaction<'a> {
        &self.tx
    }
}

#[cfg(test)]
pub(crate) mod tests;
