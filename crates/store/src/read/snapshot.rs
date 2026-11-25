use std::ops::RangeInclusive;

use miden_crypto::merkle::smt::RocksDbSnapshotStorage;
use miden_node_proto::domain::account::{AccountStorageMapDetails, AccountVaultDetails};
use miden_protocol::account::{AccountId, StorageMapKey, StorageSlotName};
use miden_protocol::asset::AssetId;
use miden_protocol::block::nullifier_tree::NullifierTree;
use miden_protocol::block::{BlockNumber, Blockchain};
use miden_protocol::crypto::merkle::MerkleError;
use miden_protocol::crypto::merkle::smt::{LargeSmt, SmtProof};

use crate::account_state_forest::{
    AccountStateForest,
    AccountStateForestBackendReader,
    AccountStorageMapResult,
    WitnessError,
};
use crate::db::HISTORICAL_BLOCK_RETENTION;
use crate::errors::{DatabaseError, RangeBelowRetention, RangeBeyondTip};
use crate::{AccountTreeWithHistory, ScopedBlockNum, ScopedBlockRange};

/// Immutable chain state at the block selected when a read is acquired.
///
/// The blockchain includes the selected block, and the trees use read-only `RocksDB` snapshots.
/// Callers use their native operations to compose reads and construct proofs at this height.
///
/// The account state forest methods take a block number and resolve a block without its own tree
/// version to the latest earlier version. Each of them treats a block after the snapshot block as
/// having no state, because that resolution would otherwise return the current state for a future
/// block.
pub struct StateSnapshot<'a> {
    pub(super) block_num: BlockNumber,
    pub(super) blockchain: &'a Blockchain,
    pub(super) account_tree: &'a AccountTreeWithHistory<RocksDbSnapshotStorage>,
    pub(super) nullifier_tree: &'a NullifierTree<LargeSmt<RocksDbSnapshotStorage>>,
    pub(crate) forest: &'a AccountStateForest<AccountStateForestBackendReader>,
}

impl StateSnapshot<'_> {
    /// Validates a height for a block-bounded query.
    pub fn scope_block(&self, block: BlockNumber) -> Option<ScopedBlockNum> {
        (block <= self.block_num).then(|| ScopedBlockNum::new(block))
    }

    /// Validates both ends of a range for a block-bounded query.
    pub fn scope_range(
        &self,
        range: RangeInclusive<BlockNumber>,
    ) -> Result<ScopedBlockRange, DatabaseError> {
        if range.is_empty() {
            return Err(DatabaseError::InvalidBlockRange {
                from: *range.start(),
                to: *range.end(),
            });
        }
        self.check_range_within_tip(&range)?;
        Ok(ScopedBlockRange::new(range))
    }

    /// Checks that `block_range` ends at or below the snapshot block.
    pub fn check_range_within_tip(
        &self,
        block_range: &RangeInclusive<BlockNumber>,
    ) -> Result<(), RangeBeyondTip> {
        check_range_within_tip(block_range, self.block_num)
    }

    /// Checks that an account history range ends at or below the snapshot block and inside the
    /// account history retention window.
    ///
    /// The store deletes account history rows that stop being valid at or below
    /// `block_num - HISTORICAL_BLOCK_RETENTION`. A range that ends below that block can miss
    /// updates, so account state syncs reject it instead of answering.
    pub fn check_account_history_range(
        &self,
        block_range: &RangeInclusive<BlockNumber>,
    ) -> Result<(), DatabaseError> {
        check_account_history_range(block_range, self.block_num)
    }

    /// Opens `key` in the storage map at `slot_name` of `account_id` as of `block_num`.
    ///
    /// Returns `None` if `block_num` is after the snapshot block, or if no map is tracked for that
    /// slot at that block. Only public accounts have tracked storage maps.
    pub fn open_storage_map_key(
        &self,
        account_id: AccountId,
        slot_name: &StorageSlotName,
        block_num: BlockNumber,
        key: StorageMapKey,
    ) -> Option<Result<SmtProof, MerkleError>> {
        if block_num > self.block_num {
            return None;
        }
        self.forest.open_storage_map_key(account_id, slot_name, block_num, key)
    }

    /// Returns every asset in the vault of `account_id` as of `block_num`.
    ///
    /// Returns [`AccountVaultDetails::LimitExceeded`] when the vault holds more than
    /// [`AccountVaultDetails::MAX_RETURN_ENTRIES`] assets, `None` when the raw key of some asset is
    /// not in the vault key cache, and [`WitnessError::RootNotFound`] if `block_num` is after the
    /// snapshot block or no vault is tracked at that block.
    pub fn get_vault_details(
        &self,
        account_id: AccountId,
        block_num: BlockNumber,
    ) -> Result<Option<AccountVaultDetails>, WitnessError> {
        if block_num > self.block_num {
            return Err(WitnessError::RootNotFound);
        }
        self.forest.get_vault_details(account_id, block_num)
    }

    /// Opens `asset_ids` in the vault of `account_id` as of `block_num` and returns them as a
    /// partial vault.
    ///
    /// Returns [`WitnessError::RootNotFound`] if `block_num` is after the snapshot block or no
    /// vault is tracked at that block.
    pub fn get_vault_details_for_assets(
        &self,
        account_id: AccountId,
        block_num: BlockNumber,
        asset_ids: Vec<AssetId>,
    ) -> Result<AccountVaultDetails, WitnessError> {
        if block_num > self.block_num {
            return Err(WitnessError::RootNotFound);
        }
        self.forest.get_vault_details_for_assets(account_id, block_num, asset_ids)
    }

    /// Opens `keys` in the storage map at `slot_name` of `account_id` as of `block_num`.
    ///
    /// Returns `None` if `block_num` is after the snapshot block, or if no map is tracked for that
    /// slot at that block.
    pub fn get_storage_map_details_for_keys(
        &self,
        account_id: AccountId,
        slot_name: StorageSlotName,
        block_num: BlockNumber,
        keys: Vec<StorageMapKey>,
    ) -> Option<Result<AccountStorageMapDetails, MerkleError>> {
        if block_num > self.block_num {
            return None;
        }
        self.forest
            .get_storage_map_details_for_keys(account_id, slot_name, block_num, keys)
    }

    /// Returns every entry of the storage map at `slot_name` of `account_id` as of `block_num`.
    ///
    /// Returns [`AccountStorageMapResult::CannotReconstructKeysFromCache`] when the raw key of some
    /// entry is not in the storage map key cache, and [`AccountStorageMapResult::NotFound`] if
    /// `block_num` is after the snapshot block or no map is tracked for that slot at that block.
    pub fn get_storage_map_details_for_all_entries(
        &self,
        account_id: AccountId,
        slot_name: StorageSlotName,
        block_num: BlockNumber,
    ) -> Result<AccountStorageMapResult, MerkleError> {
        if block_num > self.block_num {
            return Ok(AccountStorageMapResult::NotFound);
        }
        self.forest
            .get_storage_map_details_for_all_entries(account_id, slot_name, block_num)
    }

    /// Records the raw keys of `asset_ids` in the vault key cache.
    ///
    /// The forest stores hashed vault keys, so [`Self::get_vault_details`] can only return assets
    /// whose raw keys are cached. The cache is shared by the block writer and every snapshot, so a
    /// caller that reads a vault from the database records its keys here for later reads.
    pub fn cache_vault_keys(&self, asset_ids: impl IntoIterator<Item = AssetId>) {
        self.forest
            .vault_key_cache
            .put_many(asset_ids.into_iter().map(|asset_id| (asset_id.hash(), asset_id)));
    }

    /// Records `keys` in the storage map key cache.
    ///
    /// The forest stores hashed map keys, so [`Self::get_storage_map_details_for_all_entries`] can
    /// only return entries whose raw keys are cached. The cache is shared by the block writer and
    /// every snapshot, so a caller that reads a map from the database records its keys here for
    /// later reads.
    pub fn cache_storage_map_keys(&self, keys: impl IntoIterator<Item = StorageMapKey>) {
        self.forest.cache_storage_map_keys(keys);
    }
}

// RANGE CHECKS
// ================================================================================================

/// Checks that `block_range` ends at or below `chain_tip`.
fn check_range_within_tip(
    block_range: &RangeInclusive<BlockNumber>,
    chain_tip: BlockNumber,
) -> Result<(), RangeBeyondTip> {
    let block_to = *block_range.end();
    if block_to > chain_tip {
        return Err(RangeBeyondTip { chain_tip, block_to });
    }
    Ok(())
}

/// Checks that `block_range` ends at or below `chain_tip` and inside the account history retention
/// window at `chain_tip`.
///
/// The tip is a parameter so that tests can cover the window without applying
/// `HISTORICAL_BLOCK_RETENTION` blocks.
fn check_account_history_range(
    block_range: &RangeInclusive<BlockNumber>,
    chain_tip: BlockNumber,
) -> Result<(), DatabaseError> {
    check_range_within_tip(block_range, chain_tip)?;
    let oldest_retained =
        BlockNumber::from(chain_tip.as_u32().saturating_sub(HISTORICAL_BLOCK_RETENTION));
    let block_to = *block_range.end();
    if block_to < oldest_retained {
        return Err(RangeBelowRetention { oldest_retained, block_to }.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Account history rows are pruned once they fall out of the retention window. A sync range
    /// that ends below the window can miss updates, so it must be rejected instead of answered.
    #[rstest::rstest]
    #[case::below_the_window(HISTORICAL_BLOCK_RETENTION + 10, 9, Some(10))]
    #[case::at_the_oldest_retained_block(HISTORICAL_BLOCK_RETENTION + 10, 10, None)]
    #[case::tip_inside_the_window(HISTORICAL_BLOCK_RETENTION - 1, 0, None)]
    fn account_history_ranges_must_end_inside_the_retention_window(
        #[case] chain_tip: u32,
        #[case] block_to: u32,
        #[case] oldest_retained: Option<u32>,
    ) {
        let block_range = BlockNumber::GENESIS..=BlockNumber::from(block_to);
        let result = check_account_history_range(&block_range, chain_tip.into());

        match oldest_retained {
            None => result.expect("a range that ends inside the retention window is accepted"),
            Some(oldest_retained) => assert!(
                matches!(
                    result,
                    Err(DatabaseError::RangeBelowRetention(RangeBelowRetention {
                        oldest_retained: oldest,
                        block_to: rejected,
                    })) if oldest == oldest_retained.into() && rejected == block_to.into()
                ),
                "a range that ends below the retention window must fail, got {result:?}"
            ),
        }
    }
}
