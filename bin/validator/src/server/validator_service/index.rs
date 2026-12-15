//! Incremental in-memory indexes updated after transaction and block commits.
//!
//! `SignBlock::handle` runs under `signing_lock`, so frequent lookups during block validation read
//! from these indexes first and fall back to SQLite only on a cold miss.

use std::collections::{BTreeMap, HashMap};
use std::num::NonZeroU32;
use std::sync::{Arc, RwLock};

use miden_node_db::DatabaseError;
use miden_protocol::Word;
use miden_protocol::block::{BlockHeader, BlockNumber};
use miden_protocol::transaction::TransactionId;

use crate::db::{ChainState, ValidatedTransactionMetadata, ValidatorDbReader};

/// Number of recent confirmed block commitments kept in memory for O(1) reference-block lookups.
const RECENT_BLOCK_WINDOW: NonZeroU32 = NonZeroU32::new(10_000).unwrap();

/// Target maximum number of validated transaction metadata entries kept in memory.
const TX_METADATA_CACHE_CAPACITY: usize = 100_000;

/// Result of looking up a block commitment against the in-memory chain window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CommitmentLookup {
    /// The requested height is above the caller's allowed maximum height.
    AboveMax,
    /// The requested height is in memory with this commitment.
    Found(Word),
    /// The requested height predates the in-memory window and requires a SQLite fallback.
    ColdMiss,
}

/// Process-local indexes supporting `validate_block` and `authenticate_transaction_chain_state`.
pub(super) struct ValidatorIndex {
    tx_metadata: RwLock<TxMetadataCache>,
    chain: RwLock<ChainIndex>,
}

impl ValidatorIndex {
    /// Seeds the chain index from one consistent database snapshot.
    pub(super) async fn load(db: &ValidatorDbReader) -> Result<Option<Self>, DatabaseError> {
        Self::load_with_window(db, RECENT_BLOCK_WINDOW).await
    }

    /// Seeds the chain index with a custom confirmed-commitment window size.
    pub(super) async fn load_with_window(
        db: &ValidatorDbReader,
        window: NonZeroU32,
    ) -> Result<Option<Self>, DatabaseError> {
        let Some(chain) = load_chain_index(db, window).await? else {
            return Ok(None);
        };
        Ok(Some(Self {
            tx_metadata: RwLock::new(TxMetadataCache::new(TX_METADATA_CACHE_CAPACITY)),
            chain: RwLock::new(chain),
        }))
    }

    /// Returns a snapshot of the confirmed tip and replaceable pending header.
    pub(super) fn chain_state(&self) -> ChainState {
        let chain = self.chain.read().expect("chain index lock poisoned");
        ChainState {
            tip: chain.tip.clone(),
            pending: chain.pending.clone(),
        }
    }

    /// Looks up the commitment of `block_num` subject to `block_num <= max_block_num`.
    pub(super) fn lookup_commitment(
        &self,
        block_num: BlockNumber,
        max_block_num: BlockNumber,
    ) -> CommitmentLookup {
        self.chain
            .read()
            .expect("chain index lock poisoned")
            .lookup_commitment(block_num, max_block_num)
    }

    /// Inserts authoritative metadata variants for a committed validated transaction.
    pub(super) fn insert_tx_metadata(
        &self,
        tx_id: TransactionId,
        variants: Vec<ValidatedTransactionMetadata>,
    ) {
        let _aged_out = self
            .tx_metadata
            .write()
            .expect("tx metadata cache lock poisoned")
            .insert(tx_id, Arc::from(variants));
    }

    /// Looks up cached metadata variants for `tx_id` without copying the slice.
    pub(super) fn get_tx_metadata(
        &self,
        tx_id: &TransactionId,
    ) -> Option<Arc<[ValidatedTransactionMetadata]>> {
        self.tx_metadata.read().expect("tx metadata cache lock poisoned").get(tx_id)
    }

    /// Removes `tx_id` from the in-memory metadata cache so concurrent readers fall back to SQLite
    /// while a reconciliation write is in flight.
    pub(super) fn remove_tx_metadata(&self, tx_id: &TransactionId) {
        self.tx_metadata.write().expect("tx metadata cache lock poisoned").remove(tx_id);
    }

    /// Advances the chain index after a signed or recovered block commits and evicts transactions
    /// from any block that was just confirmed.
    pub(super) fn record_signed_block(&self, header: BlockHeader, tx_ids: Vec<TransactionId>) {
        let confirmed_tx_ids = self
            .chain
            .write()
            .expect("chain index lock poisoned")
            .record_signed_block(header, tx_ids);
        if !confirmed_tx_ids.is_empty() {
            let mut cache = self.tx_metadata.write().expect("tx metadata cache lock poisoned");
            for tx_id in confirmed_tx_ids {
                cache.remove(&tx_id);
            }
        }
    }

    /// Refreshes the chain index from SQLite after direct test database mutations.
    #[cfg(test)]
    pub(super) async fn refresh_chain(&self, db: &ValidatorDbReader) -> Result<(), DatabaseError> {
        let window = self.chain.read().expect("chain index lock poisoned").window;
        if let Some(fresh) = load_chain_index(db, window).await? {
            *self.chain.write().expect("chain index lock poisoned") = fresh;
        }
        Ok(())
    }
}

/// Loads `ChainState` and the recent confirmed commitment window from one read snapshot.
async fn load_chain_index(
    db: &ValidatorDbReader,
    window: NonZeroU32,
) -> Result<Option<ChainIndex>, DatabaseError> {
    db.read("load_chain_index", move |tx| {
        let Some(state) = tx.select_chain_state()? else {
            return Ok(None);
        };
        let recent = tx.select_recent_block_headers(state.tip.block_num(), window.get())?;
        Ok(Some(ChainIndex::from_parts(state, &recent, window)))
    })
    .await
}

struct ChainIndex {
    tip: BlockHeader,
    pending: Option<BlockHeader>,
    pending_tx_ids: Vec<TransactionId>,
    confirmed_commitments: BTreeMap<BlockNumber, Word>,
    window: NonZeroU32,
}

impl ChainIndex {
    fn from_parts(state: ChainState, recent_confirmed: &[BlockHeader], window: NonZeroU32) -> Self {
        let confirmed_commitments = recent_confirmed
            .iter()
            .map(|header| (header.block_num(), header.commitment()))
            .collect();
        Self {
            tip: state.tip,
            pending: state.pending,
            pending_tx_ids: Vec::new(),
            confirmed_commitments,
            window,
        }
    }

    fn lookup_commitment(
        &self,
        block_num: BlockNumber,
        max_block_num: BlockNumber,
    ) -> CommitmentLookup {
        if block_num > max_block_num {
            return CommitmentLookup::AboveMax;
        }
        if let Some(pending) = &self.pending
            && block_num == pending.block_num()
        {
            return CommitmentLookup::Found(pending.commitment());
        }
        match self.confirmed_commitments.get(&block_num) {
            Some(commitment) => CommitmentLookup::Found(*commitment),
            None => CommitmentLookup::ColdMiss,
        }
    }

    fn confirm_header(&mut self, header: BlockHeader) {
        let height = header.block_num();
        let commitment = header.commitment();
        self.tip = header;
        self.confirmed_commitments.insert(height, commitment);
        let max_len = self.window.get() as usize;
        while self.confirmed_commitments.len() > max_len {
            self.confirmed_commitments.pop_first();
        }
    }

    fn record_signed_block(
        &mut self,
        header: BlockHeader,
        tx_ids: Vec<TransactionId>,
    ) -> Vec<TransactionId> {
        let mut confirmed_tx_ids = Vec::new();
        if let Some(pending) = &self.pending {
            match header.block_num().cmp(&pending.block_num()) {
                std::cmp::Ordering::Less => {
                    // Recovery filled a gap below an existing pending block: advance the confirmed
                    // tip while preserving the higher pending block and its transaction ids.
                    self.confirm_header(header);
                    return tx_ids;
                },
                std::cmp::Ordering::Equal => {
                    // Pending block replacement: swap the overlay in O(1).
                    self.pending = Some(header);
                    self.pending_tx_ids = tx_ids;
                    return confirmed_tx_ids;
                },
                std::cmp::Ordering::Greater => {
                    // Extending past the pending block confirms the previous pending block.
                    let confirmed = pending.clone();
                    self.confirm_header(confirmed);
                    confirmed_tx_ids = std::mem::take(&mut self.pending_tx_ids);
                },
            }
        }
        self.pending = Some(header);
        self.pending_tx_ids = tx_ids;
        confirmed_tx_ids
    }
}

/// Bounded two-generation FIFO map for validated transaction metadata variants.
///
/// Aged-out generations are returned so callers can drop them outside the write lock.
struct TxMetadataCache {
    current: HashMap<TransactionId, Arc<[ValidatedTransactionMetadata]>>,
    previous: HashMap<TransactionId, Arc<[ValidatedTransactionMetadata]>>,
    generation_capacity: usize,
}

impl TxMetadataCache {
    fn new(capacity: usize) -> Self {
        let generation_capacity = (capacity / 2).max(1);
        Self {
            current: HashMap::with_capacity(generation_capacity.min(1024)),
            previous: HashMap::new(),
            generation_capacity,
        }
    }

    fn insert(
        &mut self,
        tx_id: TransactionId,
        variants: Arc<[ValidatedTransactionMetadata]>,
    ) -> Option<HashMap<TransactionId, Arc<[ValidatedTransactionMetadata]>>> {
        let aged_out = if self.current.len() >= self.generation_capacity {
            let full = std::mem::replace(
                &mut self.current,
                HashMap::with_capacity(self.generation_capacity.min(1024)),
            );
            Some(std::mem::replace(&mut self.previous, full))
        } else {
            None
        };
        self.current.insert(tx_id, variants);
        aged_out
    }

    fn get(&self, tx_id: &TransactionId) -> Option<Arc<[ValidatedTransactionMetadata]>> {
        self.current.get(tx_id).or_else(|| self.previous.get(tx_id)).cloned()
    }

    fn remove(&mut self, tx_id: &TransactionId) {
        self.current.remove(tx_id);
        self.previous.remove(tx_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chain_index_handles_missing_intermediate_height_without_misattribution() {
        let h0 = BlockHeader::mock(0, None, None, &[]);
        let h2 = BlockHeader::mock(2, None, None, &[]);
        let h3 = BlockHeader::mock(3, None, None, &[]);
        let state = ChainState { tip: h3.clone(), pending: None };

        let index = ChainIndex::from_parts(
            state,
            &[h0.clone(), h2.clone(), h3.clone()],
            NonZeroU32::new(10).unwrap(),
        );
        assert_eq!(
            index.lookup_commitment(BlockNumber::GENESIS, BlockNumber::from(3)),
            CommitmentLookup::Found(h0.commitment()),
        );
        assert_eq!(
            index.lookup_commitment(BlockNumber::from(1), BlockNumber::from(3)),
            CommitmentLookup::ColdMiss,
        );
        assert_eq!(
            index.lookup_commitment(BlockNumber::from(2), BlockNumber::from(3)),
            CommitmentLookup::Found(h2.commitment()),
        );
        assert_eq!(
            index.lookup_commitment(BlockNumber::from(3), BlockNumber::from(3)),
            CommitmentLookup::Found(h3.commitment()),
        );
    }

    #[test]
    fn chain_index_window_rollover_reports_cold_miss_for_evicted_heights() {
        let h0 = BlockHeader::mock(0, None, None, &[]);
        let h1 = BlockHeader::mock(1, None, None, &[]);
        let h2 = BlockHeader::mock(2, None, None, &[]);
        let h3 = BlockHeader::mock(3, None, None, &[]);
        let mut index = ChainIndex::from_parts(
            ChainState { tip: h0.clone(), pending: None },
            std::slice::from_ref(&h0),
            NonZeroU32::new(2).unwrap(),
        );

        index.record_signed_block(h1.clone(), vec![]);
        index.record_signed_block(h2.clone(), vec![]);
        index.record_signed_block(h3.clone(), vec![]);

        // Window of size 2 now covers confirmed heights [1, 2], with pending = 3.
        assert_eq!(
            index.lookup_commitment(BlockNumber::GENESIS, BlockNumber::from(3)),
            CommitmentLookup::ColdMiss,
        );
        assert_eq!(
            index.lookup_commitment(BlockNumber::from(1), BlockNumber::from(3)),
            CommitmentLookup::Found(h1.commitment()),
        );
        assert_eq!(
            index.lookup_commitment(BlockNumber::from(2), BlockNumber::from(3)),
            CommitmentLookup::Found(h2.commitment()),
        );
        assert_eq!(
            index.lookup_commitment(BlockNumber::from(3), BlockNumber::from(3)),
            CommitmentLookup::Found(h3.commitment()),
        );
        assert_eq!(
            index.lookup_commitment(BlockNumber::from(3), BlockNumber::from(2)),
            CommitmentLookup::AboveMax,
        );
    }

    #[test]
    fn chain_index_preserves_higher_pending_when_filling_gap_below() {
        let h0 = BlockHeader::mock(0, None, None, &[]);
        let h1 = BlockHeader::mock(1, None, None, &[]);
        let h2 = BlockHeader::mock(2, None, None, &[]);
        let tx_pending = TransactionId::from_raw(Word::from([9_u32, 0, 0, 0]));
        let tx_gap = TransactionId::from_raw(Word::from([8_u32, 0, 0, 0]));

        let mut index = ChainIndex::from_parts(
            ChainState {
                tip: h0.clone(),
                pending: Some(h2.clone()),
            },
            std::slice::from_ref(&h0),
            NonZeroU32::new(10).unwrap(),
        );
        index.pending_tx_ids = vec![tx_pending];

        let confirmed = index.record_signed_block(h1.clone(), vec![tx_gap]);
        assert_eq!(confirmed, vec![tx_gap]);
        assert_eq!(index.tip, h1);
        assert_eq!(index.pending, Some(h2.clone()));
        assert_eq!(index.pending_tx_ids, vec![tx_pending]);
        assert_eq!(
            index.lookup_commitment(BlockNumber::from(1), BlockNumber::from(2)),
            CommitmentLookup::Found(h1.commitment()),
        );
        assert_eq!(
            index.lookup_commitment(BlockNumber::from(2), BlockNumber::from(2)),
            CommitmentLookup::Found(h2.commitment()),
        );
    }
}
