//! Confirmed procedures and the replaceable child used for transaction replay.

use std::sync::Arc;

use miden_node_code_registry::{CodeRegistry, CodeRegistryRestoreError};
use miden_node_db::DatabaseError;
use miden_node_tracing::warn;
use miden_protocol::block::{BlockHeader, BlockNumber};
use miden_protocol::{MastForest, Word};
use tokio::sync::{Mutex, watch};
use tonic::Status;

use super::StatusResultExt;
use crate::db::ValidatorDbWriter;

pub(super) struct ReplayCode {
    confirmed: watch::Sender<Arc<CodeRegistry>>,
    height: Mutex<BlockNumber>,
    pending: Mutex<Option<(Word, Arc<MastForest>)>>,
}

impl ReplayCode {
    pub(super) async fn restore(
        db: &ValidatorDbWriter,
        tip: &BlockHeader,
    ) -> Result<Self, CodeRegistryRestoreError<DatabaseError>> {
        // Replay gets its membership witnesses from the transaction inputs.
        let confirmed = CodeRegistry::restore_with_history(
            &db.code_checkpoint_path,
            &db.confirmed_blocks(tip.block_num()),
            tip,
            0,
        )
        .await?;
        Ok(Self {
            confirmed: watch::channel(confirmed).0,
            height: Mutex::new(tip.block_num()),
            pending: Mutex::new(None),
        })
    }

    pub(super) fn subscribe(&self) -> watch::Receiver<Arc<CodeRegistry>> {
        self.confirmed.subscribe()
    }

    /// A signed or recovered block is already durable. Replay retries a failed registry update on
    /// the next submission before exposing any code from that block.
    pub(super) async fn on_confirmation(&self, db: &ValidatorDbWriter, tip: &BlockHeader) {
        if let Err(err) = self.confirmed_at(db, tip).await {
            warn!(
                err,
                "Failed to advance the confirmed code registry",
                block.number = tip.block_num()
            );
        }
    }

    /// Serializes updates across submissions. Readers keep the previous registry until all
    /// confirmed patches have been applied and the tip root has been verified.
    pub(super) async fn confirmed_at(
        &self,
        db: &ValidatorDbWriter,
        tip: &BlockHeader,
    ) -> Result<Arc<CodeRegistry>, CodeRegistryRestoreError<DatabaseError>> {
        let mut height = self.height.lock().await;
        let mut registry = Arc::clone(&self.confirmed.borrow());
        if *height < tip.block_num() {
            if registry.root() != tip.code_tree_root() {
                registry = registry
                    .replay(&db.confirmed_blocks(tip.block_num()), height.as_u64() + 1, tip)
                    .await?;
                self.confirmed.send_replace(Arc::clone(&registry));
            }
            *height = tip.block_num();
        }
        Ok(registry)
    }

    /// A pending child can be replaced at the same height. Share its forest only between
    /// submissions bound to that exact block, without merging it into the confirmed registry.
    pub(super) async fn pending_at(
        &self,
        db: &ValidatorDbWriter,
        tip: &BlockHeader,
        reference: &BlockHeader,
    ) -> tonic::Result<Option<Arc<MastForest>>> {
        if reference.block_num() <= tip.block_num()
            || reference.code_tree_root() == tip.code_tree_root()
        {
            return Ok(None);
        }
        let mut pending = self.pending.lock().await;
        let commitment = reference.commitment();
        if let Some((cached, forest)) = pending.as_ref()
            && *cached == commitment
        {
            return Ok(Some(Arc::clone(forest)));
        }
        let block = db
            .load_block(reference.block_num())
            .await
            .or_internal("Failed to load pending code")?
            .filter(|block| block.header().commitment() == commitment)
            .ok_or_else(|| Status::unavailable("Pending reference block changed"))?;
        let forest = Arc::clone(block.body().code_patch().mast());
        *pending = Some((commitment, Arc::clone(&forest)));
        Ok(Some(forest))
    }

    #[cfg(test)]
    pub(super) fn seed_mock_genesis(&self, forest: &MastForest) {
        self.confirmed
            .send_replace(Arc::new(CodeRegistry::from_forest(forest.clone(), 0).unwrap()));
    }
}
