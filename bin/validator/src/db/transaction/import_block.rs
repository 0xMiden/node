use anyhow::{Context, ensure};
use miden_protocol::block::SignedBlock;
use miden_protocol::protocol_config::ProtocolConfig;

use super::WriteTransaction;
use crate::db::{prune_expired_proving_inputs, queries, record_protocol_config_activation};

impl WriteTransaction<'_> {
    /// Installs a full node's block after verification against the local reconciliation anchor.
    pub(crate) fn import_block(
        &self,
        block: &SignedBlock,
        config: Option<ProtocolConfig>,
    ) -> anyhow::Result<()> {
        let chain = self.select_chain_state()?.context("validator has no genesis block")?;
        let header = block.header();
        let height = header.block_num();
        let parent = match &chain.pending {
            Some(pending) if height > pending.block_num() => pending,
            _ => &chain.tip,
        };
        block.validate(Some(parent))?;

        let config = if config.is_none()
            && header.protocol_config_commitment() != parent.protocol_config_commitment()
        {
            queries::load_protocol_config(self.inner, header.protocol_config_commitment())?
        } else {
            config
        };
        if chain.pending.as_ref() == Some(header) {
            let stored =
                queries::load_block(self.inner, height)?.context("missing pending block")?;
            ensure!(block.body() == stored.body(), "backup body differs from stored block");
            self.inner.execute(
                "UPDATE blocks SET block_data = ?1 WHERE block_num = ?2",
                &[block, &height],
            )?;
        } else {
            if queries::delete_block(self.inner, height)? {
                self.inner
                    .execute("DELETE FROM protocol_configs WHERE block_number = ?1", &[&height])?;
            }
            queries::insert_block(self.inner, block, None)?;
            for (index, transaction) in block.body().transactions().as_slice().iter().enumerate() {
                let index = u32::try_from(index)?;
                self.inner.execute(
                    "INSERT INTO block_transactions (block_num, block_tx_index, transaction_id)
                     VALUES (?1, ?2, ?3)",
                    &[&height, &index, &transaction.id()],
                )?;
            }
        }
        record_protocol_config_activation(self.inner, header, config)?;
        // Accepting a child confirms its parent's quorum transition. Any registration made against
        // the previous quorum expires at that point.
        if parent.validator_config().quorum() != chain.tip.validator_config().quorum() {
            self.delete_pending_validator_quorum()?;
        }
        prune_expired_proving_inputs(self.inner, self.proving_input_retention_blocks)?;
        Ok(())
    }
}
