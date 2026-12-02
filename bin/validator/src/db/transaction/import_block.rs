use anyhow::{Context, ensure};
use miden_protocol::Word;
use miden_protocol::block::SignedBlock;
use miden_protocol::protocol_config::ProtocolConfig;

use super::WriteTransaction;
use crate::db::{BlockSource, queries, record_protocol_config_activation};

impl WriteTransaction<'_> {
    /// Installs a full node's block after verification against the local reconciliation anchor.
    pub(crate) fn import_block(
        &self,
        expected_parent: Word,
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
        ensure!(
            height.parent() == Some(parent.block_num())
                && expected_parent == parent.commitment()
                && header.prev_block_commitment() == expected_parent,
            "verified parent does not match the stored parent for block {height}"
        );

        let config = if config.is_none()
            && header.protocol_config_commitment() != parent.protocol_config_commitment()
        {
            queries::load_protocol_config(self.inner, header.protocol_config_commitment())?
        } else {
            config
        };
        if chain.pending.as_ref() == Some(header) {
            // The first streamed block can replay the local pending block with a full quorum.
            // Updating only its signatures preserves local inputs and transaction positions.
            let stored =
                queries::load_block(self.inner, height)?.context("missing pending block")?;
            ensure!(stored.body() == block.body(), "backup body differs from stored block");
            self.inner.execute(
                "UPDATE blocks SET block_data = ?1 WHERE block_num = ?2",
                &[block, &height],
            )?;
            return Ok(record_protocol_config_activation(self.inner, header, config)?);
        }
        if chain.pending.as_ref().is_some_and(|pending| pending.block_num() == height) {
            self.remove_block(height)?;
        }
        self.append_block(block, config, BlockSource::Recovered)?;
        // Accepting a child confirms its parent's quorum transition. Any registration made against
        // the previous quorum expires at that point.
        if parent.validator_config().quorum() != chain.tip.validator_config().quorum() {
            self.delete_pending_validator_quorum()?;
        }
        Ok(())
    }
}
