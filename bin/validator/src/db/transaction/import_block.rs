use anyhow::Context;
use miden_protocol::block::SignedBlock;
use miden_protocol::protocol_config::ProtocolConfig;

use super::WriteTransaction;
use crate::db::{BlockSource, queries};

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
        self.upsert_block(block, config, BlockSource::Recovered)?;
        // Accepting a child confirms its parent's quorum transition. Any registration made against
        // the previous quorum expires at that point.
        if parent.validator_config().quorum() != chain.tip.validator_config().quorum() {
            self.delete_pending_validator_quorum()?;
        }
        Ok(())
    }
}
