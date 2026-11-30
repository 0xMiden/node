use miden_node_db::DatabaseError;
use miden_protocol::block::SignedBlock;
use miden_protocol::protocol_config::ProtocolConfig;
use miden_protocol::transaction::TransactionHeader;

use super::WriteTransaction;
use crate::db::{
    BlockSource,
    persist_block,
    prune_expired_proving_inputs,
    queries,
    record_protocol_config_activation,
};

impl WriteTransaction<'_> {
    /// Stores a signed or recovered block together with its activation, transaction links, and inputs.
    ///
    /// Importing the same block refreshes its signatures in place so its local proving inputs
    /// survive. Replacing a sibling deletes the old row and its transaction links together.
    pub(crate) fn upsert_block(
        &self,
        block: &SignedBlock,
        config: Option<ProtocolConfig>,
        source: BlockSource<'_>,
    ) -> Result<(), DatabaseError> {
        let header = block.header();
        let height = header.block_num();
        if matches!(source, BlockSource::Recovered)
            && let Some(stored) = queries::load_block(self.inner, height)?
            && stored.header() == header
        {
            if stored.body() != block.body() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "backup body differs from stored block",
                )
                .into());
            }
            self.inner.execute(
                "UPDATE blocks SET block_data = ?1 WHERE block_num = ?2",
                &[block, &height],
            )?;
        } else {
            if queries::delete_block(self.inner, height)? {
                self.inner.execute(include_str!("delete_protocol_config.sql"), &[&height])?;
            }
            let transactions =
                block.body().transactions().as_slice().iter().map(TransactionHeader::id);
            persist_block(self.inner, block, transactions, source)?;
        }
        // Signing supplies a configuration only on activation. Legacy databases may have no
        // activation row for an inherited configuration.
        if config.is_some() || matches!(source, BlockSource::Recovered) {
            record_protocol_config_activation(self.inner, header, config)?;
        }
        prune_expired_proving_inputs(self.inner, self.proving_input_retention_blocks)
    }
}
