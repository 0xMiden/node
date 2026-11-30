use miden_node_db::DatabaseError;
use miden_node_proto::BlockProofRequest;
use miden_protocol::block::{BlockNumber, SignedBlock};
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
    /// Stores the validator's newly signed proposal, replacing an earlier proposal at the same
    /// height.
    pub(crate) fn upsert_signed_block(
        &self,
        block: &SignedBlock,
        config: Option<ProtocolConfig>,
        inputs: &BlockProofRequest,
    ) -> Result<(), DatabaseError> {
        self.remove_block(block.header().block_num())?;
        self.append_block(block, config, BlockSource::Signed(Some(inputs)))
    }

    /// Removes the block, its transaction links, and its configuration activation at this height.
    pub(super) fn remove_block(&self, height: BlockNumber) -> Result<(), DatabaseError> {
        if queries::delete_block(self.inner, height)? {
            self.inner.execute(include_str!("delete_protocol_config.sql"), &[&height])?;
        }
        Ok(())
    }

    /// Inserts a block at a vacant height with its transaction links and any local proving inputs.
    pub(super) fn append_block(
        &self,
        block: &SignedBlock,
        config: Option<ProtocolConfig>,
        source: BlockSource<'_>,
    ) -> Result<(), DatabaseError> {
        let header = block.header();
        let transactions = block.body().transactions().as_slice().iter().map(TransactionHeader::id);
        persist_block(self.inner, block, transactions, source)?;
        // Signing supplies a configuration only on activation. Legacy databases may have no
        // activation row for an inherited configuration.
        if config.is_some() || matches!(source, BlockSource::Recovered) {
            record_protocol_config_activation(self.inner, header, config)?;
        }
        prune_expired_proving_inputs(self.inner, self.proving_input_retention_blocks)
    }
}
