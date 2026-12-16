//! Read and write transactions for the validator database.

use std::num::NonZeroU32;
use std::ops::Deref;

use miden_node_db::DatabaseError;
use miden_node_db::sqlite::{ReadTx, WriteTx};
use miden_protocol::block::{BlockHeader, BlockNumber};

mod import_block;
mod pending_validator_quorum;
mod select_chain_state;
mod select_chain_tip;
mod select_chain_tip_height;
mod upsert_block;

/// Read queries against one database snapshot.
pub(crate) struct ReadTransaction<'tx> {
    inner: &'tx ReadTx<'tx>,
}

impl<'tx> ReadTransaction<'tx> {
    pub(super) fn new(inner: &'tx ReadTx<'tx>) -> Self {
        Self { inner }
    }

    /// Loads the code published at this height from the same snapshot as its header.
    pub(crate) fn select_code_patch(
        &self,
        block_num: BlockNumber,
    ) -> Result<Option<miden_protocol::block::BlockCodePatch>, DatabaseError> {
        Ok(super::queries::load_block(self.inner, block_num)?
            .map(|block| block.body().code_patch().clone()))
    }

    /// Loads the header stored at the given height from this snapshot.
    pub(crate) fn select_block_header(
        &self,
        block_num: BlockNumber,
    ) -> Result<Option<BlockHeader>, DatabaseError> {
        super::queries::load_block_header(self.inner, block_num)
    }
}

/// Read and write queries on the same SQLite writer connection.
pub(crate) struct WriteTransaction<'tx> {
    inner: &'tx WriteTx<'tx>,
    read: ReadTransaction<'tx>,
    proving_input_retention_blocks: NonZeroU32,
}

impl<'tx> WriteTransaction<'tx> {
    pub(super) fn new(
        inner: &'tx WriteTx<'tx>,
        proving_input_retention_blocks: NonZeroU32,
    ) -> Self {
        Self {
            inner,
            read: ReadTransaction::new(inner),
            proving_input_retention_blocks,
        }
    }
}

impl<'tx> Deref for WriteTransaction<'tx> {
    type Target = ReadTransaction<'tx>;

    fn deref(&self) -> &Self::Target {
        &self.read
    }
}
