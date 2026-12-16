use std::sync::Arc;

use miden_node_code_registry::CodeRegistry;
use miden_protocol::block::{BlockHeader, SignedBlock};
use miden_protocol::crypto::merkle::mmr::PartialMmr;
use miden_protocol::protocol_config::ProtocolConfig;
use miden_protocol::transaction::PartialBlockchain;

// CHAIN STATE
// ================================================================================================

/// Contains information about the chain that is relevant to the
/// [`NetworkTransactionBuilder`](crate::NetworkTransactionBuilder).
///
///
/// The chain MMR stored here contains:
/// - The MMR peaks.
/// - Block headers and authentication paths for the last
///   [`NtxBuilderConfig::max_block_count`](crate::NtxBuilderConfig::max_block_count) blocks.
///
/// Authentication paths for older blocks are pruned because the NTX builder executes all notes as
/// "unauthenticated" (see [`InputNotes::from_unauthenticated_notes`]) and therefore does not need
/// to prove that input notes were created in specific past blocks.
#[derive(Debug, Clone)]
pub struct ChainState {
    /// The current tip of the chain.
    pub chain_tip_header: BlockHeader,
    /// A partial representation of the chain MMR.
    ///
    /// Contains block headers and authentication paths for the last
    /// [`NtxBuilderConfig::max_block_count`](crate::NtxBuilderConfig::max_block_count) blocks
    /// only, since all notes are executed as unauthenticated.
    pub chain_mmr: Arc<PartialBlockchain>,
    /// The active protocol configuration for the chain tip.
    pub protocol_config: Arc<ProtocolConfig>,
    /// The executable code and witness history at the chain tip.
    pub(crate) code_registry: Arc<CodeRegistry>,
}

impl ChainState {
    /// Constructs a new instance of [`ChainState`].
    pub(crate) fn new(
        chain_tip_header: BlockHeader,
        chain_mmr: PartialMmr,
        protocol_config: ProtocolConfig,
        code_registry: Arc<CodeRegistry>,
    ) -> Self {
        debug_assert_eq!(
            chain_tip_header.protocol_config_commitment(),
            protocol_config.to_commitment()
        );
        let chain_mmr = PartialBlockchain::new(chain_mmr, [])
            .expect("partial blockchain should build from partial mmr");
        Self {
            chain_tip_header,
            chain_mmr: Arc::new(chain_mmr),
            protocol_config: Arc::new(protocol_config),
            code_registry,
        }
    }

    /// Returns a clone of the current partial chain MMR.
    pub(crate) fn current_mmr(&self) -> PartialMmr {
        self.chain_mmr.mmr().clone()
    }

    /// Verifies the block against the current tip, then builds the next snapshot.
    ///
    /// The subscription starts after the persisted tip and resumes after its last received block.
    /// Each block must be the direct child of the current tip. Repeated or older blocks are
    /// rejected so the caller cannot apply their effects again.
    pub(crate) fn next_chain_tip(
        &self,
        block: &SignedBlock,
        protocol_config: Option<ProtocolConfig>,
        max_block_count: usize,
    ) -> anyhow::Result<Self> {
        block.validate(Some(&self.chain_tip_header))?;
        self.next_tip_from_header(block.header().clone(), protocol_config, max_block_count)
    }

    /// Builds the next chain snapshot and prunes old blocks from its MMR.
    ///
    /// This skips the block validation of [`ChainState::next_chain_tip`], so a caller that holds a
    /// [`SignedBlock`] must use that method instead.
    pub(crate) fn next_tip_from_header(
        &self,
        tip: BlockHeader,
        protocol_config: Option<ProtocolConfig>,
        max_block_count: usize,
    ) -> anyhow::Result<Self> {
        let next_config = if let Some(config) = protocol_config {
            anyhow::ensure!(
                config.to_commitment() == tip.protocol_config_commitment(),
                "block protocol config commitment does not match its header"
            );
            Arc::new(config)
        } else {
            anyhow::ensure!(
                self.protocol_config.to_commitment() == tip.protocol_config_commitment(),
                "committed block omitted a changed protocol config"
            );
            Arc::clone(&self.protocol_config)
        };

        let mut next = self.clone();
        next.protocol_config = next_config;

        // Update MMR which lags by one block.
        let mmr_tip = next.chain_tip_header.clone();
        Arc::make_mut(&mut next.chain_mmr).add_block(&mmr_tip, true);

        // Set the new tip.
        next.chain_tip_header = tip;

        // Keep MMR pruned.
        let pruned_block_height =
            (next.chain_mmr.chain_length().as_usize().saturating_sub(max_block_count)) as u32;
        Arc::make_mut(&mut next.chain_mmr).prune_to(..pruned_block_height.into());

        Ok(next)
    }
}

#[cfg(test)]
mod protocol_config_tests {
    use std::sync::Arc;

    use miden_node_utils::fee::test_protocol_config;
    use miden_protocol::block::{BlockHeader, BlockNumber};
    use miden_protocol::crypto::merkle::mmr::PartialMmr;
    use miden_protocol::protocol_config::ProtocolConfig;

    use super::ChainState;
    use crate::test_utils::mock_block_header;

    fn other_protocol_config() -> ProtocolConfig {
        use miden_protocol::asset::AssetId;
        use miden_protocol::testing::account_id::ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET_1;

        ProtocolConfig::current(AssetId::new_fungible(
            ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET_1.try_into().unwrap(),
        ))
        .unwrap()
    }

    fn header_for_config(block_num: BlockNumber, config: &ProtocolConfig) -> BlockHeader {
        let header = mock_block_header(block_num);
        BlockHeader::new(
            header.prev_block_commitment(),
            header.block_num(),
            header.chain_commitment(),
            header.account_root(),
            header.nullifier_root(),
            header.code_tree_root(),
            header.note_root(),
            header.transactions_commitment(),
            header.validator_config().clone(),
            header.fee_parameters().clone(),
            config.to_commitment(),
            header.next_protocol_config().cloned(),
            header.timestamp(),
        )
    }

    /// A transition creates a new snapshot and does not change an inflight old snapshot.
    #[test]
    fn next_tip_keeps_old_snapshot_immutable() {
        let config = test_protocol_config();
        let next_config = other_protocol_config();
        let old = ChainState::new(
            mock_block_header(0_u32.into()),
            PartialMmr::default(),
            config.clone(),
            Arc::default(),
        );

        let next = old
            .next_tip_from_header(
                header_for_config(1_u32.into(), &next_config),
                Some(next_config.clone()),
                4,
            )
            .expect("a matching changed config must create the next snapshot");

        assert_eq!(old.chain_tip_header.block_num(), 0_u32.into());
        assert_eq!(old.protocol_config.as_ref(), &config);
        assert_eq!(next.chain_tip_header.block_num(), 1_u32.into());
        assert_eq!(next.protocol_config.as_ref(), &next_config);
    }

    /// A missing changed configuration must not produce a next snapshot.
    #[test]
    fn next_tip_rejects_omitted_config_transition() {
        let config = test_protocol_config();
        let next_config = other_protocol_config();
        let old = ChainState::new(
            mock_block_header(0_u32.into()),
            PartialMmr::default(),
            config,
            Arc::default(),
        );
        let changed = header_for_config(1_u32.into(), &next_config);

        assert!(old.next_tip_from_header(changed, None, 4).is_err());
        assert_eq!(old.chain_tip_header.block_num(), 0_u32.into());
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use miden_node_store::GenesisState;
    use miden_node_utils::fee::{test_fee_params, test_protocol_config};
    use miden_protocol::block::code_tree::PartialCodeTree;
    use miden_protocol::block::{BlockInputs, BlockSignatures, ProposedBlock, ValidatorConfig};
    use miden_protocol::crypto::dsa::ecdsa_k256_keccak::SigningKey;

    use super::*;

    #[test]
    fn rejected_blocks_do_not_advance_chain_state() {
        let signer = SigningKey::new();
        let attacker = SigningKey::new();
        let genesis = GenesisState::new(
            vec![],
            test_fee_params(),
            0,
            ValidatorConfig::new(vec![signer.public_key()], 1).unwrap(),
            test_protocol_config(),
        )
        .into_block_with_empty_registry()
        .unwrap();
        let parent = genesis.inner().header();
        let mut chain = ChainState::new(
            parent.clone(),
            PartialMmr::default(),
            test_protocol_config(),
            Arc::default(),
        );
        let initial_mmr = chain.current_mmr();
        let inputs = BlockInputs::new(
            parent.clone(),
            PartialBlockchain::default(),
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new(),
            PartialCodeTree::default(),
        );
        let (header, body) = ProposedBlock::new_at(inputs, vec![], parent.timestamp() + 1)
            .unwrap()
            .with_next_validator_config(
                ValidatorConfig::new(vec![attacker.public_key()], 1).unwrap(),
            )
            .into_header_and_body()
            .unwrap();

        for signatures in [
            BlockSignatures::new(vec![]).unwrap(),
            BlockSignatures::sign(std::slice::from_ref(&attacker), header.commitment()),
            BlockSignatures::sign(std::slice::from_ref(&signer), parent.commitment()),
        ] {
            let invalid = SignedBlock::new_unchecked(header.clone(), body.clone(), signatures);
            assert!(chain.next_chain_tip(&invalid, None, 4).is_err());
            assert_eq!(&chain.chain_tip_header, parent);
            assert_eq!(chain.current_mmr(), initial_mmr);
        }

        let signatures = BlockSignatures::sign(std::slice::from_ref(&signer), header.commitment());
        let valid = SignedBlock::new_unchecked(header, body, signatures);
        let next = chain.next_chain_tip(&valid, None, 4).unwrap();
        assert_eq!(&chain.chain_tip_header, parent, "building a snapshot does not advance the tip");

        chain = next;
        assert_eq!(&chain.chain_tip_header, valid.header());
        let advanced_mmr = chain.current_mmr();
        assert_ne!(advanced_mmr, initial_mmr);

        assert!(chain.next_chain_tip(&valid, None, 4).is_err(), "a replayed block is rejected");
        assert_eq!(&chain.chain_tip_header, valid.header());
        assert_eq!(chain.current_mmr(), advanced_mmr);
    }
}
