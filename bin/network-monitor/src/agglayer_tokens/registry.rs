//! Faucet registry of the Agglayer bridge account on Miden.
//!
//! The bridge registers one faucet per bridged token. Its `faucet_registry_map` marks each
//! registered faucet, and its `faucet_metadata_map` holds the faucet's origin token address, origin
//! network and scale. Deregistering a faucet clears its entries in both maps.
//!
//! An account request returns a limited number of entries of each storage map, so the monitor keeps
//! a copy of both maps built from the storage map updates of the bridge account. The first read
//! syncs the updates from genesis, and each later read syncs only the blocks added since. The roots
//! of the copy are checked against the verified bridge account, so the number of registered tokens
//! is not limited and a copy that differs from the account is never decoded.

use std::collections::BTreeMap;

use alloy_primitives::Address;
use anyhow::{Context, Result};
use miden_agglayer::AggLayerBridge;
use miden_node_proto::DecodeMessageExt;
use miden_node_proto::clients::RpcClient;
use miden_node_proto::generated::miden::node::v1::get_account_request::AccountDetailRequest;
use miden_node_proto::generated::miden::node::v1::{
    BlockRange,
    GetAccountRequest,
    StorageMapUpdate,
    SyncAccountStorageMapsRequest,
};
use miden_protocol::account::{
    AccountId,
    StorageMap,
    StorageMapKey,
    StorageSlotHeader,
    StorageSlotName,
    StorageSlotType,
};
use miden_protocol::block::BlockNumber;
use miden_protocol::block::account_tree::AccountIdKey;
use miden_protocol::{Felt, Word};

/// Agglayer network ID of L1.
const L1_NETWORK_ID: u32 = 0;

/// Sub-key of the `faucet_metadata_map` entry that holds the first four limbs of the origin token
/// address.
const ADDRESS_LO_SUB_KEY: u8 = 0;

/// Sub-key of the `faucet_metadata_map` entry that holds the last limb of the origin token address,
/// the origin network and the scale.
const ADDRESS_HI_SUB_KEY: u8 = 1;

/// The bridge's registered faucets at a block.
pub(super) struct BridgeRegistry {
    pub network_id: u32,
    pub block_num: BlockNumber,
    /// Registered faucets, ordered by faucet ID.
    pub tokens: Vec<RegisteredToken>,
}

/// A faucet registered in the bridge and the token it represents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct RegisteredToken {
    pub faucet_id: AccountId,
    /// Whether the token is native to Miden. The bridge locks native tokens in its own vault
    /// instead of burning and minting them through the faucet.
    pub is_native: bool,
    /// Agglayer network ID of the network the token comes from.
    pub origin_network: u32,
    /// Address of the token on its origin network.
    pub origin_token_address: Address,
    /// Number of decimals the origin token has beyond those of the faucet.
    pub scale: u8,
}

impl RegisteredToken {
    /// Whether the token originates on L1.
    pub fn comes_from_l1(&self) -> bool {
        !self.is_native && self.origin_network == L1_NETWORK_ID
    }
}

/// Copy of the bridge's faucet registry and metadata maps, kept in step with the chain.
#[derive(Default)]
pub(super) struct RegistryMaps {
    /// Last block whose updates the copy includes, or `None` before the first sync.
    synced_to: Option<BlockNumber>,
    registry: BTreeMap<StorageMapKey, Word>,
    metadata: BTreeMap<StorageMapKey, Word>,
}

impl RegistryMaps {
    /// Syncs the copy to the chain tip and returns the registered faucets of the bridge account.
    ///
    /// The copy can differ from the account, for example when the node serves an older chain tip
    /// than a previous read or after a network reset. A copy that differs is rebuilt from genesis
    /// once before the read fails.
    pub async fn read(
        &mut self,
        rpc: &mut RpcClient,
        bridge_id: AccountId,
    ) -> Result<BridgeRegistry> {
        let roots = read_roots(rpc, bridge_id).await?;
        self.sync(rpc, bridge_id, roots.block_num).await?;
        if !self.matches(&roots)? {
            *self = Self::default();
            self.sync(rpc, bridge_id, roots.block_num).await?;
            anyhow::ensure!(
                self.matches(&roots)?,
                "the faucet registry synced from the node differs from the bridge account at block \
                 {}",
                roots.block_num
            );
        }
        Ok(BridgeRegistry {
            network_id: roots.network_id,
            block_num: roots.block_num,
            tokens: self.tokens()?,
        })
    }

    /// Decodes the registered faucets from the copy.
    fn tokens(&self) -> Result<Vec<RegisteredToken>> {
        decode(
            self.registry.iter().map(|(key, value)| (*key, *value)),
            self.metadata.iter().map(|(key, value)| (*key, *value)),
        )
    }

    /// Applies the storage map updates of the bridge account from the block after the last synced
    /// one up to `block`.
    ///
    /// The node splits the updates into pages of whole blocks, so the copy stays consistent with
    /// `synced_to` when a later page fails.
    async fn sync(
        &mut self,
        rpc: &mut RpcClient,
        bridge_id: AccountId,
        block: BlockNumber,
    ) -> Result<()> {
        let mut from = self.synced_to.map_or(BlockNumber::GENESIS, BlockNumber::child);
        while from <= block {
            let page = rpc
                .sync_account_storage_maps(SyncAccountStorageMapsRequest {
                    block_range: Some(BlockRange {
                        block_from: from.as_u32(),
                        block_to: block.as_u32(),
                    }),
                    account_id: Some(bridge_id.into()),
                })
                .await
                .context("failed to sync the bridge storage maps")?
                .into_inner();
            let last_block = BlockNumber::from(
                page.pagination_info
                    .context("the node returned no pagination info for the bridge storage maps")?
                    .block_num,
            );
            anyhow::ensure!(
                (from..=block).contains(&last_block),
                "the node synced the bridge storage maps to block {last_block}, outside blocks \
                 {from} to {block}"
            );
            self.apply(page.updates)?;
            self.synced_to = Some(last_block);
            from = last_block.child();
        }
        Ok(())
    }

    /// Applies storage map updates of the bridge account in block order, so the latest value of
    /// each key is kept. Updates of other maps are ignored.
    fn apply(&mut self, mut updates: Vec<StorageMapUpdate>) -> Result<()> {
        let registry_slot = AggLayerBridge::faucet_registry_map_slot_name().to_string();
        let metadata_slot = AggLayerBridge::faucet_metadata_map_slot_name().to_string();
        updates.sort_by_key(|update| update.block_num);
        for update in updates {
            let map = if update.slot_name == registry_slot {
                &mut self.registry
            } else if update.slot_name == metadata_slot {
                &mut self.metadata
            } else {
                continue;
            };
            let key = update.key.context("the node returned a storage map update without a key")?;
            let value =
                update.value.context("the node returned a storage map update without a value")?;
            let key = StorageMapKey::new(
                Word::try_from(key).context("the node returned an invalid storage map key")?,
            );
            let value =
                Word::try_from(value).context("the node returned an invalid storage map value")?;
            if value == StorageMap::EMPTY_VALUE {
                map.remove(&key);
            } else {
                map.insert(key, value);
            }
        }
        Ok(())
    }

    /// Returns whether the roots of the copy are the roots of the bridge account's maps.
    fn matches(&self, roots: &RegistryRoots) -> Result<bool> {
        Ok(map_root(&self.registry)? == roots.registry
            && map_root(&self.metadata)? == roots.metadata)
    }
}

/// Roots of the bridge's registry and metadata maps at a block.
struct RegistryRoots {
    network_id: u32,
    block_num: BlockNumber,
    registry: Word,
    metadata: Word,
}

/// Reads the roots of the bridge's registry and metadata maps from the verified bridge account at
/// the chain tip.
async fn read_roots(rpc: &mut RpcClient, bridge_id: AccountId) -> Result<RegistryRoots> {
    let response = rpc
        .get_account(GetAccountRequest {
            account_id: Some(bridge_id.into()),
            block_num: None,
            details: Some(AccountDetailRequest {
                code_commitment: None,
                vault_request: None,
                storage_request: None,
            }),
        })
        .await
        .context("failed to get the bridge account")?
        .into_inner()
        .decode_and_verify()
        .context("the node returned an invalid bridge account")?;
    anyhow::ensure!(
        response.witness.id() == bridge_id,
        "the node returned a different bridge account"
    );
    let details = response
        .details
        .context("the node returned no bridge account details; is it a public account?")?;
    let slot_value = |slot: &StorageSlotName, kind: StorageSlotType| {
        details
            .storage_details
            .header
            .slots()
            .find(|header| header.name() == slot && header.slot_type() == kind)
            .map(StorageSlotHeader::value)
            .with_context(|| format!("the account has no `{slot}` slot of the expected type; is it an Agglayer bridge?"))
    };
    Ok(RegistryRoots {
        block_num: response.block_num,
        network_id: felt_to_u32(
            slot_value(AggLayerBridge::network_id_slot_name(), StorageSlotType::Value)?[0],
        )?,
        registry: slot_value(
            AggLayerBridge::faucet_registry_map_slot_name(),
            StorageSlotType::Map,
        )?,
        metadata: slot_value(
            AggLayerBridge::faucet_metadata_map_slot_name(),
            StorageSlotType::Map,
        )?,
    })
}

fn map_root(map: &BTreeMap<StorageMapKey, Word>) -> Result<Word> {
    let map = StorageMap::with_entries(map.iter().map(|(key, value)| (*key, *value)))
        .context("the faucet registry copy is not a valid storage map")?;
    Ok(map.root())
}

/// Decodes the registered faucets from the entries of the bridge's registry and metadata maps.
fn decode(
    registry: impl IntoIterator<Item = (StorageMapKey, Word)>,
    metadata: impl IntoIterator<Item = (StorageMapKey, Word)>,
) -> Result<Vec<RegisteredToken>> {
    let metadata: BTreeMap<Word, Word> =
        metadata.into_iter().map(|(key, value)| (key.as_word(), value)).collect();

    let mut tokens = Vec::new();
    for (key, value) in registry {
        // A registered faucet has the value `[1, is_native, 0, 0]`.
        if value[0] != Felt::ONE {
            continue;
        }
        let faucet_id = AccountIdKey::try_from_word(key.as_word())
            .context("the faucet registry has an invalid faucet ID")?;
        // Storage maps keep no entry for an empty value, such as the address limbs of ETH.
        let metadata = |sub_key| {
            metadata
                .get(&metadata_key(faucet_id, sub_key))
                .copied()
                .unwrap_or_else(Word::empty)
        };
        let address_lo = metadata(ADDRESS_LO_SUB_KEY);
        let address_hi = metadata(ADDRESS_HI_SUB_KEY);

        let limbs = [address_lo[0], address_lo[1], address_lo[2], address_lo[3], address_hi[0]];
        let origin_token_address = decode_address(limbs).with_context(|| {
            format!("faucet {} has an invalid origin token address", faucet_id.to_hex())
        })?;
        let origin_network = felt_to_u32(address_hi[1]).with_context(|| {
            format!("faucet {} has an invalid origin network", faucet_id.to_hex())
        })?;
        let scale = u8::try_from(address_hi[2].as_canonical_u64())
            .with_context(|| format!("faucet {} has an invalid scale", faucet_id.to_hex()))?;

        tokens.push(RegisteredToken {
            faucet_id,
            is_native: value[1] != Felt::ZERO,
            origin_network,
            origin_token_address,
            scale,
        });
    }
    tokens.sort_by_key(|token| token.faucet_id);
    Ok(tokens)
}

/// Returns the `faucet_metadata_map` key of a faucet's metadata entry.
fn metadata_key(faucet_id: AccountId, sub_key: u8) -> Word {
    [
        Felt::from(sub_key),
        Felt::ZERO,
        faucet_id.suffix(),
        faucet_id.prefix().as_felt(),
    ]
    .into()
}

/// Decodes an Ethereum address from its five limbs.
///
/// The limbs hold the address bytes in order, four bytes each, and each limb reads its bytes as a
/// little-endian `u32`.
fn decode_address(limbs: [Felt; 5]) -> Result<Address> {
    let mut bytes = [0u8; 20];
    for (chunk, limb) in bytes.as_chunks_mut::<4>().0.iter_mut().zip(limbs) {
        *chunk = felt_to_u32(limb)?.to_le_bytes();
    }
    Ok(Address::from(bytes))
}

fn felt_to_u32(felt: Felt) -> Result<u32> {
    let value = felt.as_canonical_u64();
    u32::try_from(value).with_context(|| format!("{value} does not fit in a u32"))
}

// TESTS
// ================================================================================================

#[cfg(test)]
mod tests {
    use alloy_primitives::address;
    use miden_agglayer::testing::{
        bridge_admin_account_id,
        create_existing_bridge_account_with_roles,
    };
    use miden_agglayer::{
        ConfigAggBridgeNote,
        ConversionMetadata,
        DeregisterAggFaucetNote,
        MetadataHash,
    };
    use miden_protocol::account::auth::AuthScheme;
    use miden_protocol::account::{Account, StorageMapPatchEntries, StorageSlotContent};
    use miden_protocol::note::Note;
    use miden_protocol::testing::account_id::{
        ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET,
        ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET_1,
        ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET_2,
        ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET_3,
    };
    use miden_protocol::transaction::RawOutputNote;
    use miden_standards::interop::eth::EthAddress;
    use miden_testing::{Auth, MockChain};

    use super::*;

    const MIDEN_NETWORK_ID: u32 = 77;
    const USDC: Address = address!("0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48");

    fn faucet(id: u128) -> AccountId {
        AccountId::try_from(id).unwrap()
    }

    fn registration(token: &RegisteredToken) -> ConversionMetadata {
        ConversionMetadata {
            faucet_account_id: token.faucet_id,
            origin_token_address: EthAddress::from(token.origin_token_address.into_array()),
            scale: token.scale,
            origin_network: token.origin_network,
            is_native: token.is_native,
            metadata_hash: MetadataHash::from_token_info("Token", "TKN", 6),
        }
    }

    fn map_entries(account: &Account, slot: &StorageSlotName) -> Vec<(StorageMapKey, Word)> {
        let slot = account.storage().slots().iter().find(|s| s.name() == slot).unwrap();
        let StorageSlotContent::Map(map) = slot.content() else {
            panic!("{} is not a map slot", slot.name());
        };
        map.entries().map(|(key, value)| (*key, *value)).collect()
    }

    fn map_update(
        block: BlockNumber,
        slot: &StorageSlotName,
        key: StorageMapKey,
        value: Word,
    ) -> StorageMapUpdate {
        StorageMapUpdate {
            block_num: block.as_u32(),
            slot_name: slot.to_string(),
            key: Some(key.as_word().into()),
            value: Some(value.into()),
        }
    }

    fn roots(account: &Account) -> RegistryRoots {
        let root = |slot: &StorageSlotName| {
            let entries = map_entries(account, slot);
            StorageMap::with_entries(entries).unwrap().root()
        };
        RegistryRoots {
            network_id: MIDEN_NETWORK_ID,
            block_num: BlockNumber::GENESIS,
            registry: root(AggLayerBridge::faucet_registry_map_slot_name()),
            metadata: root(AggLayerBridge::faucet_metadata_map_slot_name()),
        }
    }

    /// A bridge in which four faucets were registered and one of them was deregistered afterwards.
    struct Scenario {
        bridge: Account,
        /// Storage map updates of every map of the bridge, as the node returns them: the bridge's
        /// initial maps at genesis and the changes of each transaction in the next blocks.
        updates: Vec<StorageMapUpdate>,
        /// Block of the deregistration.
        deregistration_block: BlockNumber,
        /// Faucets that remain registered, ordered by faucet ID.
        registered: Vec<RegisteredToken>,
    }

    async fn scenario() -> anyhow::Result<Scenario> {
        let usdc = RegisteredToken {
            faucet_id: faucet(ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET),
            is_native: false,
            origin_network: L1_NETWORK_ID,
            origin_token_address: USDC,
            scale: 0,
        };
        // ETH has the zero address, so the bridge stores no entry for its first address limbs.
        let eth = RegisteredToken {
            faucet_id: faucet(ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET_3),
            is_native: false,
            origin_network: L1_NETWORK_ID,
            origin_token_address: Address::ZERO,
            scale: 10,
        };
        let native = RegisteredToken {
            faucet_id: faucet(ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET_1),
            is_native: true,
            origin_network: MIDEN_NETWORK_ID,
            origin_token_address: address!("0x00000000000000000000000000000000000000ff"),
            scale: 10,
        };
        let deregistered = RegisteredToken {
            faucet_id: faucet(ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET_2),
            is_native: false,
            origin_network: 3,
            origin_token_address: address!("0x00000000000000000000000000000000000000aa"),
            scale: 12,
        };

        let mut builder = MockChain::builder();
        let manager = builder
            .add_existing_wallet(Auth::BasicAuth { auth_scheme: AuthScheme::Falcon512Eidos })?;
        let mut bridge = create_existing_bridge_account_with_roles(
            Word::from([7u32; 4]),
            bridge_admin_account_id(),
            manager.id(),
            manager.id(),
            manager.id(),
            manager.id(),
            manager.id(),
            MIDEN_NETWORK_ID,
        );
        builder.add_account(bridge.clone())?;
        let mut notes: Vec<Note> = Vec::new();
        for token in [&usdc, &eth, &native, &deregistered] {
            notes.push(ConfigAggBridgeNote::create(
                registration(token),
                manager.id(),
                bridge.id(),
                builder.rng_mut(),
            )?);
        }
        notes.push(DeregisterAggFaucetNote::create(
            deregistered.faucet_id,
            manager.id(),
            bridge.id(),
            builder.rng_mut(),
        )?);
        for note in &notes {
            builder.add_output_note(RawOutputNote::Full(note.clone()));
        }
        let mut chain = builder.build()?;

        let mut updates = Vec::new();
        for slot in bridge.storage().slots() {
            if let StorageSlotContent::Map(map) = slot.content() {
                for (key, value) in map.entries() {
                    updates.push(map_update(BlockNumber::GENESIS, slot.name(), *key, *value));
                }
            }
        }
        let mut block = BlockNumber::GENESIS;
        for note in &notes {
            let executed = chain
                .build_transaction(bridge.id())
                .authenticated_input_note(note.id())
                .build()?
                .execute()
                .await?;
            block = block.child();
            for (slot, patch) in executed.account_patch().storage().maps() {
                for (key, value) in
                    patch.entries().into_iter().flat_map(StorageMapPatchEntries::as_map)
                {
                    updates.push(map_update(block, slot, *key, *value));
                }
            }
            bridge.apply_patch(executed.account_patch())?;
            chain.add_pending_executed_transaction(&executed)?;
            chain.prove_next_block()?;
        }

        let mut registered = vec![usdc, eth, native];
        registered.sort_by_key(|token| token.faucet_id);
        Ok(Scenario {
            bridge,
            updates,
            deregistration_block: block,
            registered,
        })
    }

    #[tokio::test]
    async fn decodes_the_faucets_registered_in_the_bridge() -> anyhow::Result<()> {
        let scenario = Box::pin(scenario()).await?;

        let tokens = decode(
            map_entries(&scenario.bridge, AggLayerBridge::faucet_registry_map_slot_name()),
            map_entries(&scenario.bridge, AggLayerBridge::faucet_metadata_map_slot_name()),
        )?;

        assert_eq!(tokens, scenario.registered);
        Ok(())
    }

    /// The node returns the updates in pages of whole blocks, and the updates of a page in any
    /// order.
    #[tokio::test]
    async fn a_copy_built_from_the_storage_map_updates_matches_the_bridge() -> anyhow::Result<()> {
        let scenario = Box::pin(scenario()).await?;
        let (mut first_page, mut second_page): (Vec<_>, Vec<_>) =
            scenario.updates.into_iter().partition(|update| update.block_num <= 2);
        first_page.reverse();
        second_page.reverse();

        let mut maps = RegistryMaps::default();
        maps.apply(first_page)?;
        maps.apply(second_page)?;

        assert!(maps.matches(&roots(&scenario.bridge))?);
        assert_eq!(maps.tokens()?, scenario.registered);
        Ok(())
    }

    #[tokio::test]
    async fn a_copy_that_misses_an_update_differs_from_the_bridge() -> anyhow::Result<()> {
        let scenario = Box::pin(scenario()).await?;
        let deregistration = scenario.deregistration_block.as_u32();
        let updates =
            scenario.updates.into_iter().filter(|update| update.block_num != deregistration);

        let mut maps = RegistryMaps::default();
        maps.apply(updates.collect())?;

        assert!(!maps.matches(&roots(&scenario.bridge))?);
        Ok(())
    }
}
