use miden_protocol::Felt;
use miden_protocol::account::component::AccountComponentMetadata;
use miden_protocol::account::{
    AccountCodePatch,
    AccountComponent,
    AccountHeader,
    AccountStorage,
    AccountStoragePatch,
    AccountVaultPatch,
    StorageMap,
    StorageMapKey,
    StorageSlot,
    StorageSlotName,
};
use miden_protocol::block::account_tree::AccountTree;
use miden_protocol::block::{BlockAccountUpdate, BlockBody, BlockHeader, ProvenBlock};
use miden_protocol::testing::account_id::ACCOUNT_ID_PRIVATE_SENDER;
use miden_standards::code_builder::CodeBuilder;
use v2::node_service_server::NodeService as V2Api;

use super::*;

fn account(entries: u32, assets: u32, code_version: u32) -> Account {
    let component = AccountComponent::new(
        CodeBuilder::default()
            .compile_component_code(
                "sync::test",
                format!("@account_procedure pub proc read push.{code_version} end"),
            )
            .unwrap(),
        vec![StorageSlot::with_map(
            StorageSlotName::mock(0),
            StorageMap::with_entries((0..entries).map(|n| (key(n), word(n + 1)))).unwrap(),
        )],
        AccountComponentMetadata::new("sync"),
    )
    .unwrap();
    AccountBuilder::new([91; 32])
        .account_type(AccountType::Public)
        .with_component(component)
        .with_component(NoopAuthComponent)
        .with_assets(vault_stream_values(assets).into_iter().map(|(_, asset)| asset.unwrap()))
        .build_existing()
        .unwrap()
}

fn word(n: u32) -> Word {
    Word::from([n, 0, 0, 0])
}
fn key(n: u32) -> StorageMapKey {
    StorageMapKey::new(word(n))
}

async fn fixture(account: &Account) -> (TestStore, ProvenBlock, ProtocolConfig) {
    let mut builder = MockChainBuilder::new();
    builder.add_account(account.clone()).unwrap();
    let chain = builder.build().unwrap();
    let genesis = chain.latest_block();
    let config = chain.protocol_config().clone();
    (TestStore::start_from_mock_genesis(&chain).await, genesis, config)
}

fn service(store: &TestStore) -> RpcService {
    RpcService::new(
        Arc::clone(&store.state),
        RpcBackend::full_node(source_rpc_client(), None),
        None,
        NonZeroUsize::MIN,
        None,
    )
}

async fn apply(
    store: &mut TestStore,
    genesis: &ProvenBlock,
    config: &ProtocolConfig,
    account: &mut Account,
    patch: AccountPatch,
) {
    account.apply_patch(&patch).unwrap();
    let root = AccountTree::with_entries(genesis.body().updated_accounts().iter().map(|item| {
        (
            item.account_id(),
            if item.account_id() == account.id() {
                account.to_commitment()
            } else {
                item.final_state_commitment()
            },
        )
    }))
    .unwrap()
    .root();
    let update = BlockAccountUpdate::new(
        account.id(),
        account.to_commitment(),
        AccountUpdateDetails::Public(patch),
    )
    .unwrap();
    let body = BlockBody::new(
        vec![update],
        vec![],
        vec![],
        vec![],
        PublicTransactionLogs::default(),
        BlockCodePatch::default(),
    )
    .unwrap();
    let base = next_block_with_protocol_config(store, config).await;
    let h = base.header();
    let header = BlockHeader::new(
        h.prev_block_commitment(),
        h.block_num(),
        h.chain_commitment(),
        root,
        h.nullifier_root(),
        h.code_tree_root(),
        body.compute_block_note_tree().root(),
        body.compute_transactions_commitment(),
        h.validator_config().clone(),
        h.fee_parameters().clone(),
        h.protocol_config_commitment(),
        None,
        h.timestamp(),
    );
    store
        .writer
        .apply_block(
            SignedBlock::new_unchecked(header, body, BlockSignatures::new(vec![]).unwrap()),
            None,
        )
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn account_witnesses_after_store_restart() {
    use miden_node_utils::clap::StorageOptions;
    use miden_protocol::block::account_tree::AccountIdKey;

    let mut tracked = account(1, 0, 1);
    let mut builder = MockChainBuilder::new();
    builder.add_account(tracked.clone()).unwrap();
    let chain = builder.build().unwrap();
    let genesis = chain.latest_block();
    let config = chain.protocol_config();
    let data_directory = new_tempdir();
    let genesis_commitment = TestStore::bootstrap_from_mock_genesis(&data_directory, &chain).await;
    let (state, writer, proof_writer, task) =
        State::load(&data_directory, StorageOptions::default())
            .await
            .unwrap()
            .start(CancellationToken::new());
    let mut store = TestStore {
        state,
        writer,
        proof_writer,
        genesis_commitment,
        data_directory,
    };
    let patch = AccountPatch::new(
        tracked.id(),
        AccountStoragePatch::default(),
        AccountVaultPatch::default(),
        AccountCodePatch::default(),
        Some(tracked.nonce() + Felt::ONE),
    )
    .unwrap();
    apply(&mut store, &genesis, config, &mut tracked, patch).await;
    let latest = store.block_header(None).await;
    assert_ne!(latest.account_root(), genesis.header().account_root());
    let TestStore {
        state,
        writer,
        proof_writer,
        data_directory,
        ..
    } = store;
    writer.stop(task).await;
    drop((state, proof_writer));

    let (state, writer, proof_writer) = State::for_tests(&data_directory).await;
    let reopened = TestStore {
        state,
        writer,
        proof_writer,
        genesis_commitment,
        data_directory,
    };
    let rpc = service(&reopened);
    let read = |block_num| {
        rpc.get_account_witnesses(Request::new(v2::GetAccountWitnessesRequest {
            account_ids: vec![tracked.id().into()],
            block_num,
        }))
    };
    let response = read(1).await.unwrap().into_inner();
    let tree = response.account_tree.unwrap().decode_fields().unwrap().verify().unwrap();
    assert_eq!(tree.root(), latest.account_root());
    assert_eq!(
        tree.get_value(&AccountIdKey::from(tracked.id()).as_word()).unwrap(),
        tracked.to_commitment()
    );
    let status = read(0).await.unwrap_err();
    assert_eq!(status.code(), tonic::Code::InvalidArgument);
    assert_eq!(status.details(), [4]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn account_infos_enforces_retention_for_an_unchanged_account() {
    use v2::get_account_infos_request::AccountQuery;
    use v2::get_account_infos_response::account_info::Result as Info;

    let initial = account(1, 0, 1);
    let (mut store, _, config) = fixture(&initial).await;
    // The genesis row remains live even after genesis leaves the 50-block history window.
    for _ in 0..51 {
        let block = next_block_with_protocol_config(&store, &config).await;
        store.writer.apply_block(block, None).await.unwrap();
    }
    let rpc = service(&store);
    let read = |block_num| {
        rpc.get_account_infos(Request::new(v2::GetAccountInfosRequest {
            block_num,
            accounts: vec![AccountQuery {
                account_id: Some(initial.id().into()),
                known_commitment: None,
            }],
        }))
    };
    let response = read(1).await.unwrap().into_inner();
    let Some(Info::Headers(headers)) = &response.accounts[0].result else {
        panic!("expected headers at the oldest retained height");
    };
    assert_eq!(headers.account_header, Some(AccountHeader::from(&initial).into()));
    let status = read(0).await.unwrap_err();
    assert_eq!(status.code(), tonic::Code::InvalidArgument);
    assert_eq!(status.details(), [4]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v2_account_infos() {
    use v2::get_account_infos_request::AccountQuery;
    use v2::get_account_infos_response::account_info::Result as Info;
    let initial = account(1, 0, 1);
    let (mut store, _, config) = fixture(&initial).await;
    let block = next_block_with_protocol_config(&store, &config).await;
    store.writer.apply_block(block, None).await.unwrap();
    let rpc = service(&store);
    let query = |id: AccountId, known: Option<Word>| AccountQuery {
        account_id: Some(id.into()),
        known_commitment: known.map(Into::into),
    };
    let existing = query(initial.id(), None);
    let absent = query(AccountId::try_from(ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET_1).unwrap(), None);
    let call = |height, accounts| {
        rpc.get_account_infos(Request::new(v2::GetAccountInfosRequest {
            block_num: height,
            accounts,
        }))
    };
    for known in [None, Some(Word::empty()), Some(initial.to_commitment())] {
        let response = call(0, vec![absent.clone(), query(initial.id(), known)])
            .await
            .unwrap()
            .into_inner();
        assert_eq!(response.block_num, 0);
        assert!(matches!(response.accounts[0].result, Some(Info::NotFound(()))));
        match response.accounts[1].result.as_ref().unwrap() {
            Info::Unchanged(()) => assert_eq!(known, Some(initial.to_commitment())),
            Info::Headers(headers) => {
                assert_ne!(known, Some(initial.to_commitment()));
                assert_eq!(headers.account_header, Some(AccountHeader::from(&initial).into()));
            },
            Info::NotFound(()) => panic!("genesis account should exist"),
        }
    }
    // Each rejected request carries its account-read detail code.
    let private = query(AccountId::try_from(ACCOUNT_ID_PRIVATE_SENDER).unwrap(), None);
    for (height, accounts, detail) in [
        (0, vec![AccountQuery::default()], 1),
        (
            0,
            vec![AccountQuery {
                account_id: Some(proto::account::AccountId::default()),
                known_commitment: None,
            }],
            1,
        ),
        (
            0,
            vec![AccountQuery {
                account_id: Some(initial.id().into()),
                known_commitment: Some(proto::primitives::Word::default()),
            }],
            1,
        ),
        (0, vec![existing.clone(), existing.clone()], 1),
        (0, vec![existing, private], 6),
        (2, vec![absent], 3),
        (2, vec![], 3),
    ] {
        let status = call(height, accounts).await.unwrap_err();
        assert_eq!(status.code(), tonic::Code::InvalidArgument);
        assert_eq!(status.details(), [detail]);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v2_account_witnesses() {
    use miden_protocol::block::account_tree::AccountIdKey;
    let initial = account(1, 0, 1);
    let id = initial.id();
    let same_prefix =
        AccountId::try_from_elements(id.suffix() + Felt::from(256u32), id.prefix().as_felt())
            .unwrap();
    let private = AccountId::try_from(ACCOUNT_ID_PRIVATE_SENDER).unwrap();
    let mut builder = MockChainBuilder::new();
    builder.add_account(initial.clone()).unwrap();
    let mut other = builder.add_existing_wallet(Auth::IncrNonce).unwrap();
    let chain = builder.build().unwrap();
    let genesis = chain.latest_block();
    let config = chain.protocol_config().clone();
    let mut store = TestStore::start_from_mock_genesis(&chain).await;
    let patch = AccountPatch::new(
        other.id(),
        AccountStoragePatch::default(),
        AccountVaultPatch::default(),
        AccountCodePatch::default(),
        Some(other.nonce() + Felt::ONE),
    )
    .unwrap();
    apply(&mut store, &genesis, &config, &mut other, patch).await;
    let latest = store.block_header(None).await;
    assert_ne!(genesis.header().account_root(), latest.account_root());
    let rpc = service(&store);
    let call = |height, ids: Vec<AccountId>| {
        rpc.get_account_witnesses(Request::new(v2::GetAccountWitnessesRequest {
            account_ids: ids.into_iter().map(Into::into).collect(),
            block_num: height,
        }))
    };
    for (height, root) in [(0, genesis.header().account_root()), (1, latest.account_root())] {
        let response = call(height, vec![same_prefix, private, id]).await.unwrap().into_inner();
        assert_eq!(response.block_num, height);
        let tree = response.account_tree.unwrap().decode_fields().unwrap().verify().unwrap();
        assert_eq!(tree.root(), root);
        assert_eq!(
            tree.get_value(&AccountIdKey::from(id).as_word()).unwrap(),
            initial.to_commitment()
        );
        for absent in [private, same_prefix] {
            assert_eq!(
                tree.get_value(&AccountIdKey::from(absent).as_word()).unwrap(),
                Word::empty()
            );
        }
    }
    // Each rejected request carries its account-read detail code.
    for (height, ids, detail) in [(0, vec![], 1), (0, vec![id, id], 1), (2, vec![id], 3)] {
        let status = call(height, ids).await.unwrap_err();
        assert_eq!(status.code(), tonic::Code::InvalidArgument);
        assert_eq!(status.details(), [detail]);
    }
    assert_eq!(call(0, vec![id; 1001]).await.unwrap_err().code(), tonic::Code::OutOfRange);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v2_entry_witnesses() {
    use miden_protocol::account::{StorageMapPatch, StorageMapPatchEntries, StorageSlotPatch};
    for count in [1, 65] {
        let (account, empty_map, _) = entry_witness_account(count);
        let (mut store, genesis, config) = fixture(&account).await;
        let asset = account.vault().assets().next().unwrap();
        let mut updated = account.clone();
        let patch = AccountPatch::new(
            account.id(),
            AccountStoragePatch::from_entries([(
                StorageSlotName::mock(0),
                StorageSlotPatch::Map(StorageMapPatch::Update {
                    entries: StorageMapPatchEntries::from_raw(BTreeMap::from([(key(0), word(99))])),
                }),
            )])
            .unwrap(),
            AccountVaultPatch::new(BTreeMap::from([(asset.id(), Word::empty())])).unwrap(),
            AccountCodePatch::default(),
            Some(account.nonce() + Felt::ONE),
        )
        .unwrap();
        apply(&mut store, &genesis, &config, &mut updated, patch).await;
        assert_ne!(updated.to_header().vault_root(), account.to_header().vault_root());
        let rpc = service(&store);
        let ids = vault_stream_values(count + 1);
        let vault = |assets: Vec<AssetId>| {
            rpc.get_account_vault_witnesses(Request::new(v2::GetAccountVaultWitnessesRequest {
                account_id: Some(account.id().into()),
                block_num: 0,
                asset_ids: assets.into_iter().map(Into::into).collect(),
            }))
        };
        let present = ids[0].0;
        let absent = ids.last().unwrap().0;
        let empty = vault(vec![]).await.unwrap().into_inner();
        let empty_proof = empty.vault.unwrap().decode_fields().unwrap().verify().unwrap();
        assert_eq!(empty_proof.root(), account.to_header().vault_root());
        let response = vault(vec![present, absent]).await.unwrap().into_inner();
        let proof = response.vault.unwrap().decode_fields().unwrap().verify().unwrap();
        assert_eq!(proof.root(), account.to_header().vault_root());
        assert_eq!(
            proof.get_value(&present.hash().as_word()).unwrap(),
            ids[0].1.as_ref().unwrap().to_value_word()
        );
        assert_eq!(proof.get_value(&absent.hash().as_word()).unwrap(), Word::empty());
        assert!(
            vault(vault_stream_values(64).into_iter().map(|(id, _)| id).collect())
                .await
                .is_ok()
        );
        assert_eq!(vault(vec![present; 65]).await.unwrap_err().code(), tonic::Code::OutOfRange);
        assert_eq!(
            vault(vec![present, present]).await.unwrap_err().code(),
            tonic::Code::InvalidArgument
        );

        let map = StorageSlotName::mock(0);
        let query = |name: &StorageSlotName, keys: Vec<StorageMapKey>| {
            v2::get_account_storage_witnesses_request::MapQuery {
                slot_name: name.to_string(),
                keys: keys.into_iter().map(|key| Word::from(key).into()).collect(),
            }
        };
        let maps = |maps| {
            rpc.get_account_storage_witnesses(Request::new(v2::GetAccountStorageWitnessesRequest {
                account_id: Some(account.id().into()),
                block_num: Some(0),
                maps,
            }))
        };
        let response =
            maps(vec![query(&map, (0..63).map(key).collect()), query(&empty_map, vec![key(3)])])
                .await
                .unwrap()
                .into_inner();
        assert_eq!(response.maps[0].slot_name, map.to_string());
        assert_eq!(response.maps[1].slot_name, empty_map.to_string());
        let empty =
            response.maps[1].map.clone().unwrap().decode_fields().unwrap().verify().unwrap();
        assert_eq!(empty.get_value(&key(3).hash().into()).unwrap(), Word::empty());
        let proof = response
            .maps
            .into_iter()
            .next()
            .unwrap()
            .map
            .unwrap()
            .decode_fields()
            .unwrap()
            .verify()
            .unwrap();
        assert_eq!(
            proof.root(),
            account.storage().to_header().find_slot_header_by_name(&map).unwrap().value()
        );
        assert_eq!(proof.get_value(&key(0).hash().into()).unwrap(), word(1));
        assert_eq!(proof.get_value(&key(3).hash().into()).unwrap(), Word::empty());
    }
}

/// Rejected entry-witness requests carry their account-read detail codes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v2_entry_witness_rejections() {
    let (account, empty_map, value_slot) = entry_witness_account(1);
    let (store, ..) = fixture(&account).await;
    let rpc = service(&store);
    let asset = vault_stream_values(1)[0].0;
    let missing = AccountId::try_from(ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET_1).unwrap();
    let private = AccountId::try_from(ACCOUNT_ID_PRIVATE_SENDER).unwrap();
    for (account_id, height, detail) in [
        (account.id(), None, 2),
        (account.id(), Some(1), 3),
        (private, Some(0), 6),
        (missing, Some(0), 7),
    ] {
        let status = rpc
            .get_account_vault_witnesses(Request::new(v2::GetAccountVaultWitnessesRequest {
                account_id: Some(account_id.into()),
                block_num: height,
                asset_ids: vec![asset.into()],
            }))
            .await
            .unwrap_err();
        assert_eq!(status.code(), tonic::Code::InvalidArgument);
        assert_eq!(status.details(), [detail]);
    }

    let map = StorageSlotName::mock(0);
    let query = |name: &StorageSlotName, keys: Vec<StorageMapKey>| {
        v2::get_account_storage_witnesses_request::MapQuery {
            slot_name: name.to_string(),
            keys: keys.into_iter().map(|key| Word::from(key).into()).collect(),
        }
    };
    let maps = |maps| {
        rpc.get_account_storage_witnesses(Request::new(v2::GetAccountStorageWitnessesRequest {
            account_id: Some(account.id().into()),
            block_num: Some(0),
            maps,
        }))
    };
    assert_eq!(
        maps(vec![query(&map, vec![key(0); 64]), query(&empty_map, vec![key(1)])])
            .await
            .unwrap_err()
            .code(),
        tonic::Code::OutOfRange
    );
    assert_eq!(
        maps(vec![query(&map, vec![key(0), key(0)])]).await.unwrap_err().code(),
        tonic::Code::InvalidArgument
    );
    for (queries, detail) in [
        (vec![query(&map, vec![]), query(&map, vec![])], 1),
        (vec![query(&StorageSlotName::mock(31), vec![key(0)])], 8),
        (vec![query(&value_slot, vec![])], 9),
    ] {
        let status = maps(queries).await.unwrap_err();
        assert_eq!(status.code(), tonic::Code::InvalidArgument);
        assert_eq!(status.details(), [detail]);
    }
}

fn entry_witness_account(count: u32) -> (Account, StorageSlotName, StorageSlotName) {
    let base = account(2, count, 1);
    let empty_map = StorageSlotName::mock(1);
    let value_slot = StorageSlotName::mock(2);
    let slots = base
        .storage()
        .slots()
        .iter()
        .cloned()
        .chain([
            StorageSlot::with_map(empty_map.clone(), StorageMap::default()),
            StorageSlot::with_value(value_slot.clone(), word(5)),
        ])
        .collect();
    let account = Account::new(
        base.id(),
        base.vault().clone(),
        AccountStorage::new(slots).unwrap(),
        base.code().clone(),
        base.nonce(),
        None,
    )
    .unwrap();
    (account, empty_map, value_slot)
}
