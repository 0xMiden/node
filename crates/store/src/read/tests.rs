use std::sync::Arc;

use miden_node_utils::fee::{test_fee_params, test_protocol_config};
use miden_protocol::account::{
    Account,
    AccountCode,
    AccountId,
    AccountStorage,
    AccountType,
    AccountUpdateDetails,
    AssetCallbackFlag,
    StorageMap,
    StorageMapKey,
    StorageSlot,
    StorageSlotName,
};
use miden_protocol::asset::{Asset, AssetVault, FungibleAsset};
use miden_protocol::block::account_tree::AccountTree;
use miden_protocol::block::nullifier_tree::NullifierTree;
use miden_protocol::block::{
    BlockAccountUpdate,
    BlockBody,
    BlockCodePatch,
    BlockHeader,
    BlockNumber,
    BlockSignatures,
    SignedBlock,
    ValidatorConfig,
};
use miden_protocol::note::Note;
use miden_protocol::testing::account_id::{
    ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET,
    ACCOUNT_ID_REGULAR_PUBLIC_ACCOUNT_IMMUTABLE_CODE,
    account_id,
};
use miden_protocol::testing::random_secret_key::random_secret_key;
use miden_protocol::transaction::{
    InputNotes,
    OrderedTransactionHeaders,
    OutputNote,
    PrivateOutputNote,
    TransactionCodePatch,
    TransactionHeader,
    TransactionLogs,
    TransactionLogsCollection,
};
use miden_protocol::{Felt, Word};

use super::{AccountStorageMapResult, WitnessError};
use crate::{DatabaseError, GenesisState, State};

pub(crate) async fn state() -> (tempfile::TempDir, Arc<State>, crate::BlockWriter) {
    state_with_pool_size(2).await
}

async fn state_with_pool_size(
    pool_size: usize,
) -> (tempfile::TempDir, Arc<State>, crate::BlockWriter) {
    let (directory, state, writer, _task) = state_with_writer_task(pool_size, vec![]).await;
    (directory, state, writer)
}

async fn state_with_writer_task(
    pool_size: usize,
    genesis_accounts: Vec<Account>,
) -> (tempfile::TempDir, Arc<State>, crate::BlockWriter, crate::WriterTask) {
    let directory = tempfile::tempdir().unwrap();
    let signer = random_secret_key();
    let genesis = GenesisState::new(
        genesis_accounts,
        test_fee_params(),
        1,
        ValidatorConfig::new(vec![signer.public_key()], 1).unwrap(),
        test_protocol_config(),
    )
    .into_block()
    .unwrap();
    State::bootstrap(genesis, directory.path()).await.unwrap();
    let (state, writer, _proof_writer, task) = State::load_with_database_options(
        directory.path(),
        miden_node_utils::clap::StorageOptions::default(),
        crate::DatabaseOptions {
            connection_pool_size: std::num::NonZeroUsize::new(pool_size).unwrap(),
        },
    )
    .await
    .unwrap()
    .start(miden_node_utils::shutdown::CancellationToken::new());
    (directory, state, writer, task)
}

#[tokio::test]
async fn reads_header_and_configuration_from_the_snapshot() {
    let (_directory, state, _writer) = state().await;
    state
        .read(|view| -> Result<(), DatabaseError> {
            assert_eq!(view.block_num(), BlockNumber::GENESIS);
            let header = view.select_block_header(view.block_num())?.unwrap();
            assert_eq!(view.blockchain().as_mmr().get(0).unwrap(), header.commitment());
            let config = view.select_protocol_config(header.protocol_config_commitment())?.unwrap();
            assert_eq!(config, test_protocol_config());
            Ok(())
        })
        .await
        .unwrap();
}

#[tokio::test]
async fn genesis_registers_agglayer_and_standard_components_without_accounts() {
    use miden_protocol::code::ProcedureRoot;
    use miden_standards::account::components::StandardAccountComponent;

    let (_directory, state, _writer) = state().await;
    state
        .read(|view| -> Result<(), DatabaseError> {
            let agglayer = miden_agglayer::agglayer_package();
            let components = StandardAccountComponent::all_codes()
                .iter()
                .flat_map(|code| code.procedure_roots().map(|root| root.as_word()));
            for digest in agglayer.mast_forest().local_procedure_digests().chain(components) {
                let root = ProcedureRoot::from_raw(digest);
                assert!(view.code_registry().resolve(&root).is_some(), "missing {digest}");
            }
            Ok(())
        })
        .await
        .unwrap();
}

#[tokio::test]
async fn public_account_code_is_executable_after_bootstrap() {
    use miden_protocol::account::AccountProcedureRoot;
    use miden_protocol::testing::assembler::assemble_test_package;

    let package = assemble_test_package(
        "account-code",
        "test::account",
        "pub proc authenticate push.11 drop end
         pub proc helper push.22 drop end
         pub proc entry call.helper end
         pub proc unrelated push.33 drop end",
    );
    let root = |name: &str| package.get_procedure_root_by_path(name).unwrap();
    let helper = root("test::account::helper");
    let unrelated = root("test::account::unrelated");
    let code = AccountCode::from_parts(
        Arc::clone(package.mast_forest()),
        vec![
            AccountProcedureRoot::from_raw(root("test::account::authenticate")),
            AccountProcedureRoot::from_raw(root("test::account::entry")),
        ],
    )
    .unwrap();
    let account = Account::new_existing(
        ACCOUNT_ID_REGULAR_PUBLIC_ACCOUNT_IMMUTABLE_CODE.try_into().unwrap(),
        AssetVault::default(),
        AccountStorage::default(),
        code.clone(),
        Felt::ONE,
    );
    let (_directory, state, _writer, _task) = state_with_writer_task(2, vec![account]).await;
    state
        .read(move |view| -> Result<(), DatabaseError> {
            let loaded = view.executable_account_code(code.commitment())?.unwrap();
            assert_eq!(loaded.commitment(), code.commitment());
            let mast = loaded.mast();
            for root in code.procedure_roots().chain([helper]) {
                assert!(mast.local_procedure_digests().any(|digest| digest == root));
            }
            assert!(mast.find_procedure_root(unrelated).is_none());
            Ok(())
        })
        .await
        .unwrap();
}

#[tokio::test]
async fn forest_reads_resolve_only_up_to_the_snapshot_block() {
    let slot_name = StorageSlotName::mock(0);
    let key = StorageMapKey::from_index(1);
    let value = Word::from([1u32, 0, 0, 0]);
    let map = StorageMap::with_entries([(key, value)]).unwrap();
    let root = map.root();
    let asset = Asset::from(
        FungibleAsset::new(ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET.try_into().unwrap(), 100).unwrap(),
    );
    let account = Account::new_existing(
        ACCOUNT_ID_REGULAR_PUBLIC_ACCOUNT_IMMUTABLE_CODE.try_into().unwrap(),
        AssetVault::new(&[asset]).unwrap(),
        AccountStorage::new(vec![StorageSlot::with_map(slot_name.clone(), map)]).unwrap(),
        AccountCode::mock(),
        Felt::ONE,
    );
    let id = account.id();
    let (_directory, state, _writer, _task) = state_with_writer_task(2, vec![account]).await;
    state
        .read(move |view| -> Result<(), DatabaseError> {
            let snapshot = view.snapshot();
            let tip = snapshot.block_num;
            let future = tip.child();

            let proof = snapshot
                .open_storage_map_key(id, &slot_name, tip, key)
                .expect("the snapshot contains the map")
                .expect("the key has a proof");
            proof.verify_presence(&key.hash().as_word(), &value, &root).unwrap();
            assert!(snapshot.open_storage_map_key(id, &slot_name, future, key).is_none());

            let keys = vec![key];
            assert!(
                snapshot
                    .get_storage_map_details_for_keys(id, slot_name.clone(), tip, keys.clone())
                    .is_some()
            );
            assert!(
                snapshot
                    .get_storage_map_details_for_keys(id, slot_name.clone(), future, keys)
                    .is_none()
            );

            let all_entries = |block| {
                snapshot.get_storage_map_details_for_all_entries(id, slot_name.clone(), block)
            };
            assert_ne!(all_entries(tip).unwrap(), AccountStorageMapResult::NotFound);
            assert_eq!(all_entries(future).unwrap(), AccountStorageMapResult::NotFound);

            let asset_ids = vec![asset.id()];
            assert!(snapshot.get_vault_details_for_assets(id, tip, asset_ids.clone()).is_ok());
            assert!(matches!(
                snapshot.get_vault_details_for_assets(id, future, asset_ids),
                Err(WitnessError::RootNotFound)
            ));

            assert!(snapshot.get_vault_details(id, tip).is_ok());
            assert!(matches!(
                snapshot.get_vault_details(id, future),
                Err(WitnessError::RootNotFound)
            ));
            Ok(())
        })
        .await
        .unwrap();
}

/// Builds an empty child block whose roots preserve the current state.
pub(crate) async fn next_block(state: &State) -> miden_protocol::block::SignedBlock {
    use miden_protocol::block::{BlockBody, BlockHeader, BlockSignatures, SignedBlock};

    state
        .read(|view| -> Result<_, DatabaseError> {
            let parent = view.select_block_header(view.block_num())?.unwrap();
            let body = BlockBody::new(
                vec![],
                vec![],
                vec![],
                vec![],
                TransactionLogsCollection::default(),
                BlockCodePatch::default(),
            )
            .unwrap();
            let header = BlockHeader::new(
                parent.commitment(),
                parent.block_num().child(),
                view.blockchain().commitment(),
                parent.account_root(),
                parent.nullifier_root(),
                parent.code_tree_root(),
                body.compute_block_note_tree().root(),
                body.compute_transactions_commitment(),
                parent.validator_config().clone(),
                parent.fee_parameters().clone(),
                parent.protocol_config_commitment(),
                None,
                parent.timestamp() + 1,
            );
            Ok(SignedBlock::new_unchecked(header, body, BlockSignatures::new(vec![]).unwrap()))
        })
        .await
        .unwrap()
}

/// Builds the first block with a private account, a committed note, and a spent nullifier.
async fn first_block(state: &State, id: AccountId, commitment: Word, note: Note) -> SignedBlock {
    state
        .read(move |view| -> Result<_, DatabaseError> {
            let parent = view.select_block_header(BlockNumber::GENESIS)?.unwrap();
            let accounts = AccountTree::with_entries([(id, commitment)]).unwrap();
            let nullifiers = NullifierTree::with_entries([(note.nullifier(), 1.into())]).unwrap();
            let transaction = TransactionHeader::new(
                id,
                Word::empty(),
                commitment,
                InputNotes::new_unchecked(vec![note.nullifier().into()]),
                vec![*note.header()],
                TransactionLogs::default().commitment(),
                TransactionCodePatch::default().commitment(),
            )
            .unwrap();
            let body = BlockBody::new(
                vec![
                    BlockAccountUpdate::new(id, commitment, AccountUpdateDetails::Private).unwrap(),
                ],
                vec![vec![(
                    0,
                    OutputNote::Private(
                        PrivateOutputNote::new(*note.header(), note.attachments().clone()).unwrap(),
                    ),
                )]],
                nullifiers.entries().map(|(nullifier, _)| nullifier).collect(),
                vec![OrderedTransactionHeaders::new_unchecked(vec![transaction])],
                TransactionLogsCollection::new(vec![
                    miden_protocol::transaction::TransactionLogs::default(),
                ])
                .unwrap(),
                BlockCodePatch::default(),
            )
            .unwrap();
            let header = BlockHeader::new(
                parent.commitment(),
                1.into(),
                view.blockchain().commitment(),
                accounts.root(),
                nullifiers.root(),
                parent.code_tree_root(),
                body.compute_block_note_tree().root(),
                body.compute_transactions_commitment(),
                parent.validator_config().clone(),
                parent.fee_parameters().clone(),
                parent.protocol_config_commitment(),
                None,
                parent.timestamp() + 1,
            );
            Ok(SignedBlock::new_unchecked(header, body, BlockSignatures::new(vec![]).unwrap()))
        })
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn held_read_stays_consistent_while_a_block_commits() {
    let (_directory, state, mut writer, task) = state_with_writer_task(2, vec![]).await;
    let id = AccountId::try_from(account_id(
        AccountType::Private,
        AssetCallbackFlag::Disabled,
        0xaabb_ccdd,
    ))
    .unwrap();
    let note = Note::mock_noop(Word::from([1u32, 0, 0, 0]));
    let note_id = note.id();
    let nullifier = note.nullifier();
    let commitment = Word::from([1u32, 2, 3, 4]);
    let block = first_block(&state, id, commitment, note).await;
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let (resume_tx, resume_rx) = std::sync::mpsc::channel();
    let reader = Arc::clone(&state);
    let read = tokio::spawn(async move {
        reader
            .read(move |view| -> Result<(), DatabaseError> {
                let before = view.select_block_header(view.block_num())?.unwrap();
                started_tx.send(()).unwrap();
                resume_rx.recv_timeout(std::time::Duration::from_secs(30)).unwrap();
                let after = view.select_block_header(view.block_num())?.unwrap();
                assert_eq!(before, after);
                assert_eq!(view.blockchain().chain_tip(), Some(BlockNumber::GENESIS));
                assert_eq!(view.select_block_header(1.into())?, None);
                assert!(view.account_tree().get_latest_commitment(id).is_empty());
                assert_eq!(view.nullifier_tree().get_block_num(&nullifier), None);
                assert!(view.select_existing_note_ids(&[note_id])?.is_empty());
                Ok(())
            })
            .await
    });
    started_rx.await.unwrap();
    writer.apply_block(block, None).await.unwrap();
    resume_tx.send(()).unwrap();
    read.await.unwrap().unwrap();
    state
        .read(move |view| -> Result<(), DatabaseError> {
            assert_eq!(view.block_num(), BlockNumber::from(1));
            assert_eq!(view.account_tree().get_latest_commitment(id), commitment);
            assert_eq!(view.nullifier_tree().get_block_num(&nullifier), Some(1.into()));
            assert_eq!(
                view.select_existing_note_ids(&[note_id])?,
                std::collections::HashSet::from([note_id])
            );
            assert_eq!(
                view.select_block_header(1.into())?.unwrap().block_num(),
                BlockNumber::from(1)
            );
            Ok(())
        })
        .await
        .unwrap();
    writer.stop(task).await;
}

#[tokio::test]
async fn pool_wait_and_running_read_can_exceed_the_tree_publication_timeout() {
    use std::time::Duration;

    let (_directory, state, _writer) = state_with_pool_size(1).await;
    tokio::time::pause();

    let (started, running) = tokio::sync::oneshot::channel();
    let (finish, release) = std::sync::mpsc::channel();
    let first = state.read(move |view| -> Result<_, DatabaseError> {
        started.send(()).unwrap();
        release.recv().unwrap();
        Ok(view.block_num())
    });
    tokio::pin!(first);
    tokio::select! {
        started = running => started.unwrap(),
        result = &mut first => panic!("first read finished before release: {result:?}"),
    }

    let second = state.read(|view| Ok::<_, DatabaseError>(view.block_num()));
    tokio::pin!(second);
    assert!(futures::poll!(&mut second).is_pending());

    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(futures::poll!(&mut second).is_pending());
    finish.send(()).unwrap();
    assert_eq!(first.await.unwrap(), BlockNumber::GENESIS);
    assert_eq!(second.await.unwrap(), BlockNumber::GENESIS);
}

#[tokio::test]
async fn caller_error_releases_the_read() {
    let (_directory, state, _writer) = state_with_pool_size(1).await;
    let error = state
        .read(|_| -> Result<(), DatabaseError> {
            Err(DatabaseError::DataCorrupted("caller error".into()))
        })
        .await
        .unwrap_err();
    assert!(matches!(error, DatabaseError::DataCorrupted(message) if message == "caller error"));
    state
        .read(|view| -> Result<(), DatabaseError> {
            assert!(view.select_block_header(view.block_num())?.is_some());
            Ok(())
        })
        .await
        .unwrap();
}
