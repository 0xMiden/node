use std::collections::BTreeSet;

use miden_node_private_record::EncodedGoldenOperatorKey;
use miden_node_proto::VerifyWith;
use miden_node_proto::domain::encryption::{
    TransactionInputsSealer,
    TrustedTransactionEncryptionState,
};
use miden_node_store::GenesisState;
use miden_node_utils::fee::{test_fee_params, test_protocol_config};
use miden_private_processor::PrivateProcessor;
use miden_protocol::block::code_tree::CodeTree;
use miden_protocol::block::{BlockCodePatch, ValidatorConfig};
use miden_protocol::code::ProcedureRoot;
use miden_protocol::crypto::dsa::ecdsa_k256_keccak::SigningKey;
use miden_protocol::crypto::dsa::eddsa_25519_sha512::KeyExchangeKey;
use miden_protocol::utils::serde::Deserializable;
use miden_testing::{Auth, MockChainBuilder};
use tokio::net::TcpListener;

use super::*;

async fn start(genesis: Word, shutdown: CancellationToken) -> Processor {
    let operator = EncodedGoldenOperatorKey::from_bytes(include_bytes!(
        "../../../../scripts/testdata/insecure-storage-key/validator-1/storage-key.bundle"
    ))
    .unwrap()
    .decode()
    .unwrap();
    let service = PrivateProcessor::new(
        genesis,
        SigningKey::read_from_bytes(&[10; 32]).unwrap(),
        KeyExchangeKey::read_from_bytes(&[11; 32]).unwrap(),
        operator.sealing_bundle(),
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap()).parse().unwrap();
    tokio::spawn(service.serve(listener, shutdown.cancelled_owned()));
    Processor::new(url, Duration::from_secs(10), 1024 * 1024).unwrap()
}

struct Proposal {
    reference: Word,
    forest: Arc<MastForest>,
    submission: wire::ProcessPrivateTransactionRequest,
}

impl Proposal {
    async fn new(auth: Auth, processor: &Processor, genesis: Word) -> Self {
        use miden_protocol::asset::FungibleAsset;
        use miden_protocol::note::NoteType;
        use miden_protocol::testing::account_id::{
            ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET,
            ACCOUNT_ID_SENDER,
        };

        let mut builder = MockChainBuilder::new();
        let wallet = builder.add_existing_wallet(auth).unwrap();
        let asset =
            FungibleAsset::new(ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET.try_into().unwrap(), 100).unwrap();
        let note = builder
            .add_p2id_note(
                ACCOUNT_ID_SENDER.try_into().unwrap(),
                wallet.id(),
                &[asset.into()],
                NoteType::Private,
            )
            .unwrap();
        let chain = builder.build().unwrap();
        let executed = Box::pin(
            chain
                .build_transaction(wallet.id())
                .authenticated_input_note(note)
                .build()
                .unwrap()
                .execute_provable(),
        )
        .await
        .unwrap();
        let inputs = executed.executed_transaction().tx_inputs().clone();
        let tx = miden_tx::LocalTransactionProver::default().prove(executed).unwrap();
        let signer = SigningKey::read_from_bytes(&[10; 32]).unwrap();
        let key = processor
            .encryption_key()
            .await
            .unwrap()
            .verify_with(TrustedTransactionEncryptionState::new(genesis, &[signer.public_key()]))
            .unwrap();
        let sealed = TransactionInputsSealer::new(key).seal(tx.id(), &inputs).unwrap();
        Self {
            reference: tx.ref_block_commitment(),
            forest: Arc::clone(chain.code_registry().mast()),
            submission: wire::ProcessPrivateTransactionRequest {
                submission: Some(ProvenTransactionSubmission {
                    transaction: Some((&tx).into()),
                    sealed_transaction_inputs: Some(sealed),
                }),
            },
        }
    }

    async fn replay(&self, processor: &Processor) -> tonic::Result<()> {
        let response = processor
            .client
            .clone()
            .process_private_transaction(self.submission.clone())
            .await?;
        assert!(response.into_inner().result.is_some());
        Ok(())
    }

    async fn assert_missing(&self, processor: &Processor, current: Word) {
        let error = self.replay(processor).await.unwrap_err();
        assert!(code_sync_root(&error).is_some(), "{error}");
        let details = wire::CodeSyncRequired::decode(error.details()).unwrap();
        assert_eq!(details.pending_block_commitment, Some(current.into()));
        assert_eq!(
            details.confirmed_code_tree_root,
            status(processor).await.confirmed_code_tree_root
        );
    }
}

fn patch(value: u32) -> BlockCodePatch {
    let package = miden_protocol::testing::assembler::assemble_test_package(
        "processor-test",
        "test::registry",
        &format!("pub proc entry push.{value} drop end"),
    );
    BlockCodePatch::new(package.mast_forest().clone()).unwrap()
}

async fn publish(
    state: &State,
    writer: &mut miden_node_store::state::BlockWriter,
    patch: BlockCodePatch,
) {
    use miden_protocol::block::{BlockBody, BlockHeader, BlockSignatures, SignedBlock};
    use miden_protocol::crypto::merkle::mmr::Mmr;
    use miden_protocol::transaction::PublicTransactionLogs;

    let headers = state
        .read(|view| {
            view.select_block_headers((0..=view.block_num().as_u32()).map(BlockNumber::from))
        })
        .await
        .unwrap();
    let parent = headers.last().unwrap();
    let mut mmr = Mmr::new();
    for header in &headers {
        mmr.add(header.commitment()).unwrap();
    }
    let forest = state.code_snapshot().2;
    let mut roots: BTreeSet<_> = forest.procedure_digests().map(ProcedureRoot::from_raw).collect();
    roots.extend(patch.created_procedures());
    let root = CodeTree::with_entries(roots).unwrap().root();
    let body =
        BlockBody::new(vec![], vec![], vec![], vec![], PublicTransactionLogs::default(), patch)
            .unwrap();
    let header = BlockHeader::new(
        parent.commitment(),
        parent.block_num().child(),
        mmr.peaks().hash_peaks(),
        parent.account_root(),
        parent.nullifier_root(),
        root,
        body.compute_block_note_tree().root(),
        body.compute_transactions_commitment(),
        parent.validator_config().clone(),
        parent.fee_parameters().clone(),
        parent.protocol_config_commitment(),
        None,
        parent.timestamp() + 1,
    );
    let signed = SignedBlock::new_unchecked(header, body, BlockSignatures::new(vec![]).unwrap());
    writer.apply_block(signed, None).await.unwrap();
}

async fn status(processor: &Processor) -> wire::StatusResponse {
    processor
        .client
        .clone()
        .status(wire::StatusRequest {})
        .await
        .unwrap()
        .into_inner()
}

async fn bootstrap(directory: &tempfile::TempDir) -> Word {
    let genesis = GenesisState::new(
        vec![],
        test_fee_params(),
        0,
        ValidatorConfig::new(vec![SigningKey::new().public_key()], 1).unwrap(),
        test_protocol_config(),
    )
    .into_block_with_empty_registry()
    .unwrap();
    let commitment = genesis.inner().header().commitment();
    State::bootstrap(genesis, directory.path()).await.unwrap();
    commitment
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn paged_updates_and_restart_preserve_the_sequencers_proposal() {
    let directory = tempfile::tempdir().unwrap();
    let commitment = bootstrap(&directory).await;
    let shutdown = CancellationToken::new();
    let (state, mut writer, _proof, task) =
        State::load(directory.path(), miden_node_utils::clap::StorageOptions::default())
            .await
            .unwrap()
            .start(shutdown.clone());
    let mut processor = start(commitment, shutdown.clone()).await;
    let first = Proposal::new(Auth::basic_ecdsa(), &processor, commitment).await;
    let second = Proposal::new(Auth::IncrNonce, &processor, commitment).await;
    processor.propose(5.into(), first.reference, Arc::clone(&first.forest));
    processor.hydrate(&state, None).await.unwrap();
    first.replay(&processor).await.unwrap();
    let replacement = second.reference;
    processor.propose(5.into(), replacement, Arc::clone(&first.forest));
    processor.sync(&state, BlockNumber::GENESIS, NonZeroU32::MIN).await.unwrap();
    second.assert_missing(&processor, replacement).await;
    // The store advances without a new procedure. A matching root must not advance the cursor.
    let root = state.code_snapshot().1;
    publish(&state, &mut writer, BlockCodePatch::default()).await;
    assert_eq!(state.committed_tip(), BlockNumber::from(1));
    assert_eq!(state.code_snapshot().1, root);
    assert_eq!(*processor.synced.lock().await, Some(BlockNumber::GENESIS));
    // Replay races the background push. Even the same commitment may need a new overlay.
    processor.propose(5.into(), replacement, Arc::clone(&second.forest));
    processor
        .process(&state, second.submission.submission.clone().unwrap())
        .await
        .unwrap();
    assert_eq!(*processor.synced.lock().await, Some(BlockNumber::GENESIS));
    processor.clone().confirmed_only().hydrate(&state, None).await.unwrap();
    assert_eq!(status(&processor).await.pending_block_commitment, Some(replacement.into()));

    first.assert_missing(&processor, replacement).await;
    second.replay(&processor).await.unwrap();

    publish(
        &state,
        &mut writer,
        miden_node_code_registry::merge_code_forests([first.forest.as_ref()]).unwrap(),
    )
    .await;
    publish(&state, &mut writer, patch(9002)).await;
    processor.sync(&state, 3.into(), NonZeroU32::MIN).await.unwrap();
    assert_eq!(
        status(&processor).await.confirmed_code_tree_root,
        Some(state.code_snapshot().1.as_word().into())
    );

    // A registry too large for a snapshot can resume at an already confirmed root.
    processor.snapshot_limit = 1;
    publish(&state, &mut writer, patch(9003)).await;
    processor.hydrate(&state, None).await.unwrap();
    assert_eq!(
        status(&processor).await.confirmed_code_tree_root,
        Some(state.code_snapshot().1.as_word().into())
    );

    // A cold processor needs the full history before it can apply the latest patch.
    processor.client = start(commitment, shutdown.clone()).await.client;
    publish(&state, &mut writer, patch(9004)).await;
    processor.propose(6.into(), replacement, Arc::clone(&second.forest));
    processor.sync(&state, 5.into(), NonZeroU32::MIN).await.unwrap();
    let (_, root, _) = state.code_snapshot();
    let recovered = status(&processor).await;
    assert_eq!(recovered.confirmed_code_tree_root, Some(root.as_word().into()));
    assert_eq!(recovered.pending_block_commitment, Some(replacement.into()));
    first.replay(&processor).await.unwrap();
    second.replay(&processor).await.unwrap();
    shutdown.cancel();
    writer.stop(task).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_resumes_after_a_partial_transfer_without_new_patches() {
    let directory = tempfile::tempdir().unwrap();
    let commitment = bootstrap(&directory).await;
    let shutdown = CancellationToken::new();
    let (mut state, mut writer, _, task) =
        State::load(directory.path(), miden_node_utils::clap::StorageOptions::default())
            .await
            .unwrap()
            .start(shutdown.clone());
    let mut processor = start(commitment, shutdown.clone()).await;
    publish(&state, &mut writer, patch(9001)).await;
    let (first, root, forest) = state.code_snapshot();
    let bytes = wire::SyncConfirmedCodeRequest {
        block_num: first.as_u32(),
        code_tree_root: Some(root.as_word().into()),
        update: Some(Update::Snapshot(forest.to_bytes())),
    }
    .encoded_len();
    assert!(forest.to_bytes().len() < bytes);
    assert!(snapshot_request(first, root.as_word(), &forest, bytes).is_some());
    assert!(snapshot_request(first, root.as_word(), &forest, bytes - 1).is_none());

    processor.snapshot_limit = bytes;
    let observed = processor.generation.load(Ordering::Acquire);
    processor.hydrate(&state, None).await.unwrap();
    assert_eq!(status(&processor).await.confirmed_code_tree_root, Some(root.as_word().into()));

    Arc::get_mut(&mut state).unwrap().freeze_tip_notifications();
    // Another miss waits for the lock while the store publishes a new code root.
    processor.snapshot_limit = bytes - 1;
    {
        let lock = processor.synced.lock().await;
        let mut waiter = Box::pin(processor.hydrate(&state, Some((Word::empty(), observed))));
        assert!(futures::poll!(&mut waiter).is_pending());
        publish(&state, &mut writer, patch(9002)).await;
        assert_eq!(state.committed_tip(), first);
        assert_eq!(state.code_snapshot().0, first.child());
        drop(lock);
        waiter.await.unwrap();
    }
    let (height, expected, _) = state.code_snapshot();
    assert_ne!(root, expected);
    assert_eq!(
        status(&processor).await.confirmed_code_tree_root,
        Some(expected.as_word().into())
    );

    // Simulate an interrupted history by exposing only the first patch for the target root.
    processor.client = start(commitment, shutdown.clone()).await.client;
    {
        let mut cursor = processor.synced.lock().await;
        assert_eq!(*cursor, Some(height));
        let error = processor
            .snapshot(&state, &mut cursor, (first, expected, forest))
            .await
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            format!(
                "processor code root mismatch at block {first}: expected {expected}, got {root}"
            )
        );
        assert_eq!(*cursor, None);
    }
    assert_eq!(status(&processor).await.confirmed_code_tree_root, Some(root.as_word().into()));
    processor.sync(&state, height, NonZeroU32::MIN).await.unwrap();
    assert_eq!(*processor.synced.lock().await, Some(height));
    assert_eq!(
        status(&processor).await.confirmed_code_tree_root,
        Some(expected.as_word().into())
    );
    check_cancelled_recovery(&state, processor, shutdown.clone(), commitment).await;
    shutdown.cancel();
    writer.stop(task).await;
}

struct PausedProcessor(tokio::sync::mpsc::Sender<wire::SyncConfirmedCodeRequest>);

#[tonic::async_trait]
impl wire::private_processor_service_server::PrivateProcessorService for PausedProcessor {
    async fn sync_confirmed_code(
        &self,
        request: tonic::Request<wire::SyncConfirmedCodeRequest>,
    ) -> tonic::Result<tonic::Response<wire::SyncConfirmedCodeResponse>> {
        self.0.send(request.into_inner()).await.unwrap();
        std::future::pending().await
    }

    async fn set_pending_code(
        &self,
        _: tonic::Request<wire::SetPendingCodeRequest>,
    ) -> tonic::Result<tonic::Response<wire::SetPendingCodeResponse>> {
        Err(Status::unimplemented("unexpected pending update"))
    }

    async fn status(
        &self,
        _: tonic::Request<wire::StatusRequest>,
    ) -> tonic::Result<tonic::Response<wire::StatusResponse>> {
        Err(Status::unimplemented("unexpected status request"))
    }

    async fn process_private_transaction(
        &self,
        _: tonic::Request<wire::ProcessPrivateTransactionRequest>,
    ) -> tonic::Result<tonic::Response<wire::ProcessPrivateTransactionResponse>> {
        Err(Status::unimplemented("unexpected transaction"))
    }

    async fn get_transaction_encryption_key(
        &self,
        _: tonic::Request<wire::GetTransactionEncryptionKeyRequest>,
    ) -> tonic::Result<tonic::Response<wire::GetTransactionEncryptionKeyResponse>> {
        Err(Status::unimplemented("unexpected key request"))
    }
}

#[expect(deprecated, reason = "Transport tests use the raw processor service.")]
async fn check_cancelled_recovery(
    state: &State,
    mut processor: Processor,
    shutdown: CancellationToken,
    commitment: Word,
) {
    let (height, root, forest) = state.code_snapshot();
    assert_eq!(*processor.synced.lock().await, Some(height));

    // Drop the recovery future after the server decodes the snapshot but before it replies.
    processor.snapshot_limit = usize::MAX;
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap()).parse().unwrap();
        processor.client = Processor::new(url, Duration::from_secs(10), 1024).unwrap().client;
        let (send, mut received) = tokio::sync::mpsc::channel(1);
        let server = tonic::transport::Server::builder()
            .add_service(
                wire::private_processor_service_server::PrivateProcessorServiceServer::new(
                    PausedProcessor(send),
                ),
            )
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener));
        let request = tokio::select! {
            result = processor.hydrate(state, None) => panic!("unexpected recovery result {result:?}"),
            result = server => panic!("processor stopped {result:?}"),
            request = received.recv() => request.unwrap(),
            () = tokio::time::sleep(Duration::from_secs(5)) => panic!("snapshot RPC never arrived"),
        };
        assert_eq!(request.block_num, height.as_u32());
        assert_eq!(request.code_tree_root, Some(root.as_word().into()));
        assert_eq!(request.update, Some(Update::Snapshot(forest.to_bytes())));
    }
    assert_eq!(*processor.synced.lock().await, None);
    processor.client = start(commitment, shutdown).await.client;
    processor.sync(state, height, NonZeroU32::MIN).await.unwrap();
    assert_eq!(*processor.synced.lock().await, Some(height));
    assert_eq!(status(&processor).await.confirmed_code_tree_root, Some(root.as_word().into()));
}
