use miden_node_private_record::EncodedGoldenOperatorKey;
use miden_node_proto::VerifyWith;
use miden_node_proto::clients::{Builder, PrivateProcessorClient};
use miden_node_proto::domain::encryption::{
    TransactionInputsSealer,
    TrustedTransactionEncryptionState,
};
use miden_protocol::asset::FungibleAsset;
use miden_protocol::note::NoteType;
use miden_protocol::testing::account_id::{ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET, ACCOUNT_ID_SENDER};
use miden_protocol::transaction::{ProvenTransaction, TransactionInputs};
use miden_protocol::utils::serde::Serializable;
use miden_testing::{Auth, MockChainBuilder};
use tonic::Code;
use wire::sync_confirmed_code_request::Update;

use super::*;

async fn transaction() -> (ProvenTransaction, TransactionInputs, Word, Vec<u8>, Vec<u8>) {
    let mut builder = MockChainBuilder::new();
    let account = builder.add_existing_wallet(Auth::basic_ecdsa()).unwrap();
    let asset =
        FungibleAsset::new(ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET.try_into().unwrap(), 100).unwrap();
    let note = builder
        .add_p2id_note(
            ACCOUNT_ID_SENDER.try_into().unwrap(),
            account.id(),
            &[asset.into()],
            NoteType::Private,
        )
        .unwrap();
    let chain = builder.build().unwrap();
    let executed = Box::pin(
        chain
            .build_transaction(account.id())
            .authenticated_input_note(note)
            .build()
            .unwrap()
            .execute_provable(),
    )
    .await
    .unwrap();
    let inputs = executed.executed_transaction().tx_inputs().clone();
    let tx = miden_tx::LocalTransactionProver::default().prove(executed).unwrap();
    let genesis = chain.genesis_block_header().commitment();
    (
        tx,
        inputs,
        genesis,
        chain.code_registry().mast().to_bytes(),
        wallet_patch(chain.code_registry().mast()),
    )
}

// Build the incremental patch by leaving already published library procedures external.
fn wallet_patch(forest: &miden_protocol::MastForest) -> Vec<u8> {
    use miden_core::mast::{MastNodeExt, SparseMastForest};
    let base = MockChainBuilder::new().build().unwrap();
    let published = base.code_registry().procedure_roots();
    let present =
        |digest| published.contains(&miden_protocol::code::ProcedureRoot::from_raw(digest));
    let roots = forest
        .procedure_roots()
        .iter()
        .copied()
        .filter(|id| !present(forest[*id].digest()))
        .collect::<Vec<_>>();
    let patch = SparseMastForest::from_procedure_roots_with_externals(forest, &roots, present)
        .unwrap()
        .to_mast_forest_with_externals()
        .unwrap()
        .0;
    miden_protocol::block::BlockCodePatch::new(Arc::new(patch))
        .unwrap()
        .mast()
        .to_bytes()
}

async fn reject_invalid_submissions(
    client: &mut PrivateProcessorClient,
    request: impl Fn(
        proto::submission::SealedTransactionInputs,
    ) -> wire::ProcessPrivateTransactionRequest,
    sealed: &proto::submission::SealedTransactionInputs,
) {
    let mut wrong = sealed.clone();
    wrong.key_id[0] ^= 1;
    assert_eq!(
        client.process_private_transaction(request(wrong)).await.unwrap_err().code(),
        Code::FailedPrecondition
    );
    let mut corrupt = sealed.clone();
    corrupt.ciphertext[0] ^= 1;
    assert_eq!(
        client.process_private_transaction(request(corrupt)).await.unwrap_err().code(),
        Code::InvalidArgument
    );
    let mut invalid = request(sealed.clone());
    invalid.submission.as_mut().unwrap().transaction.as_mut().unwrap().proof =
        Some((&miden_protocol::testing::dummy_execution_proof()).into());
    assert_eq!(
        client.process_private_transaction(invalid).await.unwrap_err().code(),
        Code::InvalidArgument
    );
}

fn empty_root() -> Word {
    use miden_protocol::block::code_tree::CodeTree;
    let tree: CodeTree = CodeTree::default();
    tree.root().as_word()
}

fn assert_sync_required(error: &Status, root: Word, pending: Option<Word>) {
    assert_eq!(error.code(), Code::Unavailable);
    assert_eq!(error.message(), "CodeSyncRequired");
    assert_eq!(
        wire::CodeSyncRequired::decode(error.details()).unwrap(),
        wire::CodeSyncRequired {
            confirmed_code_tree_root: Some(root.into()),
            pending_block_commitment: pending.map(Into::into),
        }
    );
}

async fn exercise_confirmed_updates(
    client: &mut PrivateProcessorClient,
    submit: &wire::ProcessPrivateTransactionRequest,
    forest: Vec<u8>,
    wallet: Vec<u8>,
    root: Word,
) {
    let update = |block_num, root: Word, update| wire::SyncConfirmedCodeRequest {
        block_num,
        code_tree_root: Some(root.into()),
        update: Some(update),
    };
    let base = MockChainBuilder::new().build().unwrap();
    let base_root = base.genesis_block_header().code_tree_root().as_word();
    let snapshot = update(0, base_root, Update::Snapshot(base.code_registry().mast().to_bytes()));
    client.sync_confirmed_code(snapshot.clone()).await.unwrap();
    let miss = client.process_private_transaction(submit.clone()).await.unwrap_err();
    assert_sync_required(&miss, base_root, None);
    let patch = update(1, root, Update::Patch(wallet));
    client.sync_confirmed_code(patch.clone()).await.unwrap();
    client.process_private_transaction(submit.clone()).await.unwrap();
    client.sync_confirmed_code(patch).await.unwrap();
    let mut regression = snapshot;
    regression.block_num = 1;
    let error = client.sync_confirmed_code(regression.clone()).await.unwrap_err();
    assert_eq!(error.code(), Code::FailedPrecondition);
    let current = miden_protocol::block::code_tree::CodeTreeRoot::from_raw(root);
    let requested = miden_protocol::block::code_tree::CodeTreeRoot::from_raw(base_root);
    assert_eq!(
        error.message(),
        format!("conflicting code root at height 1: requested {requested}, current {current}")
    );
    regression.block_num = 2;
    let error = client.sync_confirmed_code(regression).await.unwrap_err();
    assert_eq!(error.code(), Code::FailedPrecondition);
    assert_eq!(error.message(), "snapshot drops confirmed procedures");
    assert_eq!(
        client
            .status(wire::StatusRequest {})
            .await
            .unwrap()
            .into_inner()
            .confirmed_code_tree_root,
        Some(root.into())
    );
    client.process_private_transaction(submit.clone()).await.unwrap();
    client
        .sync_confirmed_code(update(1, root, Update::Snapshot(forest)))
        .await
        .unwrap();

    let missing = miden_protocol::code::ProcedureRoot::from_raw(Word::from([13u32; 4]));
    let package = miden_protocol::testing::assembler::assemble_test_package(
        "processor-test",
        "test::registry",
        &format!("pub proc entry call.{missing} end"),
    );
    let incomplete =
        miden_protocol::block::BlockCodePatch::new(package.mast_forest().clone()).unwrap();
    let incomplete_root =
        miden_protocol::block::code_tree::CodeTree::with_entries(incomplete.created_procedures())
            .unwrap()
            .root()
            .as_word();
    for (payload, expected) in [
        (Update::Patch(incomplete.mast().to_bytes()), Code::FailedPrecondition),
        (Update::Snapshot(incomplete.mast().to_bytes()), Code::InvalidArgument),
        (Update::Snapshot(vec![0]), Code::InvalidArgument),
        (
            Update::Snapshot(miden_protocol::MastForest::default().to_bytes()),
            Code::FailedPrecondition,
        ),
    ] {
        assert_eq!(
            client
                .sync_confirmed_code(update(2, incomplete_root, payload))
                .await
                .unwrap_err()
                .code(),
            expected
        );
    }
    client.process_private_transaction(submit.clone()).await.unwrap();
}

async fn check_permit(processor: &PrivateProcessor, tx: &ProvenTransaction) {
    let permits = processor
        .permits
        .acquire_many(u32::try_from(processor.permits.available_permits()).unwrap())
        .await
        .unwrap();
    let invalid = ProvenTransactionSubmission {
        transaction: tx.clone(),
        sealed_transaction_inputs: proto::submission::SealedTransactionInputs {
            key_id: processor.info.key_id.clone(),
            ciphertext: vec![0],
        },
    };
    let queued = processor.process(invalid);
    tokio::pin!(queued);
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(20), &mut queued)
            .await
            .is_err()
    );
    drop(permits);
    assert_eq!(queued.await.unwrap_err().code(), Code::InvalidArgument);
}

async fn start(
    processor: PrivateProcessor,
) -> (
    PrivateProcessorClient,
    tokio::sync::oneshot::Sender<()>,
    tokio::task::JoinHandle<anyhow::Result<()>>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap()).parse().unwrap();
    let (stop, shutdown) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(processor.serve(listener, async {
        let _ = shutdown.await;
    }));
    let client = Builder::new(url)
        .without_tls()
        .without_metadata_version()
        .without_metadata_genesis()
        .without_otel_context_injection()
        .connect_lazy::<PrivateProcessorClient>();

    (client, stop, task)
}

fn without_signatures(inputs: &TransactionInputs) -> TransactionInputs {
    TransactionInputs::builder()
        .account(inputs.account().clone())
        .block_header(inputs.block_header().clone())
        .protocol_config(inputs.protocol_config().clone())
        .blockchain(inputs.blockchain().clone())
        .input_notes(inputs.input_notes().clone())
        .tx_args(inputs.tx_args().clone())
        .build()
        .unwrap()
}

async fn exercise_pending(
    client: &mut PrivateProcessorClient,
    submit: &wire::ProcessPrivateTransactionRequest,
    tx: &ProvenTransaction,
    forest: &[u8],
    verify: impl Fn(wire::ProcessPrivateTransactionResponse),
) {
    let pending = |commitment: Word| wire::SetPendingCodeRequest {
        pending: Some(wire::PendingCode {
            block_commitment: Some(commitment.into()),
            forest: forest.to_vec(),
        }),
    };
    client.set_pending_code(pending(tx.ref_block_commitment())).await.unwrap();
    verify(client.process_private_transaction(submit.clone()).await.unwrap().into_inner());
    // At the same commitment, replace the wallet with a forest lacking its procedures.
    let mut replaced = pending(tx.ref_block_commitment());
    replaced.pending.as_mut().unwrap().forest =
        MockChainBuilder::new().build().unwrap().code_registry().mast().to_bytes();
    client.set_pending_code(replaced).await.unwrap();
    let miss = client.process_private_transaction(submit.clone()).await.unwrap_err();
    assert_sync_required(&miss, empty_root(), Some(tx.ref_block_commitment()));
    client.set_pending_code(pending(tx.ref_block_commitment())).await.unwrap();
    verify(client.process_private_transaction(submit.clone()).await.unwrap().into_inner());
    client.set_pending_code(pending(Word::empty())).await.unwrap();
    let missing = client.process_private_transaction(submit.clone()).await.unwrap_err();
    assert_sync_required(&missing, empty_root(), Some(Word::empty()));
    client
        .set_pending_code(wire::SetPendingCodeRequest { pending: None })
        .await
        .unwrap();
    client.set_pending_code(pending(tx.ref_block_commitment())).await.unwrap();
    client
        .set_pending_code(wire::SetPendingCodeRequest { pending: None })
        .await
        .unwrap();
    let cleared = client.process_private_transaction(submit.clone()).await.unwrap_err();
    assert_sync_required(&cleared, empty_root(), None);
}

fn operator_key() -> miden_node_private_record::GoldenOperatorKey {
    EncodedGoldenOperatorKey::from_bytes(include_bytes!(
        "../../../scripts/testdata/insecure-storage-key/validator-1/storage-key.bundle"
    ))
    .unwrap()
    .decode()
    .unwrap()
}

fn assert_transport_limit(error: &Status, limit: usize) {
    assert_eq!(error.code(), Code::OutOfRange);
    assert_eq!(
        error.message(),
        format!(
            "Error, decoded message length too large: found {} bytes, the limit is: {limit} bytes",
            limit + 1
        )
    );
}

// All payload lengths here use the same protobuf varint width, including the nested fields.
fn sized_request<M: Message>(size: usize, build: impl Fn(usize) -> M) -> M {
    let overhead = build(size).encoded_len() - size;
    let message = build(size - overhead);
    assert_eq!(message.encoded_len(), size);
    message
}

async fn test_processor() -> PrivateProcessor {
    PrivateProcessor::new(
        Word::empty(),
        SigningKey::new(),
        KeyExchangeKey::new(),
        operator_key().sealing_bundle(),
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn replay_enforces_default_and_configured_transport_limits() {
    use miden_node_utils::grpc::DEFAULT_MAX_DECODING_MESSAGE_SIZE;

    let submission = |len| wire::ProcessPrivateTransactionRequest {
        submission: Some(proto::submission::ProvenTransactionSubmission {
            transaction: None,
            sealed_transaction_inputs: Some(proto::submission::SealedTransactionInputs {
                key_id: vec![],
                ciphertext: vec![0; len],
            }),
        }),
    };
    let ty = std::any::type_name::<proto::submission::ProvenTransactionSubmission>();
    let missing = format!("field {ty}::transaction is missing");
    let diagnostic = format!(
        "failed to decode: transaction: {missing}\ncaused by: transaction: {missing}\ncaused by: {missing}"
    );
    for limit in [DEFAULT_MAX_DECODING_MESSAGE_SIZE, 5 * 1024 * 1024] {
        let mut processor = test_processor().await;
        if limit != DEFAULT_MAX_DECODING_MESSAGE_SIZE {
            processor = processor.with_message_size(GrpcMessageSizeOptions {
                max_decoding_message_size: limit.try_into().unwrap(),
            });
        }
        let (mut client, stop, task) = start(processor).await;
        let error = client
            .process_private_transaction(sized_request(limit, submission))
            .await
            .unwrap_err();
        assert_eq!(error.code(), Code::InvalidArgument);
        assert_eq!(error.message(), diagnostic);
        let error = client
            .process_private_transaction(sized_request(limit + 1, submission))
            .await
            .unwrap_err();
        assert_transport_limit(&error, limit);
        stop.send(()).unwrap();
        task.await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn both_forest_routes_enforce_the_code_transfer_limit() {
    let mut processor = test_processor().await;
    // Exercise the transport boundary without allocating a full 256 MiB snapshot.
    let limit = 6 * 1024 * 1024;
    processor.code_limit = limit;
    let (mut client, stop, task) = start(processor).await;
    for size in [limit, limit + 1] {
        let confirmed = sized_request(size, |len| wire::SyncConfirmedCodeRequest {
            block_num: 0,
            code_tree_root: Some(empty_root().into()),
            update: Some(Update::Snapshot(vec![0; len])),
        });
        let pending = sized_request(size, |len| wire::SetPendingCodeRequest {
            pending: Some(wire::PendingCode {
                block_commitment: Some(Word::empty().into()),
                forest: vec![0; len],
            }),
        });
        for error in [
            client.sync_confirmed_code(confirmed).await.unwrap_err(),
            client.set_pending_code(pending).await.unwrap_err(),
        ] {
            if size == limit {
                assert_eq!(error.code(), Code::InvalidArgument);
                assert_eq!(error.message(), "invalid forest encoding");
            } else {
                assert_transport_limit(&error, limit);
            }
        }
    }
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn replay_uses_only_matching_pending_or_confirmed_code() {
    let (tx, inputs, genesis, forest, wallet) = transaction().await;
    let signer = SigningKey::new();
    let trusted = [signer.public_key()];
    let operator = operator_key();
    let encryption = KeyExchangeKey::new();
    let processor = PrivateProcessor::new(
        genesis,
        signer.clone(),
        encryption.clone(),
        operator.sealing_bundle(),
    )
    .await
    .unwrap();
    check_permit(&processor, &tx).await;
    let (mut client, stop, task) = start(processor).await;
    let key = client
        .get_transaction_encryption_key(wire::GetTransactionEncryptionKeyRequest {})
        .await
        .unwrap()
        .into_inner()
        .key
        .unwrap()
        .verify_with(TrustedTransactionEncryptionState::new(genesis, &trusted))
        .unwrap();
    let input_key = TransactionInputsSealer::new(key);
    let sealed = input_key.seal(tx.id(), &inputs).unwrap();
    let request = |sealed| wire::ProcessPrivateTransactionRequest {
        submission: Some(proto::submission::ProvenTransactionSubmission {
            transaction: Some((&tx).into()),
            sealed_transaction_inputs: Some(sealed),
        }),
    };
    reject_invalid_submissions(&mut client, request, &sealed).await;
    let verify = |output: wire::ProcessPrivateTransactionResponse| {
        let record = SignedPrivateRecord::try_from(output.result.unwrap()).unwrap();
        record
            .verify(
                &tx,
                &trusted,
                PrivateRecordChainId::new(genesis.as_bytes()),
                operator.key_epoch(),
                operator.setup_context_id(),
            )
            .unwrap();
    };
    let submit = request(sealed);
    exercise_pending(&mut client, &submit, &tx, &forest, &verify).await;
    exercise_confirmed_updates(
        &mut client,
        &submit,
        forest.clone(),
        wallet,
        inputs.block_header().code_tree_root().as_word(),
    )
    .await;
    verify(client.process_private_transaction(submit.clone()).await.unwrap().into_inner());
    let unsigned = request(input_key.seal(tx.id(), &without_signatures(&inputs)).unwrap());
    let error = client.process_private_transaction(unsigned).await.unwrap_err();
    assert_eq!(error.code(), Code::InvalidArgument);
    assert_eq!(error.details(), b"");
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();

    let fresh = PrivateProcessor::new(genesis, signer, encryption, operator.sealing_bundle())
        .await
        .unwrap();
    let (mut client, stop, task) = start(fresh).await;
    let miss = client.process_private_transaction(submit.clone()).await.unwrap_err();
    assert_sync_required(&miss, empty_root(), None);
    client
        .sync_confirmed_code(wire::SyncConfirmedCodeRequest {
            block_num: 1,
            code_tree_root: Some(inputs.block_header().code_tree_root().as_word().into()),
            update: Some(Update::Snapshot(forest)),
        })
        .await
        .unwrap();
    verify(client.process_private_transaction(submit).await.unwrap().into_inner());
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}
