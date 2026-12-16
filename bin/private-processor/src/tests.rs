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

async fn transaction() -> (ProvenTransaction, TransactionInputs, Word, Vec<u8>) {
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
    (tx, inputs, genesis, chain.code_registry().mast().to_bytes())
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

async fn apply_patch(client: &mut PrivateProcessorClient) {
    let package = miden_protocol::testing::assembler::assemble_test_package(
        "processor-test",
        "test::registry",
        "pub proc entry push.1 drop end",
    );
    let patch = miden_protocol::block::BlockCodePatch::new(package.mast_forest().clone()).unwrap();
    let root = miden_protocol::block::code_tree::CodeTree::with_entries(patch.created_procedures())
        .unwrap()
        .root();
    let incremental = wire::SyncConfirmedCodeRequest {
        block_num: 1,
        update: Some(Update::Patch(patch.mast().to_bytes())),
        code_tree_root: Some(root.as_word().into()),
    };
    client.sync_confirmed_code(incremental).await.unwrap();
    assert_eq!(
        client
            .status(wire::StatusRequest {})
            .await
            .unwrap()
            .into_inner()
            .confirmed_code_tree_root,
        Some(root.as_word().into())
    );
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

#[tokio::test]
async fn replay_uses_only_matching_pending_or_confirmed_code() {
    let (tx, inputs, genesis, forest) = transaction().await;
    let signer = SigningKey::new();
    let trusted = [signer.public_key()];
    let operator = EncodedGoldenOperatorKey::from_bytes(include_bytes!(
        "../../../scripts/testdata/insecure-storage-key/validator-1/storage-key.bundle"
    ))
    .unwrap()
    .decode()
    .unwrap();
    let processor =
        PrivateProcessor::new(genesis, signer, KeyExchangeKey::new(), operator.sealing_bundle())
            .await
            .unwrap();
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
    let pending = |commitment: Word| wire::SetPendingCodeRequest {
        pending: Some(wire::PendingCode {
            block_commitment: Some(commitment.into()),
            forest: forest.clone(),
        }),
    };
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
    let empty = client.status(wire::StatusRequest {}).await.unwrap().into_inner();
    client.set_pending_code(pending(tx.ref_block_commitment())).await.unwrap();
    verify(client.process_private_transaction(submit.clone()).await.unwrap().into_inner());
    client.set_pending_code(pending(Word::empty())).await.unwrap();
    let missing = client.process_private_transaction(submit.clone()).await.unwrap_err();
    assert_eq!(missing.code(), Code::Unavailable, "{missing}");
    let details = wire::CodeSyncRequired::decode(missing.details()).unwrap();
    assert_eq!(details.confirmed_code_tree_root, empty.confirmed_code_tree_root);
    assert_eq!(details.pending_block_commitment, Some(Word::empty().into()));
    client
        .set_pending_code(wire::SetPendingCodeRequest { pending: None })
        .await
        .unwrap();
    let update = |update| wire::SyncConfirmedCodeRequest {
        block_num: tx.ref_block_num().as_u32(),
        code_tree_root: Some(inputs.block_header().code_tree_root().as_word().into()),
        update: Some(update),
    };
    client
        .sync_confirmed_code(update(Update::Snapshot(forest.clone())))
        .await
        .unwrap();
    verify(client.process_private_transaction(submit.clone()).await.unwrap().into_inner());
    let unsigned = request(input_key.seal(tx.id(), &without_signatures(&inputs)).unwrap());
    let error = client.process_private_transaction(unsigned).await.unwrap_err();
    assert_eq!(error.code(), Code::InvalidArgument);
    assert_eq!(error.details(), b"");
    let corrupt = update(Update::Snapshot(vec![0]));
    assert_eq!(
        client.sync_confirmed_code(corrupt).await.unwrap_err().code(),
        Code::InvalidArgument
    );
    let mut reset = update(Update::Snapshot(miden_protocol::MastForest::default().to_bytes()));
    assert_eq!(
        client.sync_confirmed_code(reset.clone()).await.unwrap_err().code(),
        Code::FailedPrecondition
    );
    verify(client.process_private_transaction(submit.clone()).await.unwrap().into_inner());
    reset.code_tree_root = empty.confirmed_code_tree_root;
    client.sync_confirmed_code(reset).await.unwrap();
    apply_patch(&mut client).await;
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}
