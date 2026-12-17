use miden_node_private_record::EncodedGoldenOperatorKey;
use miden_node_proto::VerifyWith;
use miden_node_proto::clients::PrivateProcessorClient;
use miden_node_proto::domain::encryption::{
    TransactionInputsSealer,
    TrustedTransactionEncryptionState,
};
use miden_protocol::asset::FungibleAsset;
use miden_protocol::note::NoteType;
use miden_protocol::testing::account_id::{ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET, ACCOUNT_ID_SENDER};
use miden_protocol::transaction::{ProvenTransaction, TransactionInputs};
use miden_testing::{Auth, MockChainBuilder};
use tonic::Code;

use super::transport_test_utils::{assert_replay_limit, serve};
use super::*;

async fn transaction() -> (ProvenTransaction, TransactionInputs, Word) {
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
            .build_transaction(account)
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
    (tx, inputs, genesis)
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
    serve(processor, listener)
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

fn operator_key() -> miden_node_private_record::GoldenOperatorKey {
    EncodedGoldenOperatorKey::from_bytes(include_bytes!(
        "../../../scripts/testdata/insecure-storage-key/validator-1/storage-key.bundle"
    ))
    .unwrap()
    .decode()
    .unwrap()
}

#[tokio::test]
async fn replay_uses_only_the_submission_even_after_restart() {
    let (tx, inputs, genesis) = transaction().await;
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
                &miden_node_private_record::PrivateRecordSealer::from_operator_key(&operator),
            )
            .unwrap();
    };
    let submit = request(sealed);
    assert_replay_limit(&mut client, miden_node_utils::grpc::DEFAULT_MAX_DECODING_MESSAGE_SIZE)
        .await;
    verify(client.process_private_transaction(submit.clone()).await.unwrap().into_inner());
    let unsigned = request(input_key.seal(tx.id(), &without_signatures(&inputs)).unwrap());
    let error = client.process_private_transaction(unsigned).await.unwrap_err();
    assert_eq!(error.code(), Code::InvalidArgument);
    assert_eq!(error.details(), b"");
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();

    // Stay away from the 2 MiB protobuf length prefix boundary when sizing nested fields.
    let limit = 3_usize * 1024 * 1024;
    let fresh = PrivateProcessor::new(genesis, signer, encryption, operator.sealing_bundle())
        .unwrap()
        .with_message_size(GrpcMessageSizeOptions {
            max_decoding_message_size: limit.try_into().unwrap(),
        });
    let (mut client, stop, task) = start(fresh).await;
    assert_replay_limit(&mut client, limit).await;
    verify(client.process_private_transaction(submit).await.unwrap().into_inner());
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}
