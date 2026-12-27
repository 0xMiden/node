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
use miden_protocol::utils::serde::Deserializable;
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
    let mut empty = sealed.clone();
    empty.ciphertext.clear();
    for (invalid, message) in [
        (wire::ProcessPrivateTransactionRequest::default(), "missing submission"),
        (request(empty), "Empty sealed transaction inputs ciphertext"),
    ] {
        let error = client.process_private_transaction(invalid).await.unwrap_err();
        assert_eq!(error.code(), Code::InvalidArgument);
        assert_eq!(error.message(), message);
    }
    let mut wrong = sealed.clone();
    wrong.key_id[0] ^= 1;
    assert_eq!(
        client.process_private_transaction(request(wrong)).await.unwrap_err().code(),
        Code::FailedPrecondition
    );
    let mut corrupt = sealed.clone();
    corrupt.ciphertext[0] ^= 1;
    let error = client.process_private_transaction(request(corrupt)).await.unwrap_err();
    assert_eq!(error.code(), Code::InvalidArgument);
    assert_eq!(error.message(), "Failed to unseal the transaction inputs");
    let mut invalid = request(sealed.clone());
    invalid.submission.as_mut().unwrap().transaction.as_mut().unwrap().proof =
        Some((&miden_protocol::testing::dummy_execution_proof()).into());
    let error = client.process_private_transaction(invalid).await.unwrap_err();
    assert_eq!(error.code(), Code::InvalidArgument);
    assert_eq!(error.message(), "Invalid transaction: transaction proof verification failed");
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

fn processor() -> PrivateProcessor {
    PrivateProcessor::new(
        Word::empty(),
        SigningKey::new(),
        KeyExchangeKey::new(),
        operator_key().sealing_bundle(),
    )
    .unwrap()
}

const PANIC_TEST_CHILD: &str = "MIDEN_PROCESSOR_PANIC_TEST";

#[tokio::test]
async fn cancelled_workers_report_only_public_metadata() {
    let id = TransactionId::from_raw(Word::from([7u32; 4]));
    if std::env::var_os(PANIC_TEST_CHILD).is_some() {
        logging::setup().unwrap();
        shutdown_drains_a_cancelled_submission_decoder().await;
        cancelled_replay_holds_its_permit(id).await;
        let processor = processor();
        let Err(error) = processor.decode_submission(|| panic!("private panic payload")).await
        else {
            panic!("decoder unexpectedly succeeded");
        };
        assert_eq!(error.code(), Code::Internal);
        assert_eq!(error.message(), "Private submission decoding failed");
        let error = processor
            .run_replay(id, async { panic!("private panic payload") })
            .await
            .unwrap_err();
        assert_eq!(error.code(), Code::Internal);
        assert_eq!(error.message(), "Private processing task failed");
        return;
    }

    // Exercise the binary's global tracing subscriber and panic hook in an isolated process.
    let fallback = worker_log("off");
    let mut locations: Vec<_> = fallback
        .lines()
        .filter_map(|line| line.strip_prefix("ERROR Private processor panicked at "))
        .collect();
    assert_eq!(locations.len(), 4, "{fallback}");
    for location in &locations {
        let line = location.strip_prefix("tests.rs:").unwrap();
        assert!(line.parse::<u32>().is_ok_and(|n| n > 0));
    }
    assert!(!fallback.contains("panic=true"), "{fallback}");
    let errors = worker_log("error");
    let mut traced: Vec<_> = errors
        .lines()
        .filter(|line| {
            line.contains("Private processor panic") && field(line, "panic") == Some("true")
        })
        .map(|line| field(line, "error").expect("missing panic location"))
        .collect();
    traced.sort_unstable();
    locations.sort_unstable();
    assert_eq!(traced, locations, "{errors}");
    let log = worker_log("warn");
    let id = id.to_string();
    for (event, operation, transaction) in [
        ("Private submission decoding failed", "submission", None),
        ("Private processing task failed", "replay", Some(id.as_str())),
    ] {
        let events: Vec<_> = log.lines().filter(|line| line.contains(event)).collect();
        assert_eq!(events.len(), 2, "{log}");
        for line in events {
            assert_eq!(field(line, "operation.name"), Some(operation), "{line}");
            assert_eq!(field(line, "error.kind"), Some("panic"), "{line}");
            assert_eq!(field(line, "transaction.id"), transaction, "{line}");
        }
    }
}

fn field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    line.split_ascii_whitespace()
        .filter_map(|token| token.split_once('='))
        .find_map(|(name, value)| {
            let name = name
                .strip_prefix("\x1b[")
                .and_then(|s| s.split_once('m'))
                .map_or(name, |(_, name)| name);
            // The worker fields are single tokens. Strip quotes only when both are present.
            let unquoted = value.strip_prefix('"').and_then(|s| s.strip_suffix('"'));
            (name == key).then_some(unquoted.unwrap_or(value))
        })
}

#[test]
fn worker_fields_require_a_complete_value() {
    for raw in [
        r#"operation.name="replay failed" error.kind="panic""#,
        "\x1b[2;37moperation.name\x1b[0m: \"replay failed\" | error.kind: \"panic\"",
    ] {
        let valid = normalize_log(&raw.replace("replay failed", "replay"));
        assert_eq!(field(&valid, "operation.name"), Some("replay"));
        let invalid = normalize_log(raw);
        assert_ne!(field(&invalid, "operation.name"), Some("replay"));
        assert_eq!(field(&invalid, "error.kind"), Some("panic"));
    }
}

fn worker_log(filter: &str) -> String {
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "tests::cancelled_workers_report_only_public_metadata", "--nocapture"])
        .env(PANIC_TEST_CHILD, "1")
        .env("MIDEN_STDOUT_FILTER", filter)
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    let log = String::from_utf8(output.stderr).unwrap();
    assert!(output.status.success(), "{log}");
    assert!(!log.contains("private panic payload"));
    assert!(!String::from_utf8_lossy(&output.stdout).contains("private panic payload"));
    normalize_log(&log)
}

// Normalize the compact and tracing-forest renderers.
fn normalize_log(log: &str) -> String {
    log.replace("\x1b[0m", "").replace(": ", "=")
}

async fn shutdown_drains_a_cancelled_submission_decoder() {
    let processor = processor();
    let (started, running) = tokio::sync::oneshot::channel();
    let (release, blocked) = tokio::sync::oneshot::channel();
    let decode = move || {
        started.send(()).unwrap();
        blocked.blocking_recv().unwrap();
        panic!("private panic payload")
    };
    tokio::select! {
        _ = processor.decode_submission(decode) => panic!("decoder returned before release"),
        ready = running => ready.unwrap(),
    }
    drain(processor, release).await;
}

async fn cancelled_replay_holds_its_permit(id: TransactionId) {
    let processor = processor();
    let permits = Arc::clone(&processor.permits);
    let available = permits.available_permits();
    let (started, running) = tokio::sync::oneshot::channel();
    let (release, blocked) = tokio::sync::oneshot::channel();
    let work = async move {
        miden_node_tracing::spawn::spawn_blocking_in_current_span(move || {
            started.send(()).unwrap();
            blocked.blocking_recv().unwrap();
        })
        .await
        .unwrap();
        panic!("private panic payload")
    };
    // Drop the request future only after the worker has entered the blocking section.
    tokio::select! {
        result = processor.run_replay(id, work) => panic!("{result:?}"),
        ready = running => ready.unwrap(),
    }
    assert_eq!(permits.available_permits(), available - 1);
    drain(processor, release).await;
    assert_eq!(permits.available_permits(), available);
}

async fn drain(processor: PrivateProcessor, release: tokio::sync::oneshot::Sender<()>) {
    let replays = processor.replays.clone();
    let (_client, stop, server) = start(processor).await;
    stop.send(()).unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while !replays.is_closed() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("shutdown must stop accepting replays");
    assert!(!server.is_finished());
    release.send(()).unwrap();
    server.await.unwrap().unwrap();
}

#[test]
fn rejects_reused_key_material() {
    let bytes = [7; 32];
    let error = PrivateProcessor::new(
        Word::empty(),
        SigningKey::read_from_bytes(&bytes).unwrap(),
        KeyExchangeKey::read_from_bytes(&bytes).unwrap(),
        operator_key().sealing_bundle(),
    )
    .err()
    .expect("identical keys must fail");
    assert_eq!(error.to_string(), "use distinct signing and encryption keys");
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
    assert_eq!(error.message(), "Invalid transaction: transaction could not be re-executed");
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
