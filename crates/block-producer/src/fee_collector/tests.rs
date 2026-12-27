use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use miden_node_private_record::{
    LocalX25519TransactionInputDecrypter,
    PrivateRecordChainId,
    PrivateRecordSealer,
    SignedPrivateRecord,
    test_operator_with_other_shares,
};
use miden_node_proto::domain::encryption::{
    TransactionEncryptionScheme,
    TrustedTransactionEncryptionState,
    transaction_inputs_associated_data,
};
use miden_node_proto::generated::server::miden_validator_v1_validator_service;
use miden_node_proto::{BuildUnchecked, DecodeMessage, VerifyWith, generated as proto};
use miden_node_store::GenesisState;
use miden_node_store::state::State;
use miden_node_utils::clap::StorageOptions;
use miden_node_utils::genesis::GenesisBlock;
use miden_node_utils::shutdown::CancellationToken;
use miden_protocol::Word;
use miden_protocol::asset::AssetId;
use miden_protocol::block::{BlockNumber, FeeParameters, ValidatorConfig};
use miden_protocol::crypto::dsa::ecdsa_k256_keccak::SigningKey;
use miden_protocol::crypto::dsa::eddsa_25519_sha512::KeyExchangeKey;
use miden_protocol::protocol_config::ProtocolConfig;
use miden_protocol::transaction::{TransactionId, TransactionInputs};
use miden_protocol::utils::serde::Deserializable;
use tokio::net::TcpListener;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::codegen::http::Extensions;
use tonic::metadata::MetadataMap;
use url::Url;

use super::*;
use crate::test_utils::{mock_collection_account, mock_native_faucet};

#[tokio::test(flavor = "multi_thread")]
async fn collector_deployment_proves_the_block_and_supports_a_new_collector() {
    let directory = tempfile::tempdir().unwrap();
    let signer = SigningKey::new();
    let genesis = genesis_with_faucet(std::slice::from_ref(&signer), 1);
    let validator = Validator::new(signer, genesis.inner().header().commitment());
    validator.tamper_result.store(true, Ordering::SeqCst);
    State::bootstrap(genesis, directory.path()).await.unwrap();
    let shutdown = CancellationToken::new();
    let (state, mut writer, mut proof_writer, writer_task) =
        State::load(directory.path(), StorageOptions::default())
            .await
            .unwrap()
            .start(shutdown.clone());
    let (url, server) = validator.clone().serve(shutdown.clone()).await;
    let mut deploy = async |account_file| {
        Box::pin(deploy_fee_collector(
            &state,
            &mut writer,
            &mut proof_writer,
            account_file,
            url.clone(),
            vec![url.clone()],
            validator_timeouts(Duration::from_secs(30)),
            miden_node_utils::grpc::DEFAULT_MAX_DECODING_MESSAGE_SIZE,
        ))
        .await
    };
    let account_file = mock_collection_account();
    let mut account = account_file.account().clone();
    account.set_nonce(ONE).unwrap();
    assert!(!collector_is_deployed(&state, &account).await.unwrap());

    let error = deploy(account_file.clone()).await.unwrap_err();
    let crate::RecordSubmissionError::Validator(status) = error.downcast().unwrap() else {
        panic!("expected a validator rejection");
    };
    assert_eq!(status.code(), tonic::Code::InvalidArgument);
    assert_eq!(status.message(), "invalid private processor signature");
    assert_eq!(validator.replay_calls.load(Ordering::SeqCst), 1);
    assert!(validator.transactions.lock().unwrap().is_empty());
    assert_eq!(state.committed_tip(), BlockNumber::GENESIS);
    assert_eq!(state.proven_tip(), BlockNumber::GENESIS);

    validator.tamper_result.store(false, Ordering::SeqCst);
    deploy(account_file.clone()).await.unwrap();
    assert_eq!(state.committed_tip(), BlockNumber::GENESIS.child());
    assert_eq!(state.proven_tip(), state.committed_tip());
    assert!(state.load_proof(state.proven_tip()).await.unwrap().is_some());
    assert!(collector_is_deployed(&state, &account).await.unwrap());
    assert_eq!(account.nonce(), ONE);
    assert!(account.vault().is_empty());
    assert_eq!(validator.transactions.lock().unwrap().len(), 1);
    validator.tamper_result.store(true, Ordering::SeqCst);
    deploy(account_file).await.unwrap();
    assert_eq!(state.committed_tip(), BlockNumber::GENESIS.child());
    assert_eq!(state.proven_tip(), state.committed_tip());
    assert_eq!(validator.transactions.lock().unwrap().len(), 1);
    validator.tamper_result.store(false, Ordering::SeqCst);
    let replacement = mock_collection_account();
    assert_ne!(replacement.account().id(), account.id());
    deploy(replacement.clone()).await.unwrap();
    assert_eq!(state.committed_tip(), BlockNumber::GENESIS.child().child());
    assert_eq!(state.proven_tip(), state.committed_tip());
    assert!(state.load_proof(state.proven_tip()).await.unwrap().is_some());
    let (mut replacement, _) = replacement.into_parts();
    replacement.set_nonce(ONE).unwrap();
    assert!(collector_is_deployed(&state, &replacement).await.unwrap());
    assert!(collector_is_deployed(&state, &account).await.unwrap());
    assert_eq!(validator.transactions.lock().unwrap().len(), 2);

    shutdown.cancel();
    server.await.unwrap();
    writer.stop(writer_task).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn altered_processor_key_prevents_deployment_before_replay() -> anyhow::Result<()> {
    let directory = tempfile::tempdir()?;
    let signer = SigningKey::new();
    let genesis = genesis_with_faucet(std::slice::from_ref(&signer), 1);
    let mut validator = Validator::new(signer, genesis.inner().header().commitment());
    validator.tamper_key = true;
    State::bootstrap(genesis, directory.path()).await?;
    let shutdown = CancellationToken::new();
    let (state, mut writer, mut proof_writer, writer_task) =
        State::load(directory.path(), StorageOptions::default())
            .await?
            .start(shutdown.clone());
    let (url, server) = validator.clone().serve(shutdown.clone()).await;
    let error = Box::pin(deploy_fee_collector(
        &state,
        &mut writer,
        &mut proof_writer,
        mock_collection_account(),
        url.clone(),
        vec![url],
        validator_timeouts(Duration::from_secs(30)),
        miden_node_utils::grpc::DEFAULT_MAX_DECODING_MESSAGE_SIZE,
    ))
    .await
    .unwrap_err()
    .downcast::<tonic::Status>()?;
    assert_eq!(error.code(), tonic::Code::Unavailable);
    assert_eq!(error.message(), "no validator returned a trusted transaction encryption key");
    assert_eq!(validator.replay_calls.load(Ordering::SeqCst), 0);
    assert!(validator.transactions.lock().unwrap().is_empty());
    assert_eq!(state.committed_tip(), BlockNumber::GENESIS);
    assert_eq!(state.proven_tip(), BlockNumber::GENESIS);
    shutdown.cancel();
    server.await?;
    writer.stop(writer_task).await;
    Ok(())
}

#[tokio::test]
async fn endorsement_failures_report_the_endpoint_only_in_diagnostics() -> anyhow::Result<()> {
    use std::io::{BufRead, BufReader};

    use miden_node_proto::clients::ValidatorClient;
    use tracing_subscriber::util::SubscriberInitExt;

    let directory = tempfile::tempdir()?;
    let signer = SigningKey::new();
    let genesis = genesis_with_faucet(std::slice::from_ref(&signer), 1);
    let commitment = genesis.inner().header().commitment();
    State::bootstrap(genesis, directory.path()).await?;
    let (state, _writer, _proof_writer) = State::for_tests(directory.path()).await;
    let mut failed = Validator::new(signer.clone(), commitment);
    failed.unavailable = true;
    let mut missing = Validator::new(signer, commitment);
    missing.omit_attestation = true;
    let retired = Validator::new(SigningKey::new(), commitment);
    let key = retired.encryption_key();
    let shutdown = CancellationToken::new();
    let mut servers = Vec::new();
    let mut clients = Vec::new();
    let mut endpoints = Vec::new();
    for validator in [failed, missing, retired] {
        let (url, server) = validator.serve(shutdown.clone()).await;
        servers.push(server);
        endpoints.push(url.to_string());
        clients.push(ValidatorClient::new(
            url,
            Duration::from_secs(10),
            miden_node_utils::grpc::DEFAULT_MAX_DECODING_MESSAGE_SIZE,
        )?);
    }
    let log = tempfile::NamedTempFile::new()?;
    let status = {
        let _guard = tracing_subscriber::fmt()
            .json()
            .with_max_level(miden_node_tracing::Level::WARN)
            .with_writer(log.reopen()?)
            .finish()
            .set_default();
        crate::endorse_encryption_key(&state, &clients, key, commitment, None)
            .await
            .unwrap_err()
    };
    shutdown.cancel();
    for server in servers {
        server.await?;
    }
    assert_eq!(status.code(), tonic::Code::Unavailable);
    assert_eq!(status.message(), "no validator returned a trusted transaction encryption key");
    let mut warnings = Vec::new();
    for line in BufReader::new(log.reopen()?).lines() {
        let event: serde_json::Value = serde_json::from_str(&line?)?;
        if event["target"] == "miden::production" && event["level"] == "WARN" {
            warnings.push(event["fields"].clone());
        }
    }
    let failures = [
        (
            "Validator endorsement request failed",
            Some(tonic::Status::unavailable("validator is unavailable").to_string()),
        ),
        ("Validator omitted its endorsement", None),
        (
            "Invalid validator endorsement",
            Some("transaction encryption key has no attestation from a trusted validator".into()),
        ),
    ];
    assert_eq!(warnings.len(), failures.len(), "{warnings:?}");
    for (endpoint, (message, error)) in endpoints.into_iter().zip(failures) {
        let event = warnings.iter().find(|fields| fields["message"] == message).unwrap();
        assert_eq!(event["dependency.endpoint"], endpoint);
        assert_eq!(event["error"].as_str(), error.as_deref());
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn collector_deployment_uses_a_quorum_with_the_first_validator_unavailable() {
    let directory = tempfile::tempdir().unwrap();
    let signers = [SigningKey::new(), SigningKey::new(), SigningKey::new()];
    let genesis = genesis_with_faucet(&signers, 2);
    let commitment = genesis.inner().header().commitment();
    let config = genesis.inner().header().validator_config().clone();
    State::bootstrap(genesis, directory.path()).await.unwrap();
    let shutdown = CancellationToken::new();
    let (state, mut writer, mut proof_writer, writer_task) =
        State::load(directory.path(), StorageOptions::default())
            .await
            .unwrap()
            .start(shutdown.clone());
    let mut urls = Vec::new();
    let mut servers = Vec::new();
    let mut validators = Vec::new();
    for (index, signer) in signers.into_iter().enumerate() {
        let mut validator = Validator::new(signer, commitment);
        validator.unavailable = index == 0;
        let (url, server) = validator.clone().serve(shutdown.clone()).await;
        urls.push(url);
        servers.push(server);
        validators.push(validator);
    }

    tokio::time::timeout(
        Duration::from_secs(90),
        Box::pin(deploy_fee_collector(
            &state,
            &mut writer,
            &mut proof_writer,
            mock_collection_account(),
            urls[1].clone(),
            urls,
            // The processor verifies a proof and replays the transaction within this deadline.
            validator_timeouts(Duration::from_secs(10)),
            miden_node_utils::grpc::DEFAULT_MAX_DECODING_MESSAGE_SIZE,
        )),
    )
    .await
    .unwrap()
    .unwrap();

    assert_eq!(state.committed_tip(), BlockNumber::from(1));
    assert_eq!(state.proven_tip(), BlockNumber::from(1));
    let (header, signatures) = state
        .read(|view| view.select_block_header_and_signatures(1.into()))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(signatures.len(), 2);
    signatures.verify_against(header.commitment(), &config).unwrap();
    assert!(validators[0].transactions.lock().unwrap().is_empty());
    assert_eq!(validators[1].transactions.lock().unwrap().len(), 1);
    assert_eq!(validators[2].transactions.lock().unwrap().len(), 1);

    shutdown.cancel();
    for server in servers {
        server.await.unwrap();
    }
    writer.stop(writer_task).await;
}

#[derive(Clone, Copy)]
enum ChainChange {
    ExpireDuringReplay,
    RetireEndorser,
    ActivateEndorser,
}

#[rstest::rstest]
#[case::expiration(ChainChange::ExpireDuringReplay)]
#[case::retired(ChainChange::RetireEndorser)]
#[case::replacement(ChainChange::ActivateEndorser)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deployment_uses_current_chain_state(#[case] change: ChainChange) -> anyhow::Result<()> {
    use miden_node_proto::clients::ValidatorClient;
    use miden_protocol::block::SignedBlock;
    use miden_testing::MockChain;

    let signer = SigningKey::new();
    let mut chain = MockChain::builder()
        .validator_signing_keys(vec![signer.clone()])
        .verification_base_fee(0)
        .build()?;
    let directory = tempfile::tempdir()?;
    let header = chain.genesis_block_header();
    let (genesis, body, ..) = chain.latest_block().into_parts();
    State::bootstrap_mock_genesis(
        GenesisBlock::new(
            SignedBlock::new(genesis, body, miden_protocol::block::BlockSignatures::new(vec![])?)?,
            chain.protocol_config().clone(),
        )?,
        directory.path(),
        chain.code_registry(),
    )
    .await?;
    let (state, mut writer, _proof_writer) = State::for_tests(directory.path()).await;
    let account = mock_collection_account();
    let builder = FeeCollectorTransactionBuilder::new(account.account().id(), account)?;
    let executed = Box::pin(builder.execute(
        Vec::new(),
        header.clone(),
        chain.protocol_config().clone(),
        chain.latest_partial_blockchain(),
        &state,
    ))
    .await?;
    let inputs = executed.executed_transaction().tx_inputs().clone();
    let tx = FeeCollectorTransactionBuilder::prove(executed)?;

    let replacement = SigningKey::new();
    let endorser = match change {
        ChainChange::ActivateEndorser => replacement.clone(),
        _ => signer,
    };
    let mut validator = Validator::new(endorser, header.commitment());
    let pause = Arc::new(tokio::sync::Barrier::new(2));
    match change {
        ChainChange::ExpireDuringReplay => validator.pause_replay = Some(Arc::clone(&pause)),
        _ => validator.pause_endorsement = Some(Arc::clone(&pause)),
    }
    let shutdown = CancellationToken::new();
    let (url, server) = validator.clone().serve(shutdown.clone()).await;
    let timeout = Duration::from_secs(60);
    let size = miden_node_utils::grpc::DEFAULT_MAX_DECODING_MESSAGE_SIZE;
    let processor = crate::Processor::new(url.clone(), timeout, size)?;
    let clients = [ValidatorClient::new(url, timeout, size)?];
    let validate = crate::transaction_validation::validate_transaction(
        &state,
        &processor,
        &clients,
        timeout,
        &tx,
        &inputs,
        header.commitment(),
    );
    let advance = async {
        pause.wait().await;
        if matches!(change, ChainChange::ExpireDuringReplay) {
            while state.committed_tip() < tx.expiration_block_num() {
                let (header, body, signatures, _) = chain.prove_next_block()?.into_parts();
                writer.apply_block(SignedBlock::new(header, body, signatures)?, None).await?;
            }
        } else {
            let (header, body, signatures, _) = chain
                .prove_next_block_with_validator_config_rotation(vec![replacement])?
                .into_parts();
            writer.apply_block(SignedBlock::new(header, body, signatures)?, None).await?;
        }
        pause.wait().await;
        anyhow::Ok(())
    };
    let (result, advanced) =
        Box::pin(tokio::time::timeout(timeout, async { tokio::join!(validate, advance) })).await?;
    advanced?;
    match change {
        ChainChange::ActivateEndorser => result?,
        ChainChange::RetireEndorser => {
            let status = result.unwrap_err().downcast::<tonic::Status>()?;
            assert_eq!(status.code(), tonic::Code::Unavailable);
            assert_eq!(
                status.message(),
                "no validator returned a trusted transaction encryption key"
            );
        },
        ChainChange::ExpireDuringReplay => {
            let error = result.unwrap_err();
            assert!(
                matches!(error.downcast_ref::<crate::RecordSubmissionError>(),
                Some(crate::RecordSubmissionError::Expired { expired_at, limit })
                if *expired_at == tx.expiration_block_num() && *limit == state.committed_tip()),
                "{error:?}"
            );
        },
    }
    let expected = if matches!(change, ChainChange::ActivateEndorser) {
        BTreeSet::from([tx.id()])
    } else {
        BTreeSet::new()
    };
    assert_eq!(*validator.transactions.lock().unwrap(), expected);
    shutdown.cancel();
    server.await?;
    Ok(())
}

/// Default validator deadlines with the given total timeout.
fn validator_timeouts(total: Duration) -> crate::ValidatorTimeouts {
    crate::ValidatorTimeouts { total, ..Default::default() }
}

fn genesis_with_faucet(signers: &[SigningKey], quorum: u16) -> GenesisBlock {
    let faucet = mock_native_faucet();
    let config = ProtocolConfig::current(AssetId::new_fungible(faucet.id())).unwrap();
    GenesisState::new(
        vec![faucet],
        FeeParameters::new(1),
        1,
        ValidatorConfig::new(signers.iter().map(SigningKey::public_key).collect(), quorum).unwrap(),
        config,
    )
    .into_block()
    .unwrap()
}

/// Signs blocks only after it accepts their transactions and decrypts their execution inputs.
#[derive(Clone)]
struct Validator {
    pause_endorsement: Option<Arc<tokio::sync::Barrier>>,
    pause_replay: Option<Arc<tokio::sync::Barrier>>,
    signer: SigningKey,
    genesis: Word,
    decrypter: Arc<LocalX25519TransactionInputDecrypter>,
    tamper_key: bool,
    omit_attestation: bool,
    replay_calls: Arc<AtomicUsize>,
    transactions: Arc<Mutex<BTreeSet<TransactionId>>>,
    tamper_result: Arc<AtomicBool>,
    unavailable: bool,
}

impl Validator {
    fn new(signer: SigningKey, genesis: Word) -> Self {
        Self {
            pause_endorsement: None,
            pause_replay: None,
            signer,
            genesis,
            decrypter: Arc::new(LocalX25519TransactionInputDecrypter::new(
                KeyExchangeKey::read_from_bytes(&[7; 32]).unwrap(),
            )),
            tamper_key: false,
            omit_attestation: false,
            replay_calls: Arc::default(),
            transactions: Arc::new(Mutex::new(BTreeSet::new())),
            tamper_result: Arc::new(AtomicBool::new(false)),
            unavailable: false,
        }
    }

    fn encryption_key(&self) -> proto::submission::TransactionEncryptionKey {
        let mut info = self.decrypter.encryption_key();
        let signer = processor_key();
        let signature = signer.sign(info.attestation_commitment(self.genesis));
        if self.tamper_key {
            info.key_id[0] ^= 1;
        }
        proto::submission::TransactionEncryptionKey {
            scheme: info.scheme.as_i32(),
            key_id: info.key_id,
            public_key: info.public_key,
            attestations: vec![proto::submission::ValidatorKeyAttestation {
                validator_public_key: Some(signer.public_key().into()),
                signature: Some(signature.into()),
            }],
            next_key: None,
        }
    }

    #[expect(deprecated, reason = "Transport tests use the raw processor service.")]
    async fn serve(self, shutdown: CancellationToken) -> (Url, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(
                    wire::private_processor_service_server::PrivateProcessorServiceServer::new(
                        self.clone(),
                    ),
                )
                .add_service(miden_validator_v1_validator_service::service(self))
                .serve_with_incoming_shutdown(
                    TcpListenerStream::new(listener),
                    shutdown.cancelled_owned(),
                )
                .await
                .unwrap();
        });
        (format!("http://{address}").parse().unwrap(), server)
    }
}

#[tonic::async_trait]
impl miden_validator_v1_validator_service::EndorseTransactionEncryptionKey for Validator {
    type Input = proto::submission::TransactionEncryptionKey;
    type Output = Option<proto::submission::ValidatorKeyAttestation>;

    fn decode(
        request: proto::miden::validator::v1::EndorseTransactionEncryptionKeyRequest,
    ) -> tonic::Result<Self::Input> {
        request
            .key
            .ok_or_else(|| tonic::Status::invalid_argument("missing processor key"))
    }

    fn encode(
        output: Self::Output,
    ) -> tonic::Result<proto::miden::validator::v1::EndorseTransactionEncryptionKeyResponse> {
        Ok(proto::miden::validator::v1::EndorseTransactionEncryptionKeyResponse {
            attestation: output,
        })
    }

    async fn handle(
        &self,
        key: Self::Input,
        _metadata: &MetadataMap,
        _extensions: &Extensions,
    ) -> tonic::Result<Self::Output> {
        if self.unavailable {
            return Err(tonic::Status::unavailable("validator is unavailable"));
        }
        if self.omit_attestation {
            return Ok(None);
        }
        if let Some(pause) = &self.pause_endorsement {
            pause.wait().await;
            pause.wait().await;
        }
        let verified = key
            .verify_with(TrustedTransactionEncryptionState::new(
                self.genesis,
                &[processor_key().public_key()],
            ))
            .map_err(|error| tonic::Status::invalid_argument(error.to_string()))?;
        let signature = self.signer.sign(verified.info().attestation_commitment(self.genesis));
        Ok(Some(proto::submission::ValidatorKeyAttestation {
            validator_public_key: Some(self.signer.public_key().into()),
            signature: Some(signature.into()),
        }))
    }
}

#[tonic::async_trait]
impl miden_validator_v1_validator_service::StoreValidatedPrivateRecord for Validator {
    type Input = proto::miden::validator::v1::StoreValidatedPrivateRecordRequest;
    type Output = proto::primitives::PublicKey;

    fn decode(request: Self::Input) -> tonic::Result<Self::Input> {
        Ok(request)
    }

    fn encode(
        key: Self::Output,
    ) -> tonic::Result<proto::miden::validator::v1::StoreValidatedPrivateRecordResponse> {
        Ok(proto::miden::validator::v1::StoreValidatedPrivateRecordResponse {
            validator_public_key: Some(key),
        })
    }

    async fn handle(
        &self,
        input: Self::Input,
        _metadata: &MetadataMap,
        _extensions: &Extensions,
    ) -> tonic::Result<Self::Output> {
        if self.unavailable {
            return Err(tonic::Status::unavailable("validator is unavailable"));
        }
        let signed = SignedPrivateRecord::try_from(input.result.unwrap()).unwrap();
        let transaction =
            input.transaction.unwrap().decode_fields().unwrap().build_unchecked().unwrap();
        signed
            .verify(
                &transaction,
                &[processor_key().public_key()],
                PrivateRecordChainId::new(self.genesis.as_bytes()),
                &PrivateRecordSealer::from_operator_key(&test_operator_with_other_shares()),
            )
            .map_err(|error| tonic::Status::invalid_argument(error.to_string()))?;
        self.transactions.lock().unwrap().insert(transaction.id());
        Ok((&self.signer.public_key()).into())
    }
}

#[tonic::async_trait]
impl miden_validator_v1_validator_service::SignBlock for Validator {
    type Input = proto::miden::validator::v1::SignBlockRequest;
    type Output = proto::miden::validator::v1::SignBlockResponse;

    fn decode(input: Self::Input) -> tonic::Result<Self::Input> {
        Ok(input)
    }

    fn encode(output: Self::Output) -> tonic::Result<Self::Output> {
        Ok(output)
    }

    async fn handle(
        &self,
        input: Self::Input,
        _metadata: &MetadataMap,
        _extensions: &Extensions,
    ) -> tonic::Result<Self::Output> {
        if self.unavailable {
            return Err(tonic::Status::unavailable("validator is unavailable"));
        }
        let proposal = input.decode_fields().unwrap().build_unchecked().unwrap();
        let transactions = self.transactions.lock().unwrap();
        let txs = proposal
            .tx_batches
            .as_slice()
            .iter()
            .flat_map(|batch| batch.transactions().as_slice());
        for tx in txs {
            assert!(transactions.contains(&tx.id()), "block contains an unvalidated transaction");
        }
        let commitment = proposal.block_header.commitment();
        Ok(proto::miden::validator::v1::SignBlockResponse {
            signature: Some(self.signer.sign(commitment).into()),
            block_commitment: Some(commitment.into()),
            public_key: Some(self.signer.public_key().into()),
        })
    }
}

#[tonic::async_trait]
impl miden_validator_v1_validator_service::Status for Validator {
    type Input = ();
    type Output = proto::miden::validator::v1::StatusResponse;

    fn decode(_request: proto::miden::validator::v1::StatusRequest) -> tonic::Result<Self::Input> {
        Ok(())
    }

    fn encode(output: Self::Output) -> tonic::Result<Self::Output> {
        Ok(output)
    }

    async fn handle(
        &self,
        (): Self::Input,
        _metadata: &MetadataMap,
        _extensions: &Extensions,
    ) -> tonic::Result<Self::Output> {
        Err(tonic::Status::unimplemented("unused"))
    }
}

#[tonic::async_trait]
impl miden_validator_v1_validator_service::BlockSubscription for Validator {
    type Input = proto::miden::validator::v1::BlockSubscriptionRequest;
    type Item = proto::miden::validator::v1::BlockSubscriptionResponse;
    type ItemStream = tokio_stream::Empty<tonic::Result<Self::Item>>;

    fn decode(input: Self::Input) -> tonic::Result<Self::Input> {
        Ok(input)
    }

    fn encode(output: Self::Item) -> tonic::Result<Self::Item> {
        Ok(output)
    }

    async fn handle(
        &self,
        _input: Self::Input,
        _metadata: &MetadataMap,
        _extensions: &Extensions,
    ) -> tonic::Result<Self::ItemStream> {
        Err(tonic::Status::unimplemented("unused"))
    }
}

use proto::miden::processor::v1 as wire;

fn processor_key() -> SigningKey {
    SigningKey::read_from_bytes(&[42; 32]).unwrap()
}

#[tonic::async_trait]
impl wire::private_processor_service_server::PrivateProcessorService for Validator {
    async fn get_transaction_encryption_key(
        &self,
        _: tonic::Request<wire::GetTransactionEncryptionKeyRequest>,
    ) -> tonic::Result<tonic::Response<wire::GetTransactionEncryptionKeyResponse>> {
        Ok(tonic::Response::new(wire::GetTransactionEncryptionKeyResponse {
            key: Some(self.encryption_key()),
        }))
    }
    async fn process_private_transaction(
        &self,
        request: tonic::Request<wire::ProcessPrivateTransactionRequest>,
    ) -> tonic::Result<tonic::Response<wire::ProcessPrivateTransactionResponse>> {
        self.replay_calls.fetch_add(1, Ordering::SeqCst);
        let input = request.into_inner().submission.unwrap();
        let submission = input.decode_fields().unwrap().build_unchecked().unwrap();
        let transaction = submission.transaction;
        let sealed = submission.sealed_transaction_inputs;
        let associated_data = transaction_inputs_associated_data(
            TransactionEncryptionScheme::X25519XChaCha20Poly1305.as_u32(),
            &sealed.key_id,
            self.genesis,
            transaction.id(),
        );
        let plaintext = self
            .decrypter
            .decrypt_transaction_inputs(&sealed.ciphertext, &associated_data)
            .await
            .unwrap();
        let inputs = miden_node_persistence::decode::<TransactionInputs>(&plaintext).unwrap();
        assert!(inputs.account().is_new());
        assert_eq!(inputs.account().id(), transaction.account_id());
        assert!(transaction.input_notes().is_empty());
        assert!(transaction.output_notes().is_empty());
        let mut signed = miden_node_private_record::validate_transaction(transaction, inputs)
            .await
            .unwrap()
            .seal_and_sign(
                PrivateRecordChainId::new(self.genesis.as_bytes()),
                &PrivateRecordSealer::from_operator_key(&test_operator_with_other_shares()),
                &processor_key(),
            )
            .unwrap();
        if self.tamper_result.load(Ordering::SeqCst) {
            signed.record[0] ^= 1;
        }

        if let Some(pause) = &self.pause_replay {
            pause.wait().await;
            pause.wait().await;
        }
        Ok(tonic::Response::new(wire::ProcessPrivateTransactionResponse {
            result: Some(signed.into()),
        }))
    }
    async fn status(
        &self,
        _: tonic::Request<wire::StatusRequest>,
    ) -> tonic::Result<tonic::Response<wire::StatusResponse>> {
        Err(tonic::Status::unimplemented("unused"))
    }
}
