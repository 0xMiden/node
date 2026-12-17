use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use miden_node_proto::domain::encryption::{
    TransactionEncryptionKeyInfo,
    TransactionEncryptionScheme,
    transaction_inputs_associated_data,
};
use miden_node_proto::generated::server::miden_validator_v1_validator_service;
use miden_node_proto::{BuildUnchecked, DecodeMessage, generated as proto};
use miden_node_store::GenesisState;
use miden_node_store::state::State;
use miden_node_utils::clap::StorageOptions;
use miden_node_utils::genesis::GenesisBlock;
use miden_node_utils::shutdown::CancellationToken;
use miden_protocol::asset::AssetId;
use miden_protocol::block::{BlockNumber, FeeParameters, ValidatorConfig};
use miden_protocol::crypto::dsa::ecdsa_k256_keccak::SigningKey;
use miden_protocol::crypto::dsa::eddsa_25519_sha512::KeyExchangeKey;
use miden_protocol::crypto::ies::{SealedMessage, UnsealingKey};
use miden_protocol::protocol_config::ProtocolConfig;
use miden_protocol::transaction::{TransactionId, TransactionInputs, TransactionVerifier};
use miden_protocol::utils::serde::{Deserializable, Serializable};
use miden_protocol::{MIN_PROOF_SECURITY_LEVEL, Word};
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
    validator.reject_transaction.store(true, Ordering::SeqCst);
    State::bootstrap(genesis, directory.path()).await.unwrap();
    let shutdown = CancellationToken::new();
    let (state, mut writer, mut proof_writer, writer_task) =
        State::load(directory.path(), StorageOptions::default())
            .await
            .unwrap()
            .start(shutdown.clone());
    let (url, server) = validator.clone().serve(shutdown.clone()).await;
    let validator_urls = vec![url];
    let account_file = mock_collection_account();
    let mut account = account_file.account().clone();
    account.set_nonce(ONE).unwrap();
    assert!(!collector_is_deployed(&state, &account).await.unwrap());

    assert!(
        Box::pin(deploy_fee_collector(
            &state,
            &mut writer,
            &mut proof_writer,
            account_file.clone(),
            validator_urls[0].clone(),
            validator_urls.clone(),
            validator_timeouts(Duration::from_secs(30)),
            miden_node_utils::grpc::DEFAULT_MAX_DECODING_MESSAGE_SIZE
        ))
        .await
        .is_err()
    );
    assert_eq!(state.committed_tip(), BlockNumber::GENESIS);
    assert_eq!(state.proven_tip(), BlockNumber::GENESIS);

    validator.reject_transaction.store(false, Ordering::SeqCst);
    Box::pin(deploy_fee_collector(
        &state,
        &mut writer,
        &mut proof_writer,
        account_file.clone(),
        validator_urls[0].clone(),
        validator_urls.clone(),
        validator_timeouts(Duration::from_secs(30)),
        miden_node_utils::grpc::DEFAULT_MAX_DECODING_MESSAGE_SIZE,
    ))
    .await
    .unwrap();
    assert_eq!(state.committed_tip(), BlockNumber::GENESIS.child());
    assert_eq!(state.proven_tip(), state.committed_tip());
    assert!(state.load_proof(state.proven_tip()).await.unwrap().is_some());
    assert!(collector_is_deployed(&state, &account).await.unwrap());
    assert_eq!(account.nonce(), ONE);
    assert!(account.vault().is_empty());
    assert_eq!(validator.transactions.lock().unwrap().len(), 1);
    validator.reject_transaction.store(true, Ordering::SeqCst);
    Box::pin(deploy_fee_collector(
        &state,
        &mut writer,
        &mut proof_writer,
        account_file,
        validator_urls[0].clone(),
        validator_urls.clone(),
        validator_timeouts(Duration::from_secs(30)),
        miden_node_utils::grpc::DEFAULT_MAX_DECODING_MESSAGE_SIZE,
    ))
    .await
    .unwrap();
    assert_eq!(state.committed_tip(), BlockNumber::GENESIS.child());
    assert_eq!(state.proven_tip(), state.committed_tip());
    assert_eq!(validator.transactions.lock().unwrap().len(), 1);
    validator.reject_transaction.store(false, Ordering::SeqCst);
    let replacement = mock_collection_account();
    assert_ne!(replacement.account().id(), account.id());
    Box::pin(deploy_fee_collector(
        &state,
        &mut writer,
        &mut proof_writer,
        replacement.clone(),
        validator_urls[0].clone(),
        validator_urls,
        validator_timeouts(Duration::from_secs(30)),
        miden_node_utils::grpc::DEFAULT_MAX_DECODING_MESSAGE_SIZE,
    ))
    .await
    .unwrap();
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
        Duration::from_secs(30),
        Box::pin(deploy_fee_collector(
            &state,
            &mut writer,
            &mut proof_writer,
            mock_collection_account(),
            urls[1].clone(),
            urls,
            validator_timeouts(Duration::from_secs(1)),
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deployment_expiring_during_replay_never_reaches_storage() -> anyhow::Result<()> {
    use miden_node_proto::clients::ValidatorClient;
    use miden_node_proto::domain::encryption::TrustedTransactionEncryptionState;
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

    let mut validator = Validator::new(signer, header.commitment());
    let pause = Arc::new(tokio::sync::Barrier::new(2));
    validator.pause_replay = Some(Arc::clone(&pause));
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
        TrustedTransactionEncryptionState::new(
            header.commitment(),
            header.validator_config().keys(),
        ),
    );
    let advance = async {
        pause.wait().await;
        while state.committed_tip() < tx.expiration_block_num() {
            let (header, body, signatures, _) = chain.prove_next_block()?.into_parts();
            writer.apply_block(SignedBlock::new(header, body, signatures)?, None).await?;
        }
        pause.wait().await;
        anyhow::Ok(())
    };
    let expect_expiration = async {
        let error = validate.await.unwrap_err();
        anyhow::ensure!(
            matches!(error.downcast_ref::<crate::RecordSubmissionError>(),
            Some(crate::RecordSubmissionError::Expired { expired_at, limit })
            if *expired_at == tx.expiration_block_num() && *limit == state.committed_tip()),
            "{error:?}"
        );
        anyhow::Ok(())
    };
    Box::pin(tokio::time::timeout(timeout, async {
        tokio::try_join!(expect_expiration, advance)
    }))
    .await??;
    assert!(validator.transactions.lock().unwrap().is_empty());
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
    pause_replay: Option<Arc<tokio::sync::Barrier>>,
    signer: SigningKey,
    genesis: Word,
    encryption_secret: KeyExchangeKey,
    transactions: Arc<Mutex<BTreeSet<TransactionId>>>,
    reject_transaction: Arc<AtomicBool>,
    unavailable: bool,
}

impl Validator {
    fn new(signer: SigningKey, genesis: Word) -> Self {
        Self {
            pause_replay: None,
            signer,
            genesis,
            encryption_secret: KeyExchangeKey::read_from_bytes(&[7; 32]).unwrap(),
            transactions: Arc::new(Mutex::new(BTreeSet::new())),
            reject_transaction: Arc::new(AtomicBool::new(false)),
            unavailable: false,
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
    type Input = ();
    type Output = proto::submission::TransactionEncryptionKey;

    fn decode(
        _request: proto::miden::validator::v1::EndorseTransactionEncryptionKeyRequest,
    ) -> tonic::Result<Self::Input> {
        Ok(())
    }

    fn encode(
        output: Self::Output,
    ) -> tonic::Result<proto::miden::validator::v1::EndorseTransactionEncryptionKeyResponse> {
        Ok(proto::miden::validator::v1::EndorseTransactionEncryptionKeyResponse {
            attestation: output.attestations.into_iter().next(),
        })
    }

    async fn handle(
        &self,
        (): Self::Input,
        _metadata: &MetadataMap,
        _extensions: &Extensions,
    ) -> tonic::Result<Self::Output> {
        if self.unavailable {
            return Err(tonic::Status::unavailable("validator is unavailable"));
        }
        let mut key = proto::submission::TransactionEncryptionKey {
            scheme: TransactionEncryptionScheme::X25519XChaCha20Poly1305.as_i32(),
            key_id: vec![1],
            public_key: self.encryption_secret.public_key().to_bytes(),
            attestations: vec![],
            next_key: None,
        };
        let info = TransactionEncryptionKeyInfo {
            scheme: TransactionEncryptionScheme::X25519XChaCha20Poly1305,
            key_id: key.key_id.clone(),
            public_key: key.public_key.clone(),
            next_key: None,
        };
        key.attestations.push(proto::submission::ValidatorKeyAttestation {
            validator_public_key: Some(self.signer.public_key().into()),
            signature: Some(self.signer.sign(info.attestation_commitment(self.genesis)).into()),
        });
        Ok(key)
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
        if self.reject_transaction.load(Ordering::SeqCst) {
            return Err(tonic::Status::invalid_argument("transaction rejected"));
        }
        assert!(input.result.is_some());
        let transaction =
            input.transaction.unwrap().decode_fields().unwrap().build_unchecked().unwrap();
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

#[tonic::async_trait]
impl wire::private_processor_service_server::PrivateProcessorService for Validator {
    async fn get_transaction_encryption_key(
        &self,
        _: tonic::Request<wire::GetTransactionEncryptionKeyRequest>,
    ) -> tonic::Result<tonic::Response<wire::GetTransactionEncryptionKeyResponse>> {
        Ok(tonic::Response::new(wire::GetTransactionEncryptionKeyResponse {
            key: Some(
                miden_validator_v1_validator_service::EndorseTransactionEncryptionKey::handle(
                    self,
                    (),
                    &MetadataMap::new(),
                    &Extensions::new(),
                )
                .await?,
            ),
        }))
    }
    async fn process_private_transaction(
        &self,
        request: tonic::Request<wire::ProcessPrivateTransactionRequest>,
    ) -> tonic::Result<tonic::Response<wire::ProcessPrivateTransactionResponse>> {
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
        let plaintext = UnsealingKey::X25519XChaCha20Poly1305(self.encryption_secret.clone())
            .unseal_bytes_with_associated_data(
                SealedMessage::read_from_bytes(&sealed.ciphertext).unwrap(),
                &associated_data,
            )
            .unwrap();
        let inputs = miden_node_persistence::decode::<TransactionInputs>(&plaintext).unwrap();
        assert!(inputs.account().is_new());
        assert_eq!(inputs.account().id(), transaction.account_id());
        assert!(transaction.input_notes().is_empty());
        assert!(transaction.output_notes().is_empty());
        // Batch proving settles any remaining precompile work.
        let _outcome =
            TransactionVerifier::new(MIN_PROOF_SECURITY_LEVEL).verify(&transaction).unwrap();

        if let Some(pause) = &self.pause_replay {
            pause.wait().await;
            pause.wait().await;
        }
        Ok(tonic::Response::new(wire::ProcessPrivateTransactionResponse {
            result: Some(miden_node_private_record::test_signed_record(
                &transaction,
                self.genesis,
                1,
                1,
            )),
        }))
    }
    async fn sync_confirmed_code(
        &self,
        _: tonic::Request<wire::SyncConfirmedCodeRequest>,
    ) -> tonic::Result<tonic::Response<wire::SyncConfirmedCodeResponse>> {
        Ok(tonic::Response::new(wire::SyncConfirmedCodeResponse {}))
    }
    async fn set_pending_code(
        &self,
        _: tonic::Request<wire::SetPendingCodeRequest>,
    ) -> tonic::Result<tonic::Response<wire::SetPendingCodeResponse>> {
        Ok(tonic::Response::new(wire::SetPendingCodeResponse {}))
    }
    async fn status(
        &self,
        _: tonic::Request<wire::StatusRequest>,
    ) -> tonic::Result<tonic::Response<wire::StatusResponse>> {
        Err(tonic::Status::unimplemented("unused"))
    }
}
