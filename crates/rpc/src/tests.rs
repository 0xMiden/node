use std::collections::{BTreeMap, HashMap, HashSet};
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use http::header::{ACCEPT, CONTENT_TYPE};
use http::{Extensions, HeaderMap, HeaderValue};
use miden_node_block_producer::store::get_tx_inputs;
use miden_node_block_producer::{BlockProducerApi, BlockProducerApiConfig};
use miden_node_proto::clients::{
    Builder,
    GrpcClient,
    Interceptor,
    NtxBuilderClient,
    RpcClient,
    RpcV2Client,
    SequencerClient,
    ValidatorClient,
};
use miden_node_proto::domain::sequencer::{TransactionCandidate, TransactionInputs};
use miden_node_proto::generated::miden::node::v1::BlockSubscriptionRequest;
use miden_node_proto::generated::miden::node::v1::node_service_client::NodeServiceClient as ProtoClient;
use miden_node_proto::generated::miden::node::v1::node_service_server::NodeService as Api;
use miden_node_proto::generated::miden::node::v2;
use miden_node_proto::generated::miden::sequencer::v1::sequencer_service_server::SequencerService as SequencerApi;
use miden_node_proto::generated::{self as proto};
use miden_node_proto::server::{
    miden_node_v1_node_service,
    miden_ntx_builder_v1_network_transaction_builder_service,
    miden_validator_v1_validator_service,
};
use miden_node_proto::{BuildUnchecked, DecodeMessage, DecodeMessageExt, Verify};
use miden_node_store::DataDirectory;
use miden_node_store::allowlist::{AccountAllowlist, InvitationCode, InvitationEntry};
use miden_node_store::genesis::GenesisBlock;
use miden_node_store::genesis::config::{GenesisConfig, GenesisInputs};
use miden_node_store::state::State;
use miden_node_tracing::spawn::spawn_blocking_in_current_span;
use miden_node_utils::clap::GrpcOptions;
use miden_node_utils::limiter::{
    QueryParamAccountIdLimit,
    QueryParamLimiter,
    QueryParamNoteIdLimit,
    QueryParamNoteTagLimit,
    QueryParamNullifierPrefixLimit,
    QueryParamProcedureRootLimit,
    QueryParamStorageMapKeyTotalLimit,
    QueryParamStorageMapSlotLimit,
    QueryParamVaultAssetLimit,
};
use miden_node_utils::shutdown::CancellationToken;
use miden_node_utils::testing::{
    build_deferred_transaction_fixture,
    proof_with_missing_deferred_witness,
};
use miden_protocol::Word;
use miden_protocol::account::auth::AuthScheme;
use miden_protocol::account::{
    Account,
    AccountBuilder,
    AccountCodePatch,
    AccountId,
    AccountIdVersion,
    AccountPatch,
    AccountStoragePatch,
    AccountType,
    AccountUpdateDetails,
    AccountVaultPatch,
    AssetCallbackFlag,
};
use miden_protocol::asset::{Asset, AssetId, FungibleAsset};
use miden_protocol::batch::ProposedBatch;
use miden_protocol::block::{
    BlockCodePatch,
    BlockHeader,
    BlockNumber,
    BlockSignatures,
    FeeParameters,
    SignedBlock,
    ValidatorConfig,
    ValidatorSignature,
};
use miden_protocol::crypto::dsa::ecdsa_k256_keccak::SigningKey;
use miden_protocol::crypto::merkle::mmr::Mmr;
use miden_protocol::note::NoteType;
use miden_protocol::protocol_config::ProtocolConfig;
use miden_protocol::testing::account_id::{
    ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET,
    ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET_1,
    ACCOUNT_ID_SENDER,
};
use miden_protocol::testing::noop_auth_component::NoopAuthComponent;
use miden_protocol::transaction::{
    InputNotes,
    OutputNote,
    ProvenTransaction,
    PublicOutputNote,
    PublicTransactionLogs,
    TransactionCodePatch,
    TransactionHeader,
    TransactionLogs,
    TxAccountUpdate,
};
use miden_protocol::utils::serde::Deserializable;
use miden_protocol::vm::ExecutionProof;
use miden_standards::account::auth::{FeeConversionInfo, commit_fee_conversion_info};
use miden_standards::account::wallets::BasicWallet;
use miden_standards::note::TxFeeNote;
use miden_testing::{Auth, MockChain, MockChainBuilder};
use miden_tx::LocalTransactionProver;
use miden_tx_batch::{BatchExecutor, LocalBatchProver};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::task;
use tokio::time::timeout;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::metadata::MetadataMap;
use tonic::{Code, Request};
use url::Url;

use crate::server::RpcBackend;
use crate::server::api::{EncryptionKeyCache, RpcService, SequencerInternalService};
use crate::{AccountAdmission, PreAuthSubmission, Rpc, RpcMode, ValidatorClients};

mod allowlist;
mod error_details;
mod status;
mod sync_account;
mod sync_code_registry;
mod sync_resumption;
mod sync_streams;
mod transaction_logs;
mod vault;

/// Global registry of temp directories. Held for the lifetime of the test binary so that `RocksDB`
/// can always flush on drop regardless of test outcome or drop ordering.
static TEMP_DIRS: std::sync::OnceLock<std::sync::Mutex<Vec<TempDir>>> = std::sync::OnceLock::new();

/// Creates a temp directory, registers it in the global registry, and returns its path.
pub(crate) fn new_tempdir() -> std::path::PathBuf {
    let dir = tempfile::tempdir().expect("tempdir should be created");
    let path = dir.path().to_path_buf();
    TEMP_DIRS
        .get_or_init(|| std::sync::Mutex::new(Vec::new()))
        .lock()
        .unwrap()
        .push(dir);
    path
}

/// A wrapper around the loaded store state and its backing data directory.
pub(crate) struct TestStore {
    pub(crate) state: Arc<State>,
    writer: miden_node_store::state::BlockWriter,
    proof_writer: miden_node_store::state::ProofWriter,
    genesis_commitment: Word,
    data_directory: std::path::PathBuf,
}

struct TestServerGuard(CancellationToken);

impl Drop for TestServerGuard {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

impl TestStore {
    fn admission_commitment(&self) -> Vec<u8> {
        self.state.validator_config().to_commitment().as_bytes().to_vec()
    }

    fn bootstrap_allowlist(&self) -> Arc<AccountAllowlist> {
        let path = DataDirectory::load(self.data_directory.clone())
            .unwrap()
            .allowlist_database_path();
        AccountAllowlist::bootstrap(&path).unwrap();
        Arc::new(AccountAllowlist::load(path).unwrap())
    }

    pub(crate) fn genesis_commitment(&self) -> Word {
        self.genesis_commitment
    }

    async fn fee_asset_id(&self) -> AssetId {
        let header = self.block_header(Some(BlockNumber::GENESIS)).await;
        self.protocol_config(header.protocol_config_commitment())
            .await
            .unwrap()
            .fee_asset_id()
    }

    /// Returns the header stored at `block_num`, or the latest header when `block_num` is `None`.
    async fn block_header(&self, block_num: Option<BlockNumber>) -> BlockHeader {
        self.state
            .read(move |view| view.select_block_header(block_num.unwrap_or(view.block_num())))
            .await
            .unwrap()
            .expect("block header should be stored")
    }

    /// Returns the protocol configuration stored under `commitment`, if any.
    async fn protocol_config(&self, commitment: Word) -> Option<ProtocolConfig> {
        self.state
            .read(move |view| view.select_protocol_config(commitment))
            .await
            .unwrap()
    }

    fn data_directory_path(&self) -> &std::path::Path {
        &self.data_directory
    }

    pub(crate) async fn commit_empty_block(&mut self) {
        let parent = self.block_header(None).await;
        let config = self.protocol_config(parent.protocol_config_commitment()).await.unwrap();
        let block = next_block_with_protocol_config(self, &config).await;
        self.writer.apply_block(block, None).await.unwrap();
    }

    pub(crate) async fn start() -> Self {
        Self::start_with_base_fee(0).await
    }

    async fn start_with_base_fee(verification_base_fee: u32) -> Self {
        let data_directory = new_tempdir();
        let genesis_commitment =
            Self::bootstrap_with_base_fee(&data_directory, verification_base_fee).await;
        let (state, writer, proof_writer) = State::for_tests(&data_directory).await;
        Self {
            state,
            writer,
            proof_writer,
            genesis_commitment,
            data_directory,
        }
    }

    async fn start_from_mock_genesis(chain: &MockChain) -> Self {
        let data_directory = new_tempdir();
        let genesis_commitment = Self::bootstrap_from_mock_genesis(&data_directory, chain).await;
        let (state, writer, proof_writer) = State::for_tests(&data_directory).await;
        Self {
            state,
            writer,
            proof_writer,
            genesis_commitment,
            data_directory,
        }
    }

    async fn bootstrap(path: &std::path::Path) -> Word {
        Self::bootstrap_with_base_fee(path, 0).await
    }

    async fn bootstrap_with_base_fee(path: &std::path::Path, verification_base_fee: u32) -> Word {
        let config = GenesisConfig::default();
        let validator_key = genesis_validator().public_key();
        let validator_config = ValidatorConfig::new(vec![validator_key], 1).unwrap();
        let mut builder = MockChainBuilder::new();
        let funding_account = builder.add_existing_wallet(Auth::basic_ecdsa()).unwrap();
        let native_faucet = builder
            .add_existing_basic_faucet(Auth::basic_ecdsa(), "USDCX", 1_000_000, Some(1_000))
            .unwrap();
        let (genesis_state, _) = config
            .into_state(GenesisInputs {
                native_faucet,
                funding_account,
                fee_parameters: FeeParameters::new(verification_base_fee),
                timestamp: 1_717_344_256,
                validator_config,
            })
            .unwrap();
        let genesis_block =
            genesis_state.clone().into_block().expect("genesis block should be created");
        let genesis_commitment = genesis_block.inner().header().commitment();

        State::bootstrap(genesis_block, path).await.expect("store should bootstrap");

        genesis_commitment
    }

    async fn bootstrap_from_mock_genesis(path: &std::path::Path, chain: &MockChain) -> Word {
        let genesis_block = chain.latest_block();
        let signatures = BlockSignatures::new(Vec::new()).unwrap();
        let signed_block = SignedBlock::new(
            genesis_block.header().clone(),
            genesis_block.body().clone(),
            signatures,
        )
        .expect("mock genesis header and body should be consistent");
        let genesis_block = GenesisBlock::new(signed_block, chain.protocol_config().clone())
            .expect("mock genesis should become a store genesis block after stripping signatures");
        let genesis_commitment = genesis_block.inner().header().commitment();

        State::bootstrap_mock_genesis(genesis_block, path, chain.code_registry())
            .await
            .expect("store should bootstrap from mock genesis");

        genesis_commitment
    }
}

const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

fn genesis_validator() -> SigningKey {
    SigningKey::read_from_bytes(&[7; 32]).unwrap()
}

fn replacement_validator() -> SigningKey {
    SigningKey::read_from_bytes(&[8; 32]).unwrap()
}

/// Creates an existing wallet and an update that increments its nonce.
fn build_test_account(seed: [u8; 32]) -> (Account, AccountPatch) {
    let account = AccountBuilder::new(seed)
        .account_type(AccountType::Public)
        .with_assets(vec![])
        .with_component(BasicWallet)
        .with_component(NoopAuthComponent)
        .build_existing()
        .unwrap();

    let patch = AccountPatch::new(
        account.id(),
        AccountStoragePatch::default(),
        AccountVaultPatch::default(),
        AccountCodePatch::default(),
        Some(account.nonce() + miden_protocol::ONE),
    )
    .unwrap();
    (account, patch)
}

/// Creates a minimal proven transaction for testing.
///
/// This uses a dummy execution proof and is intended for tests that
/// need to test validation logic.
fn build_test_proven_tx(
    account: &Account,
    patch: &AccountPatch,
    genesis: Word,
    fee_asset_id: AssetId,
) -> ProvenTransaction {
    build_test_proven_tx_with_fee(
        account,
        patch,
        genesis,
        Some(FungibleAsset::new(fee_asset_id.faucet_id(), 1).unwrap()),
    )
}

/// Creates a minimal proven transaction, optionally including its canonical fee output note.
fn build_test_proven_tx_with_fee(
    account: &Account,
    patch: &AccountPatch,
    genesis: Word,
    fee: Option<FungibleAsset>,
) -> ProvenTransaction {
    let account_id = account.id();
    let mut updated = account.clone();
    updated.apply_patch(patch).unwrap();
    let account_update = TxAccountUpdate::new(
        account_id,
        account.to_commitment(),
        updated.to_commitment(),
        patch.to_commitment(),
        AccountUpdateDetails::Public(patch.clone()),
    )
    .unwrap();

    let output_notes = fee.map(|asset| fee_output_note(account_id, asset));

    let logs = miden_protocol::transaction::TransactionLogs::default();
    let log_details = miden_protocol::transaction::TransactionLogDetails::Public(logs);

    ProvenTransaction::new(
        account_update,
        Vec::<miden_protocol::transaction::InputNoteCommitment>::new(),
        output_notes,
        0.into(),
        genesis,
        u32::MAX.into(),
        miden_protocol::testing::dummy_execution_proof(),
        log_details,
        TransactionCodePatch::default(),
    )
    .unwrap()
}

#[test]
fn batch_decode_rejects_an_oversized_code_patch_before_proof_verification() {
    use std::fmt::Write;

    use miden_node_proto::errors::IntoV1Status;
    use miden_node_proto::generated::server::miden_node_v1_node_service::SubmitProvenTxBatch;
    use miden_protocol::testing::assembler::assemble_test_package;

    let (account, account_patch) = build_test_account([0; 32]);
    let transaction = build_test_proven_tx_with_fee(&account, &account_patch, Word::empty(), None);
    let mut transaction = proto::transaction::ProvenTransaction::from(&transaction);

    let mut source = String::from("pub proc entry\n");
    for value in 1..=5_000 {
        writeln!(source, "push.{value} drop").unwrap();
    }
    source.push_str("end");
    let package = assemble_test_package("oversized-patch", "test::oversized_patch", &source);
    let patch = TransactionCodePatch::new(package.mast_forest().clone()).unwrap();
    transaction.code_patch = Some((&patch).into());

    let request = proto::miden::node::v1::SubmitProvenTxBatchRequest {
        submission: Some(proto::submission::TransactionBatch {
            proposed_batch: Some(proto::transaction::ProposedBatch {
                transactions: vec![transaction],
                ..Default::default()
            }),
            ..Default::default()
        }),
    };
    let error = <RpcService as SubmitProvenTxBatch>::decode(request)
        .unwrap_err()
        .into_v1_status();
    assert_eq!(error.code(), Code::InvalidArgument);
    assert!(error.message().contains("exceeding the 32768 byte limit"));
}

fn fee_output_note(sender: AccountId, asset: FungibleAsset) -> OutputNote {
    let fee_note = TxFeeNote::builder()
        .sender(sender)
        .serial_number(Word::from([1u32, 2, 3, 4]))
        .asset(asset)
        .build()
        .unwrap()
        .into();
    OutputNote::Public(PublicOutputNote::new(fee_note).unwrap())
}

/// Same as `build_test_proven_tx` but lets the caller supply the `AccountId`. Uses a non-empty
/// `initial_state_commitment` so the result is a post-deployment tx.
fn build_test_proven_tx_with_id(
    account_id: AccountId,
    account: &Account,
    genesis: Word,
    fee_asset_id: AssetId,
) -> ProvenTransaction {
    let patch = AccountPatch::empty(account_id);
    let account_update = TxAccountUpdate::new(
        account_id,
        [8; 32].try_into().unwrap(),
        account.to_commitment(),
        patch.to_commitment(),
        AccountUpdateDetails::Public(patch),
    )
    .unwrap();
    let logs = miden_protocol::transaction::TransactionLogs::default();
    let log_details = miden_protocol::transaction::TransactionLogDetails::Public(logs);

    ProvenTransaction::new(
        account_update,
        Vec::<miden_protocol::transaction::InputNoteCommitment>::new(),
        [fee_output_note(
            account_id,
            FungibleAsset::new(fee_asset_id.faucet_id(), 1).unwrap(),
        )],
        0.into(),
        genesis,
        u32::MAX.into(),
        miden_protocol::testing::dummy_execution_proof(),
        log_details,
        TransactionCodePatch::default(),
    )
    .unwrap()
}

fn replace_transaction_proof(
    transaction: &ProvenTransaction,
    proof: ExecutionProof,
) -> ProvenTransaction {
    ProvenTransaction::new(
        transaction.account_update().clone(),
        transaction.input_notes().iter().cloned(),
        transaction.output_notes().iter().cloned(),
        transaction.ref_block_num(),
        transaction.ref_block_commitment(),
        transaction.expiration_block_num(),
        proof,
        transaction.log_details().clone(),
        TransactionCodePatch::default(),
    )
    .unwrap()
}

struct ValidBatchFixture {
    request: proto::submission::TransactionBatch,
    proposed_batch: ProposedBatch,
    chain: MockChain,
}

async fn build_valid_batch_fixture(include_fee: bool) -> ValidBatchFixture {
    let mut mock_chain_builder = MockChainBuilder::new()
        .validator_signing_keys(vec![genesis_validator()])
        .fee_faucet_id(ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET.try_into().unwrap())
        .verification_base_fee(1);
    let auth = if include_fee {
        Auth::BasicAuth { auth_scheme: AuthScheme::Falcon512Eidos }
    } else {
        Auth::IncrNonce
    };
    let account = mock_chain_builder.add_existing_wallet(auth).unwrap();
    let asset: Asset =
        FungibleAsset::new(ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET.try_into().unwrap(), 1_000_000)
            .unwrap()
            .into();
    let note = mock_chain_builder
        .add_p2id_note(
            ACCOUNT_ID_SENDER.try_into().unwrap(),
            account.id(),
            &[asset],
            NoteType::Private,
        )
        .unwrap();
    let mock_chain = mock_chain_builder.build().unwrap();

    let (auth_args, advice) = commit_fee_conversion_info(
        FeeConversionInfo::one_to_one(ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET.try_into().unwrap()),
        Word::from([9u32, 10, 11, 12]),
    );

    let tx_context = mock_chain
        .build_transaction(account.id())
        .authenticated_input_note(note.clone())
        .auth_args(auth_args)
        .add_advice_map_entry(auth_args, advice)
        .build()
        .unwrap();
    let executed_tx = Box::pin(tx_context.execute_provable()).await.unwrap();
    let proven_tx = spawn_blocking_in_current_span(move || {
        LocalTransactionProver::default().prove(executed_tx)
    })
    .await
    .unwrap()
    .unwrap();

    if !include_fee {
        assert!(proven_tx.output_notes().is_empty());
    }

    let proposed_batch = ProposedBatch::new(
        vec![Arc::new(proven_tx)],
        mock_chain.latest_block_header(),
        mock_chain.latest_partial_blockchain(),
        BTreeMap::new(),
        miden_protocol::MIN_PROOF_SECURITY_LEVEL,
    )
    .unwrap();
    let proven_batch = spawn_blocking_in_current_span({
        let proposed_batch = proposed_batch.clone();
        move || {
            let executed_batch = BatchExecutor::new().execute(proposed_batch)?;
            LocalBatchProver::default().prove(executed_batch)
        }
    })
    .await
    .unwrap()
    .unwrap();

    let request = proto::submission::TransactionBatch {
        batch: Some((&proven_batch).into()),
        proposed_batch: Some((&proposed_batch).into()),
        sealed_transaction_inputs: vec![test_sealed_transaction_inputs()],
    };

    ValidBatchFixture {
        request,
        proposed_batch,
        chain: mock_chain,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn both_batch_decoders_accept_the_maximum_key_id_length() {
    use miden_node_proto::domain::encryption::MAX_KEY_ID_LEN;
    use miden_node_proto::generated::server::miden_node_v2_node_service;

    let mut batch = build_valid_batch_fixture(false).await.request;
    for input in &mut batch.sealed_transaction_inputs {
        input.key_id = vec![1; MAX_KEY_ID_LEN];
    }
    let request = v2::SubmitProvenTxBatchRequest { submission: Some(batch) };
    <RpcService as miden_node_v1_node_service::SubmitProvenTxBatch>::decode(request.clone().into())
        .unwrap();
    <RpcService as miden_node_v2_node_service::SubmitProvenTxBatch>::decode(request).unwrap();
}

fn assert_beyond_tip(status: &tonic::Status, endpoint: &str) {
    assert_eq!(
        status.code(),
        tonic::Code::InvalidArgument,
        "{endpoint} should reject block_to beyond chain tip with InvalidArgument, got: {status:?}"
    );
    assert!(
        status.message().contains("greater than chain tip"),
        "{endpoint} error message should mention the chain tip, got: {}",
        status.message()
    );
}

/// Opaque inputs for RPC tests that reject a request before decryption or use a validator stub.
fn test_sealed_transaction_inputs() -> proto::submission::SealedTransactionInputs {
    proto::submission::SealedTransactionInputs {
        key_id: vec![1, 2, 3],
        ciphertext: vec![4, 5, 6],
    }
}

#[tokio::test]
async fn rpc_server_accepts_requests_without_accept_header() {
    // Start the RPC.
    let (_, rpc_addr, _store, _server) = start_rpc().await;

    // Override the client so that the ACCEPT header is not set.
    let mut rpc_client = {
        let endpoint = tonic::transport::Endpoint::try_from(format!("http://{rpc_addr}")).unwrap();

        ProtoClient::connect(endpoint).await.unwrap()
    };

    // Send any request to the RPC.
    let request = proto::miden::node::v1::GetBlockHeaderByNumberRequest {
        block_num: Some(0),
        include_mmr_proof: None,
        include_protocol_config: None,
    };
    let response = rpc_client.get_block_header_by_number(request).await;

    // Assert that the server did not reject our request.
    assert!(response.is_ok());
}

#[tokio::test]
async fn rpc_server_accepts_requests_with_accept_header() {
    // Start the RPC.
    let (mut rpc_client, _, _store, _server) = start_rpc().await;

    // Send any request to the RPC.
    let response = send_request(&mut rpc_client).await;

    // Assert the server does not reject our request on the basis of missing accept header.
    assert!(response.is_ok());
}

#[tokio::test]
async fn rpc_server_accepts_requests_with_legacy_version_parameter() {
    // Start the RPC.
    let (_, rpc_addr, _store, _server) = start_rpc().await;
    // SAFETY: The rpc_addr is always valid as it is created from a `SocketAddr`.
    let url = Url::parse(format!("http://{rpc_addr}").as_str()).unwrap();

    for version in [
        "0.17.0",
        "1.9.0",
        "0.8.1",
        "0.8.0",
        "0.999.0",
        "99.0.0",
        "0.18.0-alpha.1",
        "not-a-version",
    ] {
        // Recreate the RPC client with a legacy version parameter.
        let mut rpc_client: RpcClient = Builder::new(url.clone())
            .without_tls()
            .with_timeout(Duration::from_secs(10))
            .with_metadata_version(version.to_string())
            .without_metadata_genesis()
            .without_otel_context_injection()
            .connect::<RpcClient>()
            .await
            .unwrap();

        // Send any request to the RPC.
        let response = send_request(&mut rpc_client).await;

        assert!(response.is_ok(), "version={version}: {response:?}");
    }
}

#[tokio::test]
async fn rpc_uses_in_process_store_state() {
    let (mut rpc_client, _, _store, _server) = start_rpc().await;
    let response = send_request(&mut rpc_client).await;
    assert!(response.unwrap().into_inner().block_header.is_some());
}

#[tokio::test]
async fn rpc_server_has_web_support() {
    // Start server
    let (_, rpc_addr, _store, _server) = start_rpc().await;

    // Send a status request
    let client = miden_node_utils::http::Client::new();

    let mut headers = HeaderMap::new();
    let accept_header = concat!("application/vnd.miden; version=", env!("CARGO_PKG_VERSION"));
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/grpc-web+proto"));
    headers.insert(ACCEPT, HeaderValue::from_static(accept_header));

    // An empty message with header format:
    //   - A byte indicating uncompressed (0)
    //   - A u32 indicating the data length (0)
    //
    // Originally described here:
    // https://github.com/hyperium/tonic/issues/1040#issuecomment-1191832200
    let mut message = Vec::new();
    message.push(0);
    message.extend_from_slice(&0u32.to_be_bytes());

    let response = client
        .post(format!("http://{rpc_addr}/miden.node.v1.NodeService/Status"))
        .headers(headers)
        .body(message)
        .send()
        .await
        .unwrap();
    let headers = response.headers();

    // CORS headers are usually set when `tonic_web` is enabled.
    //
    // This was deduced by manually checking, and isn't formally described
    // in any documentation.
    assert!(headers.get("access-control-allow-credentials").is_some());
    assert!(headers.get("access-control-expose-headers").is_some());
    assert!(headers.get("vary").is_some());
}

#[tokio::test]
async fn rpc_server_rejects_proven_transactions_with_invalid_commitment() {
    // Start the RPC.
    let (_, rpc_addr, store, _server) = start_rpc().await;
    let genesis = store.genesis_commitment();

    // Override the client so that the ACCEPT header is not set.
    let mut rpc_client =
        miden_node_proto::clients::Builder::new(Url::parse(&format!("http://{rpc_addr}")).unwrap())
            .without_tls()
            .with_timeout(Duration::from_secs(5))
            .without_metadata_version()
            .with_metadata_genesis(genesis)
            .without_otel_context_injection()
            .connect_lazy::<miden_node_proto::clients::RpcClient>();

    // Build a valid proven transaction
    let (account, account_patch) = build_test_account([0; 32]);
    let tx = build_test_proven_tx(&account, &account_patch, genesis, store.fee_asset_id().await);

    // Create an incorrect patch commitment from a different account
    let (other_account, _) = build_test_account([1; 32]);
    let incorrect_patch: AccountPatch = AccountPatch::try_from(other_account).unwrap();
    let incorrect_commitment = incorrect_patch.to_commitment();

    // Corrupt the structured account update with the incorrect patch commitment.
    let mut transaction: proto::transaction::ProvenTransaction = (&tx).into();
    transaction.account_update.as_mut().unwrap().account_patch_commitment =
        Some(incorrect_commitment.into());

    let request = proto::submission::ProvenTransactionSubmission {
        transaction: Some(transaction),
        sealed_transaction_inputs: Some(test_sealed_transaction_inputs()),
    };

    let response = rpc_client
        .submit_proven_tx(proto::miden::node::v1::SubmitProvenTxRequest {
            submission: Some(request),
        })
        .await;

    // Assert that the server rejected our request.
    assert!(response.is_err());

    // Assert that the error is due to the invalid account delta commitment.
    let err = response.as_ref().unwrap_err().message();
    assert!(
        err.contains("expected account patch commitment"),
        "expected error message to contain patch commitment error but got: {err}"
    );
}

#[rstest::rstest]
#[case::missing(1, None, &[4], "does not contain a canonical TX_FEE output note")]
#[case::foreign(1, Some(1), &[6], "must use only the native asset")]
#[case::zero_foreign(1, Some(0), &[6], "must use only the native asset")]
#[case::foreign_without_fees(0, Some(1), &[6], "must use only the native asset")]
#[case::missing_without_fees(0, None, &[], "Invalid proof for transaction")]
#[tokio::test]
async fn rpc_server_checks_transaction_fee_notes(
    #[case] verification_base_fee: u32,
    #[case] foreign_fee_amount: Option<u64>,
    #[case] expected_details: &[u8],
    #[case] expected_error: &str,
) {
    let store = TestStore::start_with_base_fee(verification_base_fee).await;
    let genesis = store.genesis_commitment();
    let (account, account_patch) = build_test_account([0; 32]);
    let fee = foreign_fee_amount
        .map(|amount| FungibleAsset::new(FungibleAsset::mock_issuer(), amount).unwrap());
    let tx = build_test_proven_tx_with_fee(&account, &account_patch, genesis, fee);
    let request = proto::submission::ProvenTransactionSubmission {
        transaction: Some((&tx).into()),
        sealed_transaction_inputs: Some(test_sealed_transaction_inputs()),
    };

    let service = RpcService::new(
        Arc::clone(&store.state),
        RpcBackend::full_node(source_rpc_client(), None),
        None,
        NonZeroUsize::new(1_000_000).unwrap(),
        None,
        crate::SyncAccountConfig::default(),
    );

    let v2_error = v2::node_service_server::NodeService::submit_proven_tx(
        &service,
        Request::new(v2::SubmitProvenTxRequest { submission: Some(request.clone()) }),
    )
    .await
    .unwrap_err();
    assert_eq!(v2_error.code(), tonic::Code::InvalidArgument);
    let reason = match expected_details {
        [4] => "MISSING_FEE",
        [6] => "INVALID_FEE_ASSET",
        [] => "INVALID_PROOF",
        _ => unreachable!(),
    };
    error_info(&v2_error, reason);

    let status = service
        .submit_proven_tx(Request::new(proto::miden::node::v1::SubmitProvenTxRequest {
            submission: Some(request),
        }))
        .await
        .unwrap_err();
    assert_eq!(status.code(), tonic::Code::InvalidArgument);
    assert_eq!(status.details(), expected_details);
    assert!(
        status.message().contains(expected_error),
        "expected {expected_error}, got: {status}"
    );
}

#[rstest::rstest]
#[case::missing(1, None, 4, "does not contain a canonical TX_FEE output note")]
#[case::foreign(1, Some(1), 6, "must use only the native asset")]
#[case::zero_foreign(1, Some(0), 6, "must use only the native asset")]
#[case::foreign_without_fees(0, Some(1), 6, "must use only the native asset")]
#[tokio::test]
async fn sequencer_authenticated_rpc_rejects_transactions_without_native_fees(
    #[case] verification_base_fee: u32,
    #[case] foreign_fee_amount: Option<u64>,
    #[case] expected_detail: u8,
    #[case] expected_error: &str,
) {
    let store = TestStore::start_with_base_fee(verification_base_fee).await;
    let genesis = store.genesis_commitment();
    let (account, account_patch) = build_test_account([0; 32]);
    let fee = foreign_fee_amount
        .map(|amount| FungibleAsset::new(FungibleAsset::mock_issuer(), amount).unwrap());
    let tx = build_test_proven_tx_with_fee(&account, &account_patch, genesis, fee);
    let inputs = TransactionInputs {
        account_id: tx.account_id(),
        account_commitment: Some(tx.account_update().initial_state_commitment()),
        nullifiers: HashMap::default(),
        found_unauthenticated_notes: HashSet::default(),
        current_block_height: 0.into(),
    };
    let tx = TransactionCandidate::new_unchecked(tx.into(), inputs).unwrap();
    let block_producer = BlockProducerApi::new(
        Arc::clone(&store.state),
        store.state.committed_tip(),
        BlockProducerApiConfig::default(),
        CancellationToken::new(),
    );
    let service = SequencerInternalService {
        state: Arc::clone(&store.state),
        block_producer: block_producer.clone(),
        account_admission: AccountAdmission::enabled(store.bootstrap_allowlist()),
    };

    let status = service
        .submit_authenticated_tx(Request::new(
            proto::miden::sequencer::v1::SubmitAuthenticatedTxRequest {
                validator_config_commitment: store.admission_commitment(),
                transaction: Some(proto::miden::sequencer::v1::AuthenticatedTransaction::from(tx)),
            },
        ))
        .await
        .unwrap_err();

    assert_eq!(status.code(), tonic::Code::InvalidArgument);
    assert_eq!(status.details(), &[expected_detail]);
    assert_eq!(block_producer.status().await.mempool_stats.uncommitted_transactions, 0);
    assert!(
        status.message().contains(expected_error),
        "expected {expected_error}, got: {status}"
    );
}

async fn start_test_sequencer(store: &TestStore) -> (SequencerClient, TestServerGuard) {
    let block_producer = BlockProducerApi::new(
        Arc::clone(&store.state),
        store.state.committed_tip(),
        BlockProducerApiConfig::default(),
        CancellationToken::new(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let guard = TestServerGuard(CancellationToken::new());
    let sequencer = crate::SequencerInternal {
        listener,
        state: Arc::clone(&store.state),
        block_producer,
        account_admission: AccountAdmission::enabled(store.bootstrap_allowlist()),
        grpc_options: GrpcOptions::test(),
    };
    task::spawn(sequencer.serve(guard.0.clone()));
    (connect_rpc::<SequencerClient>(address).await, guard)
}

fn invalid_admissions(stale: Vec<u8>) -> [(Vec<u8>, Code); 5] {
    [
        (vec![], Code::InvalidArgument),
        (vec![0; 31], Code::InvalidArgument),
        (vec![0; 33], Code::InvalidArgument),
        (vec![0xff; 32], Code::InvalidArgument),
        (stale, Code::Unavailable),
    ]
}

fn assert_admission_error(v1: &tonic::Status, v2: &tonic::Status, code: Code) {
    assert_eq!(v1.code(), code);
    assert_eq!(v2.code(), code);
    if code == Code::Unavailable {
        assert_eq!(v1.message(), "Validator configuration changed before mempool admission");
        error_info(v2, "BACKEND_UNAVAILABLE");
    } else {
        assert_eq!(v1.message(), "validator_config_commitment must be a canonical 32-byte word");
        assert_eq!(
            error_info(v2, "INVALID_REQUEST").metadata["field"],
            "validator_config_commitment"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn authenticated_pass_through_retry_reports_pending_only_in_v2() {
    use miden_node_proto::generated::miden::sequencer::{v1, v2};
    use miden_protocol::note::Nullifier;
    use miden_protocol::transaction::{
        InputNoteCommitment,
        TransactionLogDetails,
        TransactionLogs,
    };

    let mut store = TestStore::start_with_base_fee(0).await;
    let genesis = store.block_header(None).await;
    let config = store.protocol_config(genesis.protocol_config_commitment()).await.unwrap();
    let validators = ValidatorConfig::new(
        vec![genesis_validator().public_key(), replacement_validator().public_key()],
        2,
    )
    .unwrap();
    let rotation = next_sync_test_block(&store, &config, Some(validators), vec![]).await;
    store.writer.apply_block(rotation, None).await.unwrap();
    let (mut client, _guard) = start_test_sequencer(&store).await;
    let account_id = AccountId::dummy(
        [0; 15],
        AccountIdVersion::Version1,
        AccountType::Private,
        AssetCallbackFlag::Disabled,
    );
    let current = Word::from([1_u32, 2, 3, 4]);
    let update = TxAccountUpdate::new(
        account_id,
        current,
        current,
        Word::empty(),
        AccountUpdateDetails::Private,
    )
    .unwrap();
    let nullifier = Nullifier::from_raw(Word::from([5_u32, 6, 7, 8]));
    let tx = ProvenTransaction::new(
        update,
        [InputNoteCommitment::from(nullifier)],
        Vec::<OutputNote>::new(),
        BlockNumber::GENESIS,
        store.genesis_commitment(),
        u32::MAX.into(),
        miden_protocol::testing::dummy_execution_proof(),
        TransactionLogDetails::Private(TransactionLogs::default().commitment()),
        TransactionCodePatch::default(),
    )
    .unwrap();
    let inputs = TransactionInputs {
        account_id,
        account_commitment: Some(current),
        nullifiers: HashMap::from([(nullifier, None)]),
        found_unauthenticated_notes: HashSet::default(),
        current_block_height: BlockNumber::GENESIS,
    };
    let tx = TransactionCandidate::new_unchecked(tx.into(), inputs).unwrap();
    let request = v2::SubmitAuthenticatedTxRequest {
        validator_config_commitment: store.admission_commitment(),
        transaction: Some(tx.into()),
    };
    let stale = genesis.validator_config().to_commitment().as_bytes().to_vec();
    for (commitment, code) in invalid_admissions(stale) {
        let v1 = client
            .submit_authenticated_tx(v1::SubmitAuthenticatedTxRequest {
                validator_config_commitment: commitment.clone(),
                transaction: request.transaction.clone(),
            })
            .await
            .unwrap_err();
        let v2 = client
            .v2()
            .submit_authenticated_tx(v2::SubmitAuthenticatedTxRequest {
                validator_config_commitment: commitment,
                ..request.clone()
            })
            .await
            .unwrap_err();
        assert_admission_error(&v1, &v2, code);
    }
    client.v2().submit_authenticated_tx(request.clone()).await.unwrap();
    let status = client.v2().submit_authenticated_tx(request.clone()).await.unwrap_err();
    assert_eq!(status.code(), Code::Aborted);
    assert!(error_info(&status, "TRANSACTION_ALREADY_PENDING").metadata.is_empty());

    let status = client
        .submit_authenticated_tx(v1::SubmitAuthenticatedTxRequest {
            validator_config_commitment: store.admission_commitment(),
            transaction: request.transaction,
        })
        .await
        .unwrap_err();
    assert_eq!(status.code(), Code::InvalidArgument);
    assert_eq!(status.details(), [2]);
}

#[rstest::rstest]
#[case::matching_commitment(false)]
#[case::mismatched_commitment(true)]
#[tokio::test]
async fn sequencer_authenticated_rpc_checks_account_commitment_without_fees(
    #[case] mismatched_commitment: bool,
    #[values(false, true)] use_v2: bool,
) {
    let store = TestStore::start_with_base_fee(0).await;
    let (account, account_patch) = build_test_account([0; 32]);
    let tx =
        build_test_proven_tx_with_fee(&account, &account_patch, store.genesis_commitment(), None);
    let current = if mismatched_commitment {
        Word::from([1_u32, 2, 3, 4])
    } else {
        tx.account_update().initial_state_commitment()
    };
    let account_id = tx.account_id();
    let inputs = TransactionInputs {
        account_id,
        account_commitment: Some(current),
        nullifiers: HashMap::default(),
        found_unauthenticated_notes: HashSet::default(),
        current_block_height: 0.into(),
    };
    let tx = TransactionCandidate::new_unchecked(tx.into(), inputs).unwrap();
    let (mut client, _guard) = start_test_sequencer(&store).await;
    let transaction = Some(tx.into());
    let result = if use_v2 {
        client
            .v2()
            .submit_authenticated_tx(proto::miden::sequencer::v2::SubmitAuthenticatedTxRequest {
                validator_config_commitment: store.admission_commitment(),
                transaction,
            })
            .await
            .map(|response| response.into_inner().block_num)
    } else {
        client
            .submit_authenticated_tx(proto::miden::sequencer::v1::SubmitAuthenticatedTxRequest {
                validator_config_commitment: store.admission_commitment(),
                transaction,
            })
            .await
            .map(|response| response.into_inner().block_num)
    };
    if mismatched_commitment {
        let status = result.unwrap_err();
        if use_v2 {
            assert_eq!(status.code(), Code::Aborted);
            let info = error_info(&status, "ACCOUNT_COMMITMENT_MISMATCH");
            assert_eq!(info.metadata["accountId"], account_id.to_hex());
            assert_eq!(info.metadata["currentCommitment"], current.to_hex());
        } else {
            assert_eq!(status.code(), Code::InvalidArgument);
            assert_eq!(status.details(), [2]);
        }
    } else {
        result.expect("zero-fee transactions do not require output notes");
    }
}

#[tokio::test]
async fn rpc_server_rejects_invalid_deferred_transaction_proofs() {
    let store = TestStore::start().await;
    let genesis = store.genesis_commitment();
    let (account, account_patch) = build_test_account([0; 32]);
    let transaction =
        build_test_proven_tx(&account, &account_patch, genesis, store.fee_asset_id().await);
    let transaction = replace_transaction_proof(
        &transaction,
        miden_protocol::testing::dummy_deferred_execution_proof(),
    );
    let request = proto::submission::ProvenTransactionSubmission {
        transaction: Some((&transaction).into()),
        sealed_transaction_inputs: Some(test_sealed_transaction_inputs()),
    };

    let service = RpcService::new(
        Arc::clone(&store.state),
        RpcBackend::full_node(source_rpc_client(), None),
        None,
        NonZeroUsize::new(1_000_000).unwrap(),
        None,
        crate::SyncAccountConfig::default(),
    );

    let status = service
        .submit_proven_tx(Request::new(proto::miden::node::v1::SubmitProvenTxRequest {
            submission: Some(request),
        }))
        .await
        .unwrap_err();
    assert_eq!(status.code(), tonic::Code::InvalidArgument);
    assert!(status.message().contains("Invalid proof for transaction"));
}

#[tokio::test]
async fn rpc_server_forwards_valid_deferred_proofs_and_rejects_missing_witnesses() {
    let (fixture, chain) = build_deferred_transaction_fixture().await;
    let data_directory = new_tempdir();
    TestStore::bootstrap_from_mock_genesis(&data_directory, &chain).await;
    let (state, ..) = State::for_tests(&data_directory).await;
    let submissions = Arc::new(std::sync::Mutex::new(Vec::new()));
    let (validator, _, _, _guard) =
        start_validator(test_encryption_key(), Some(Arc::clone(&submissions))).await;
    let block_producer = BlockProducerApi::new(
        Arc::clone(&state),
        state.committed_tip(),
        BlockProducerApiConfig::default(),
        CancellationToken::new(),
    );
    let allowlist_path =
        DataDirectory::load(data_directory.clone()).unwrap().allowlist_database_path();
    AccountAllowlist::bootstrap(&allowlist_path).unwrap();
    let allowlist = Arc::new(AccountAllowlist::load(allowlist_path).unwrap());
    let service = RpcService::new(
        state,
        RpcBackend::sequencer(
            block_producer,
            validator_clients(vec![validator]),
            AccountAdmission::enabled(allowlist),
        ),
        None,
        NonZeroUsize::new(1_000_000).unwrap(),
        None,
        crate::SyncAccountConfig::default(),
    );
    let request = proto::submission::ProvenTransactionSubmission {
        transaction: Some((&fixture.transaction).into()),
        sealed_transaction_inputs: Some(test_sealed_transaction_inputs()),
    };
    let status = service
        .submit_proven_tx(Request::new(proto::miden::node::v1::SubmitProvenTxRequest {
            submission: Some(request),
        }))
        .await
        .unwrap_err();
    // The stub records the submission, then rejects it, leaving admission below quorum.
    assert_eq!(status.code(), tonic::Code::Unavailable, "{status}");
    assert_eq!(
        status.message(),
        "transaction validation requires 3 validator acknowledgements, received 0"
    );
    {
        let submissions = submissions.lock().unwrap();
        assert_eq!(submissions.len(), 1);
        let forwarded: ProvenTransaction = submissions[0]
            .transaction
            .clone()
            .unwrap()
            .decode_fields()
            .unwrap()
            .build_unchecked()
            .unwrap();
        assert_eq!(forwarded.id(), fixture.transaction.id());
        assert_eq!(forwarded.proof(), fixture.transaction.proof());
        assert_eq!(forwarded.log_details(), fixture.transaction.log_details());
        assert_eq!(forwarded.code_patch(), fixture.transaction.code_patch());
        assert_eq!(
            submissions[0].sealed_transaction_inputs,
            Some(test_sealed_transaction_inputs())
        );
    }

    let invalid_tx = replace_transaction_proof(
        &fixture.transaction,
        proof_with_missing_deferred_witness(&fixture.transaction),
    );
    let request = proto::submission::ProvenTransactionSubmission {
        transaction: Some((&invalid_tx).into()),
        sealed_transaction_inputs: Some(test_sealed_transaction_inputs()),
    };
    let status = service
        .submit_proven_tx(Request::new(proto::miden::node::v1::SubmitProvenTxRequest {
            submission: Some(request),
        }))
        .await
        .unwrap_err();
    assert_eq!(status.code(), tonic::Code::InvalidArgument);
    assert!(status.message().contains("Invalid proof for transaction"), "{status}");
    assert_eq!(submissions.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn rpc_server_rejects_proven_transactions_with_invalid_reference_block() {
    // Start the RPC.
    let (_, rpc_addr, store, _server) = start_rpc().await;
    let genesis = store.genesis_commitment();

    // Override the client so that the ACCEPT header is not set.
    let mut rpc_client =
        miden_node_proto::clients::Builder::new(Url::parse(&format!("http://{rpc_addr}")).unwrap())
            .without_tls()
            .with_timeout(Duration::from_secs(5))
            .without_metadata_version()
            .with_metadata_genesis(genesis)
            .without_otel_context_injection()
            .connect_lazy::<miden_node_proto::clients::RpcClient>();

    // Build a valid proven transaction but with the incorrect hash (empty).
    let invalid = Word::empty();
    let (account, account_patch) = build_test_account([0; 32]);
    let tx = build_test_proven_tx(&account, &account_patch, invalid, store.fee_asset_id().await);

    let request = proto::submission::ProvenTransactionSubmission {
        transaction: Some((&tx).into()),
        sealed_transaction_inputs: Some(test_sealed_transaction_inputs()),
    };

    let response = rpc_client
        .submit_proven_tx(proto::miden::node::v1::SubmitProvenTxRequest {
            submission: Some(request),
        })
        .await;

    // Assert that the server rejected our request.
    assert!(response.is_err());

    // Rejection should be from invalid reference block.
    let err = response.as_ref().unwrap_err().message();
    assert!(
        err.contains("does not match the chain's commitment of"),
        "expected error message to contain reference block error but got: {err}"
    );
}

#[tokio::test]
async fn rpc_rejects_post_deployment_network_account_tx() {
    let store = TestStore::start().await;
    let genesis = store.genesis_commitment();

    // Seed a row marking a known AccountId as a network account directly in the store's SQLite DB.
    // The store uses WAL mode so a secondary connection is safe.
    let network_account_id = AccountId::dummy(
        [7u8; 15],
        AccountIdVersion::Version1,
        AccountType::Public,
        AssetCallbackFlag::Disabled,
    );
    miden_node_store::test_support::seed_network_account(
        &store.data_directory_path().join("miden-store.sqlite3"),
        network_account_id,
    )
    .await;

    // Build a non-deployment tx for that account.
    let (account, _) = build_test_account([0; 32]);
    let tx = build_test_proven_tx_with_id(
        network_account_id,
        &account,
        genesis,
        store.fee_asset_id().await,
    );
    let request = proto::submission::ProvenTransactionSubmission {
        transaction: Some((&tx).into()),
        sealed_transaction_inputs: Some(test_sealed_transaction_inputs()),
    };

    let service = RpcService::new(
        Arc::clone(&store.state),
        RpcBackend::full_node(source_rpc_client(), None),
        None,
        NonZeroUsize::new(1_000_000).unwrap(),
        None,
        crate::SyncAccountConfig::default(),
    );

    let response = service
        .submit_proven_tx(Request::new(proto::miden::node::v1::SubmitProvenTxRequest {
            submission: Some(request),
        }))
        .await;
    assert!(response.is_err());
    let err = response.as_ref().unwrap_err().message();
    assert!(
        err.contains("Network transactions may not be submitted by users yet"),
        "expected the network-tx gate error, got: {err}"
    );
}

fn source_rpc_client() -> RpcClient {
    Builder::new(Url::parse("http://127.0.0.1:0").unwrap())
        .without_tls()
        .without_metadata_version()
        .without_metadata_genesis()
        .without_otel_context_injection()
        .connect_lazy::<RpcClient>()
}

#[derive(Clone)]
struct FixedNtxBuilder {
    expected_note_id: proto::note::NoteId,
    response: proto::miden::node::v1::GetNetworkNoteStatusResponse,
    call_count: Arc<AtomicUsize>,
    last_accept: Arc<std::sync::Mutex<Option<String>>>,
}

#[tonic::async_trait]
impl miden_ntx_builder_v1_network_transaction_builder_service::GetNetworkNoteStatus
    for FixedNtxBuilder
{
    type Input = proto::note::NoteId;
    type Output = proto::miden::node::v1::GetNetworkNoteStatusResponse;

    fn decode(
        request: proto::miden::ntx_builder::v1::GetNetworkNoteStatusRequest,
    ) -> tonic::Result<Self::Input> {
        request
            .note_id
            .ok_or_else(|| tonic::Status::invalid_argument("missing note ID"))
    }

    fn encode(
        output: Self::Output,
    ) -> tonic::Result<proto::miden::ntx_builder::v1::GetNetworkNoteStatusResponse> {
        Ok(proto::miden::ntx_builder::v1::GetNetworkNoteStatusResponse {
            status: output.status,
            last_error: output.last_error,
            attempt_count: output.attempt_count,
            last_attempt_block_num: output.last_attempt_block_num,
            sponsorships: output.sponsorships,
        })
    }

    async fn handle(
        &self,
        input: Self::Input,
        metadata: &MetadataMap,
        _extensions: &Extensions,
    ) -> tonic::Result<Self::Output> {
        assert_eq!(input, self.expected_note_id);
        self.call_count.fetch_add(1, Ordering::SeqCst);
        let accept = metadata
            .get(ACCEPT.as_str())
            .and_then(|value| value.to_str().ok())
            .map(str::to_string);
        *self.last_accept.lock().expect("last_accept mutex should not be poisoned") = accept;

        Ok(self.response.clone())
    }
}

async fn start_ntx_builder(
    expected_note_id: proto::note::NoteId,
    response: proto::miden::node::v1::GetNetworkNoteStatusResponse,
) -> (
    NtxBuilderClient,
    Arc<AtomicUsize>,
    Arc<std::sync::Mutex<Option<String>>>,
    TestServerGuard,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("Failed to bind ntx-builder");
    let addr = listener.local_addr().expect("Failed to get ntx-builder address");
    let call_count = Arc::new(AtomicUsize::new(0));
    let last_accept = Arc::new(std::sync::Mutex::new(None));
    let service = FixedNtxBuilder {
        expected_note_id,
        response,
        call_count: Arc::clone(&call_count),
        last_accept: Arc::clone(&last_accept),
    };

    let shutdown = CancellationToken::new();
    task::spawn({
        let shutdown = shutdown.clone();
        async move {
            tonic::transport::Server::builder()
                .add_service(miden_ntx_builder_v1_network_transaction_builder_service::service(
                    service,
                ))
                .serve_with_incoming_shutdown(
                    TcpListenerStream::new(listener),
                    shutdown.cancelled_owned(),
                )
                .await
                .expect("Failed to serve ntx-builder");
        }
    });

    let client = Builder::new(Url::parse(&format!("http://{addr}")).unwrap())
        .without_tls()
        .without_metadata_version()
        .without_metadata_genesis()
        .without_otel_context_injection()
        .connect_lazy::<NtxBuilderClient>();

    (client, call_count, last_accept, TestServerGuard(shutdown))
}

/// Creates a validator set that allows the default time for each transaction request.
fn validator_clients(validators: Vec<ValidatorClient>) -> ValidatorClients {
    ValidatorClients::new(
        miden_node_block_producer::Processor::new(
            validators.last().unwrap().endpoint().parse().unwrap(),
            std::time::Duration::from_secs(5),
            16 * 1024 * 1024,
        )
        .unwrap(),
        validators,
        miden_node_block_producer::DEFAULT_VALIDATOR_TRANSACTION_REQUEST_TIMEOUT,
    )
    .unwrap()
}

/// Creates a pre-authenticated submission path that allows the default time for each transaction
/// request.
fn pre_auth_submission(
    validators: Vec<ValidatorClient>,
    sequencer: SequencerClient,
) -> PreAuthSubmission {
    PreAuthSubmission::new(
        miden_node_block_producer::Processor::new(
            validators.last().unwrap().endpoint().parse().unwrap(),
            std::time::Duration::from_secs(5),
            16 * 1024 * 1024,
        )
        .unwrap(),
        validators,
        miden_node_block_producer::DEFAULT_VALIDATOR_TRANSACTION_REQUEST_TIMEOUT,
        sequencer,
    )
    .unwrap()
}

fn dummy_client<T: GrpcClient>() -> T {
    Builder::new(Url::parse("http://127.0.0.1:0").unwrap())
        .without_tls()
        .without_metadata_version()
        .without_metadata_genesis()
        .with_otel_context_injection()
        .connect_lazy::<T>()
}

async fn start_source_rpc(
    ntx_builder: NtxBuilderClient,
    validator: ValidatorClient,
) -> (RpcClient, TestStore, TestServerGuard) {
    start_source_rpc_with_genesis(ntx_builder, vec![validator], None).await
}

async fn start_source_rpc_with_genesis(
    ntx_builder: NtxBuilderClient,
    validators: Vec<ValidatorClient>,
    chain: Option<&MockChain>,
) -> (RpcClient, TestStore, TestServerGuard) {
    let store = match chain {
        Some(chain) => TestStore::start_from_mock_genesis(chain).await,
        None => TestStore::start().await,
    };
    start_source_rpc_with_store(ntx_builder, validators, store, chain).await
}

async fn start_source_rpc_with_store(
    ntx_builder: NtxBuilderClient,
    validators: Vec<ValidatorClient>,
    store: TestStore,
    chain: Option<&MockChain>,
) -> (RpcClient, TestStore, TestServerGuard) {
    let genesis = store.genesis_commitment();
    let allowlist = store.bootstrap_allowlist();
    let block_producer_dir = new_tempdir();
    match chain {
        Some(chain) => {
            TestStore::bootstrap_from_mock_genesis(&block_producer_dir, chain).await;
        },
        None => {
            TestStore::bootstrap(&block_producer_dir).await;
        },
    }
    let (block_producer_state, ..) = State::for_tests(&block_producer_dir).await;
    let state = Arc::clone(&store.state);

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("Failed to bind source RPC");
    let addr = listener.local_addr().expect("Failed to get source RPC address");
    let shutdown = CancellationToken::new();

    task::spawn({
        let shutdown = shutdown.clone();
        async move {
            let block_producer = BlockProducerApi::new(
                block_producer_state,
                0.into(),
                BlockProducerApiConfig::default(),
                shutdown.clone(),
            );
            let mut source_rpc = RpcService::new(
                state,
                RpcBackend::sequencer(
                    block_producer,
                    validator_clients(validators),
                    AccountAdmission::enabled(allowlist),
                ),
                Some(ntx_builder),
                NonZeroUsize::new(1_000_000).unwrap(),
                None,
                crate::SyncAccountConfig::default(),
            );

            source_rpc.set_genesis_commitment(genesis).unwrap();
            tonic::transport::Server::builder()
                .add_service(miden_node_v1_node_service::service(source_rpc))
                .serve_with_incoming_shutdown(
                    TcpListenerStream::new(listener),
                    shutdown.cancelled_owned(),
                )
                .await
                .expect("Failed to serve source RPC");
        }
    });

    let client = Builder::new(Url::parse(&format!("http://{addr}")).unwrap())
        .without_tls()
        .without_metadata_version()
        .without_metadata_genesis()
        .without_otel_context_injection()
        .connect_lazy::<RpcClient>();

    (client, store, TestServerGuard(shutdown))
}

/// Serves a fixed transaction encryption key and accepts transaction validation requests. If a
/// submission recorder is set, records each submission and rejects it. Rejects all other RPCs.
#[derive(Clone)]
struct FixedValidator {
    identity: proto::primitives::PublicKey,
    encryption_key: proto::submission::TransactionEncryptionKey,
    endorsement_barrier: Option<Arc<tokio::sync::Barrier>>,
    call_count: Arc<AtomicUsize>,
    last_accept: Arc<std::sync::Mutex<Option<String>>>,
    submissions: Option<Arc<std::sync::Mutex<Vec<proto::submission::ProvenTransactionSubmission>>>>,
}

#[tonic::async_trait]
impl miden_validator_v1_validator_service::EndorseTransactionEncryptionKey for FixedValidator {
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
        _input: Self::Input,
        metadata: &MetadataMap,
        _extensions: &Extensions,
    ) -> tonic::Result<Self::Output> {
        self.call_count.fetch_add(1, Ordering::SeqCst);
        let accept = metadata
            .get(ACCEPT.as_str())
            .and_then(|value| value.to_str().ok())
            .map(str::to_string);
        *self.last_accept.lock().expect("last_accept mutex should not be poisoned") = accept;

        if let Some(barrier) = &self.endorsement_barrier {
            barrier.wait().await;
            barrier.wait().await;
        }
        Ok(self.encryption_key.clone())
    }
}

#[tonic::async_trait]
impl miden_validator_v1_validator_service::Status for FixedValidator {
    type Input = ();
    type Output = proto::miden::validator::v1::StatusResponse;

    fn decode(_request: proto::miden::validator::v1::StatusRequest) -> tonic::Result<Self::Input> {
        Ok(())
    }

    fn encode(output: Self::Output) -> tonic::Result<proto::miden::validator::v1::StatusResponse> {
        Ok(output)
    }

    async fn handle(
        &self,
        _input: Self::Input,
        _metadata: &MetadataMap,
        _extensions: &Extensions,
    ) -> tonic::Result<Self::Output> {
        Err(tonic::Status::unimplemented("not supported by the stub validator"))
    }
}

#[tonic::async_trait]
impl miden_validator_v1_validator_service::StoreValidatedPrivateRecord for FixedValidator {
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
        assert!(input.result.is_some());
        if self.submissions.is_some() {
            return Err(tonic::Status::unimplemented("not supported by the stub validator"));
        }
        Ok(self.identity.clone())
    }
}

#[tonic::async_trait]
impl miden_validator_v1_validator_service::SignBlock for FixedValidator {
    type Input = ();
    type Output = proto::miden::validator::v1::SignBlockResponse;

    fn decode(
        _request: proto::miden::validator::v1::SignBlockRequest,
    ) -> tonic::Result<Self::Input> {
        Ok(())
    }

    fn encode(
        output: Self::Output,
    ) -> tonic::Result<proto::miden::validator::v1::SignBlockResponse> {
        Ok(output)
    }

    async fn handle(
        &self,
        _input: Self::Input,
        _metadata: &MetadataMap,
        _extensions: &Extensions,
    ) -> tonic::Result<Self::Output> {
        Err(tonic::Status::unimplemented("not supported by the stub validator"))
    }
}

#[tonic::async_trait]
impl miden_validator_v1_validator_service::BlockSubscription for FixedValidator {
    type Input = ();
    type Item = proto::miden::validator::v1::BlockSubscriptionResponse;
    type ItemStream = tokio_stream::Empty<tonic::Result<Self::Item>>;

    fn decode(
        _request: proto::miden::validator::v1::BlockSubscriptionRequest,
    ) -> tonic::Result<Self::Input> {
        Ok(())
    }

    fn encode(
        item: Self::Item,
    ) -> tonic::Result<proto::miden::validator::v1::BlockSubscriptionResponse> {
        Ok(item)
    }

    async fn handle(
        &self,
        _input: Self::Input,
        _metadata: &MetadataMap,
        _extensions: &Extensions,
    ) -> tonic::Result<Self::ItemStream> {
        Err(tonic::Status::unimplemented("not supported by the stub validator"))
    }
}

/// Serves a [`FixedValidator`] on an ephemeral port and returns a connected client together with
/// the stub's call counter and the last ACCEPT header it observed.
async fn start_validator(
    encryption_key: proto::submission::TransactionEncryptionKey,
    submissions: Option<Arc<std::sync::Mutex<Vec<proto::submission::ProvenTransactionSubmission>>>>,
) -> (
    ValidatorClient,
    Arc<AtomicUsize>,
    Arc<std::sync::Mutex<Option<String>>>,
    TestServerGuard,
) {
    start_validator_with_barrier(encryption_key, submissions, None).await
}

#[expect(deprecated, reason = "Transport tests use the raw processor service.")]
async fn start_validator_with_barrier(
    encryption_key: proto::submission::TransactionEncryptionKey,
    submissions: Option<Arc<std::sync::Mutex<Vec<proto::submission::ProvenTransactionSubmission>>>>,
    endorsement_barrier: Option<Arc<tokio::sync::Barrier>>,
) -> (
    ValidatorClient,
    Arc<AtomicUsize>,
    Arc<std::sync::Mutex<Option<String>>>,
    TestServerGuard,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("Failed to bind validator");
    let addr = listener.local_addr().expect("Failed to get validator address");
    let call_count = Arc::new(AtomicUsize::new(0));
    let last_accept = Arc::new(std::sync::Mutex::new(None));
    let service = FixedValidator {
        identity: genesis_validator().public_key().into(),
        encryption_key,
        endorsement_barrier,
        submissions,
        call_count: Arc::clone(&call_count),
        last_accept: Arc::clone(&last_accept),
    };

    let shutdown = CancellationToken::new();
    task::spawn({
        let shutdown = shutdown.clone();
        async move {
            tonic::transport::Server::builder()
                .add_service(
                    wire::private_processor_service_server::PrivateProcessorServiceServer::new(
                        service.clone(),
                    ),
                )
                .add_service(miden_validator_v1_validator_service::service(service))
                .serve_with_incoming_shutdown(
                    TcpListenerStream::new(listener),
                    shutdown.cancelled_owned(),
                )
                .await
                .expect("Failed to serve validator");
        }
    });

    let client = Builder::new(Url::parse(&format!("http://{addr}")).unwrap())
        .without_tls()
        .without_metadata_version()
        .without_metadata_genesis()
        .without_otel_context_injection()
        .connect_lazy::<ValidatorClient>();

    (client, call_count, last_accept, TestServerGuard(shutdown))
}

fn test_encryption_key() -> proto::submission::TransactionEncryptionKey {
    signed_encryption_key(Word::default())
}

fn signed_encryption_key(genesis: Word) -> proto::submission::TransactionEncryptionKey {
    encryption_key_signed_by(genesis, &genesis_validator())
}

fn encryption_key_signed_by(
    genesis: Word,
    signer: &SigningKey,
) -> proto::submission::TransactionEncryptionKey {
    use miden_node_proto::domain::encryption::{
        TransactionEncryptionKeyInfo,
        TransactionEncryptionScheme,
    };
    use miden_protocol::crypto::dsa::eddsa_25519_sha512::KeyExchangeKey;
    use miden_protocol::utils::serde::Serializable;
    let info = TransactionEncryptionKeyInfo {
        scheme: TransactionEncryptionScheme::X25519XChaCha20Poly1305,
        key_id: vec![1],
        public_key: KeyExchangeKey::read_from_bytes(&[7; 32]).unwrap().public_key().to_bytes(),
        next_key: None,
    };
    let signature = signer.sign(info.attestation_commitment(genesis));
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

#[tokio::test]
async fn encryption_key_rejects_invalid_attestation() {
    let (validator, _, _, _server) = start_validator(test_encryption_key(), None).await;
    let (mut rpc, _store, _source) = start_source_rpc(dummy_client(), validator).await;
    let status = rpc
        .get_transaction_encryption_key(
            proto::miden::node::v1::GetTransactionEncryptionKeyRequest {},
        )
        .await
        .unwrap_err();
    assert_eq!(status.code(), tonic::Code::Unavailable);
}

#[rstest::rstest]
#[case::retired(false)]
#[case::replacement(true)]
#[tokio::test(flavor = "multi_thread")]
async fn encryption_key_uses_membership_at_endorsement_reply(#[case] use_replacement: bool) {
    let store = TestStore::start().await;
    let genesis = store.block_header(None).await;
    let config = store.protocol_config(genesis.protocol_config_commitment()).await.unwrap();
    let retired = genesis_validator();
    let replacement = replacement_validator();
    assert!(genesis.validator_config().keys().contains(&retired.public_key()));
    assert!(!genesis.validator_config().keys().contains(&replacement.public_key()));
    let validators = ValidatorConfig::new(vec![replacement.public_key()], 1).unwrap();
    let rotation = next_sync_test_block(&store, &config, Some(validators), vec![]).await;
    let signer = if use_replacement { &replacement } else { &retired };
    let key = encryption_key_signed_by(store.genesis_commitment(), signer);
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let (validator, _, _, _server) =
        start_validator_with_barrier(key.clone(), None, Some(Arc::clone(&barrier))).await;
    let (mut rpc, mut store, _source) =
        start_source_rpc_with_store(dummy_client(), vec![validator], store, None).await;

    let request = rpc.get_transaction_encryption_key(
        proto::miden::node::v1::GetTransactionEncryptionKeyRequest {},
    );
    let rotate = async {
        barrier.wait().await;
        store.writer.apply_block(rotation, None).await.unwrap();
        barrier.wait().await;
    };
    let (reply, ()) = timeout(REQUEST_TIMEOUT, async { tokio::join!(request, rotate) })
        .await
        .expect("endorsement should finish after rotation");
    if use_replacement {
        assert_eq!(reply.unwrap().into_inner().key, Some(key));
    } else {
        let status = reply.unwrap_err();
        assert_eq!(status.code(), tonic::Code::Unavailable);
        assert_eq!(status.message(), "no validator returned a trusted transaction encryption key");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn encryption_key_refreshes_a_retired_endorsement_before_cache_expiry() {
    let store = TestStore::start().await;
    let genesis = store.block_header(None).await;
    let config = store.protocol_config(genesis.protocol_config_commitment()).await.unwrap();
    let replacement = replacement_validator();
    let validators = ValidatorConfig::new(vec![replacement.public_key()], 1).unwrap();
    let rotation = next_sync_test_block(&store, &config, Some(validators), vec![]).await;
    let current = signed_encryption_key(store.genesis_commitment());
    let next = encryption_key_signed_by(store.genesis_commitment(), &replacement);
    let (old, _, _, _old_server) = start_validator(current.clone(), None).await;
    let (new, _, _, _new_server) = start_validator(next.clone(), None).await;
    let (mut rpc, mut store, _source) =
        start_source_rpc_with_store(dummy_client(), vec![old, new], store, None).await;
    let request = proto::miden::node::v1::GetTransactionEncryptionKeyRequest {};
    let first = rpc.get_transaction_encryption_key(request).await.unwrap().into_inner();
    assert_eq!(first.key, Some(current));
    store.writer.apply_block(rotation, None).await.unwrap();
    let second = rpc.get_transaction_encryption_key(request).await.unwrap().into_inner();
    assert_eq!(second.key, Some(next));
}

#[tokio::test]
async fn full_node_with_validator_forwards_get_transaction_encryption_key() {
    let local_store = TestStore::start().await;
    let expected = signed_encryption_key(local_store.genesis_commitment());
    let (validator, validator_call_count, _last_accept, _validator_server) =
        start_validator(expected.clone(), None).await;
    let mut full_node = RpcService::new(
        Arc::clone(&local_store.state),
        RpcBackend::full_node(
            dummy_client::<RpcClient>(),
            Some(pre_auth_submission(
                vec![dummy_client(), validator],
                dummy_client::<SequencerClient>(),
            )),
        ),
        None,
        NonZeroUsize::new(1_000).unwrap(),
        None,
        crate::SyncAccountConfig::default(),
    );

    full_node.set_genesis_commitment(local_store.genesis_commitment()).unwrap();
    let response = full_node
        .get_transaction_encryption_key(Request::new(
            proto::miden::node::v1::GetTransactionEncryptionKeyRequest {},
        ))
        .await
        .expect("full-node RPC should forward the encryption key request to its validator")
        .into_inner()
        .key
        .expect("transaction encryption key");

    assert_eq!(response, expected);
    assert_eq!(validator_call_count.load(Ordering::SeqCst), 1);

    full_node
        .get_transaction_encryption_key(Request::new(
            proto::miden::node::v1::GetTransactionEncryptionKeyRequest {},
        ))
        .await
        .expect("a fresh cached key should remain available");
    assert_eq!(
        validator_call_count.load(Ordering::SeqCst),
        1,
        "a fresh cache entry serves the second request",
    );
}

#[tokio::test]
async fn full_node_forwards_get_transaction_encryption_key_to_source_rpc() {
    let key_store = TestStore::start().await;
    let expected = signed_encryption_key(key_store.genesis_commitment());
    let (validator, validator_call_count, _last_accept, _validator_server) =
        start_validator(expected.clone(), None).await;
    let (source_rpc, _source_store, _source_server) = start_source_rpc_with_store(
        dummy_client(),
        vec![dummy_client(), validator],
        key_store,
        None,
    )
    .await;
    let local_store = TestStore::start().await;
    let full_node = RpcService::new(
        Arc::clone(&local_store.state),
        RpcBackend::full_node(source_rpc, None),
        None,
        NonZeroUsize::new(1_000).unwrap(),
        None,
        crate::SyncAccountConfig::default(),
    );

    let response = full_node
        .get_transaction_encryption_key(Request::new(
            proto::miden::node::v1::GetTransactionEncryptionKeyRequest {},
        ))
        .await
        .expect("full-node RPC should forward the encryption key request to its source")
        .into_inner()
        .key
        .expect("transaction encryption key");

    assert_eq!(response, expected);
    assert_eq!(validator_call_count.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn full_node_preserves_original_accept_metadata_when_forwarding_encryption_key() {
    let key_store = TestStore::start().await;
    let expected = signed_encryption_key(key_store.genesis_commitment());
    let (validator, _validator_call_count, last_accept, _validator_server) =
        start_validator(expected.clone(), None).await;
    let (source_rpc, source_store, _source_server) = start_source_rpc_with_store(
        dummy_client(),
        vec![dummy_client(), validator],
        key_store,
        None,
    )
    .await;
    let local_store = TestStore::start().await;
    let full_node = RpcService::new(
        Arc::clone(&local_store.state),
        RpcBackend::full_node(source_rpc, None),
        None,
        NonZeroUsize::new(1_000).unwrap(),
        None,
        crate::SyncAccountConfig::default(),
    );

    let original_accept = format!(
        "application/vnd.miden; version={}; genesis={}",
        env!("CARGO_PKG_VERSION"),
        source_store.genesis_commitment().to_hex(),
    );
    let mut request = Request::new(proto::miden::node::v1::GetTransactionEncryptionKeyRequest {});
    request.metadata_mut().insert(ACCEPT.as_str(), original_accept.parse().unwrap());

    let response = full_node
        .get_transaction_encryption_key(request)
        .await
        .expect("full-node RPC should forward the encryption key request")
        .into_inner()
        .key
        .expect("transaction encryption key");

    assert_eq!(response, expected);
    assert_eq!(
        *last_accept.lock().expect("last_accept mutex should not be poisoned"),
        Some(original_accept),
    );
}

#[tokio::test]
async fn full_node_forwards_get_network_note_status_to_source_rpc() {
    let note_id = Word::from([1u32, 2, 3, 4]);
    let expected = proto::miden::node::v1::GetNetworkNoteStatusResponse {
        status: proto::miden::node::v1::NetworkNoteStatus::Discarded.into(),
        last_error: Some("execution failed".to_string()),
        attempt_count: 7,
        last_attempt_block_num: Some(42),
        sponsorships: vec![proto::miden::node::v1::NetworkNoteSponsorship {
            note_id: Some(Word::empty().into()),
            fee_asset: None,
            reclaim_height: Some(100),
            committed_block_num: Some(41),
            last_error: Some("sponsorship failed".to_string()),
            last_attempt_block_num: Some(40),
        }],
    };
    let (ntx_builder, ntx_builder_call_count, _last_accept, _ntx_builder_server) =
        start_ntx_builder(note_id.into(), expected.clone()).await;
    let (source_rpc, _source_store, _source_server) =
        start_source_rpc(ntx_builder, dummy_client::<ValidatorClient>()).await;
    let local_store = TestStore::start().await;
    let full_node = RpcService::new(
        Arc::clone(&local_store.state),
        RpcBackend::full_node(source_rpc, None),
        None,
        NonZeroUsize::new(1_000).unwrap(),
        None,
        crate::SyncAccountConfig::default(),
    );

    let response = full_node
        .get_network_note_status(Request::new(
            proto::miden::node::v1::GetNetworkNoteStatusRequest { note_id: Some(note_id.into()) },
        ))
        .await
        .expect("full-node RPC should forward network note status request")
        .into_inner();

    assert_eq!(response, expected);
    let v2_response = v2::node_service_server::NodeService::get_network_note_status(
        &full_node,
        Request::new(v2::GetNetworkNoteStatusRequest { note_id: Some(note_id.into()) }),
    )
    .await
    .unwrap()
    .into_inner();
    assert_eq!(v2_response.sponsorships[0].last_attempt_block_num, Some(40));
    assert_eq!(v2_response.sponsorships[0].reclaim_height, Some(100));
    assert_eq!(ntx_builder_call_count.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn full_node_preserves_original_accept_metadata_when_forwarding() {
    let note_id = Word::from([1u32, 2, 3, 4]);
    let expected = proto::miden::node::v1::GetNetworkNoteStatusResponse {
        status: proto::miden::node::v1::NetworkNoteStatus::Discarded.into(),
        last_error: Some("execution failed".to_string()),
        attempt_count: 7,
        last_attempt_block_num: Some(42),
        sponsorships: Vec::new(),
    };
    let (ntx_builder, _ntx_builder_call_count, last_accept, _ntx_builder_server) =
        start_ntx_builder(note_id.into(), expected.clone()).await;
    let (source_rpc, source_store, _source_server) =
        start_source_rpc(ntx_builder, dummy_client::<ValidatorClient>()).await;
    let local_store = TestStore::start().await;
    let full_node = RpcService::new(
        Arc::clone(&local_store.state),
        RpcBackend::full_node(source_rpc, None),
        None,
        NonZeroUsize::new(1_000).unwrap(),
        None,
        crate::SyncAccountConfig::default(),
    );

    let original_accept = format!(
        "application/vnd.miden; version={}; genesis={}",
        env!("CARGO_PKG_VERSION"),
        source_store.genesis_commitment().to_hex(),
    );
    let mut request = Request::new(proto::miden::node::v1::GetNetworkNoteStatusRequest {
        note_id: Some(note_id.into()),
    });
    request.metadata_mut().insert(ACCEPT.as_str(), original_accept.parse().unwrap());

    let response = full_node
        .get_network_note_status(request)
        .await
        .expect("full-node RPC should forward network note status request")
        .into_inner();

    assert_eq!(response, expected);
    assert_eq!(
        *last_accept.lock().expect("last_accept mutex should not be poisoned"),
        Some(original_accept),
    );
}

#[rstest::rstest]
#[case::with_fee_notes(true)]
#[case::without_fee_notes(false)]
#[tokio::test(flavor = "multi_thread")]
async fn full_node_forwards_complete_transaction_batch_to_source_rpc(#[case] include_fee: bool) {
    let fixture = build_valid_batch_fixture(include_fee).await;
    let (validator, _validator_call_count, _last_accept, validator_server) =
        start_validator(test_encryption_key(), None).await;
    let validators = vec![validator];
    let _validator_guard = validator_server;
    let previous = validator_clients(validators.clone());
    let (source_rpc, source_store, _source_server) = start_source_rpc_with_genesis(
        dummy_client::<NtxBuilderClient>(),
        validators,
        Some(&fixture.chain),
    )
    .await;
    // A second submission can reach the same validators with freshly sealed effects.
    crate::server::api::submit_batch_to_validators(
        &source_store.state,
        &previous,
        &fixture.proposed_batch,
        &fixture.request.sealed_transaction_inputs,
        &EncryptionKeyCache::default(),
    )
    .await
    .unwrap();
    drop(previous);
    let local_store = TestStore::start_from_mock_genesis(&fixture.chain).await;
    let full_node = RpcService::new(
        Arc::clone(&local_store.state),
        RpcBackend::full_node(source_rpc, None),
        None,
        NonZeroUsize::new(1_000_000).unwrap(),
        None,
        crate::SyncAccountConfig::default(),
    );

    let mut malformed = fixture.request.clone();
    malformed.sealed_transaction_inputs.clear();
    let error = full_node
        .submit_proven_tx_batch(Request::new(proto::miden::node::v1::SubmitProvenTxBatchRequest {
            submission: Some(malformed),
        }))
        .await
        .expect_err("batch submission must require one sealed input per transaction");
    assert_eq!(error.code(), tonic::Code::InvalidArgument);
    assert!(error.message().contains("sealed transaction input count"), "{error}");

    let response = full_node
        .submit_proven_tx_batch(Request::new(proto::miden::node::v1::SubmitProvenTxBatchRequest {
            submission: Some(fixture.request),
        }))
        .await
        .expect("full-node RPC should forward both structured batch fields to its source")
        .into_inner();

    assert_eq!(response.block_num, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn sequencer_authenticated_rpc_accepts_user_batch_without_fee_notes() {
    use proto::miden::sequencer::{v1, v2};

    let fixture = build_valid_batch_fixture(false).await;
    let store = TestStore::start_from_mock_genesis(&fixture.chain).await;
    let (mut client, _guard) = start_test_sequencer(&store).await;
    let mut auth_inputs = Vec::new();
    for tx in fixture.proposed_batch.transactions() {
        auth_inputs.push(get_tx_inputs(&store.state, tx).await.unwrap().into());
    }
    let request = proto::miden::sequencer::v1::AuthenticatedTransactionBatch {
        proposed_batch: fixture.request.proposed_batch,
        batch_proof: fixture.request.batch,
        auth_inputs,
    };

    for (commitment, code) in invalid_admissions(vec![0; 32]) {
        let v1 = client
            .submit_authenticated_tx_batch(v1::SubmitAuthenticatedTxBatchRequest {
                validator_config_commitment: commitment.clone(),
                batch: Some(request.clone()),
            })
            .await
            .unwrap_err();
        let v2 = client
            .v2()
            .submit_authenticated_tx_batch(v2::SubmitAuthenticatedTxBatchRequest {
                validator_config_commitment: commitment,
                batch: Some(request.clone()),
            })
            .await
            .unwrap_err();
        assert_admission_error(&v1, &v2, code);
    }
    let response = client
        .submit_authenticated_tx_batch(v1::SubmitAuthenticatedTxBatchRequest {
            validator_config_commitment: store.admission_commitment(),
            batch: Some(request),
        })
        .await
        .expect("the sequencer should accept a user batch without fee output notes")
        .into_inner();

    assert_eq!(response.block_num, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn v2_authenticated_batch_distinguishes_invalid_inputs_from_invalid_proofs() {
    use proto::miden::sequencer::{v1, v2};

    let fixture = build_valid_batch_fixture(false).await;
    let store = TestStore::start_from_mock_genesis(&fixture.chain).await;
    let (client, _guard) = start_test_sequencer(&store).await;
    let inputs = get_tx_inputs(&store.state, &fixture.proposed_batch.transactions()[0])
        .await
        .unwrap();
    let batch = v1::AuthenticatedTransactionBatch {
        proposed_batch: fixture.request.proposed_batch,
        batch_proof: fixture.request.batch,
        auth_inputs: vec![inputs.into()],
    };
    let mut missing = batch.clone();
    missing.auth_inputs.clear();
    let mut missing_nullifier = batch.clone();
    missing_nullifier.auth_inputs[0].nullifiers.clear();
    let mut wrong_account = batch.clone();
    wrong_account.auth_inputs[0].account_id =
        Some(AccountId::try_from(ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET).unwrap().into());
    let mut mismatched = batch.clone();
    mismatched
        .batch_proof
        .as_mut()
        .unwrap()
        .expiration_block_num
        .as_mut()
        .unwrap()
        .block_num -= 1;
    let mut malformed = batch.clone();
    malformed.auth_inputs[0]
        .nullifiers
        .push(batch.auth_inputs[0].nullifiers[0].clone());
    let mut invalid = batch;
    invalid.proposed_batch.as_mut().unwrap().transactions[0].proof =
        Some(miden_protocol::testing::dummy_execution_proof().into());

    for (batch, reason) in [
        (missing, "INVALID_REQUEST"),
        (missing_nullifier, "INVALID_REQUEST"),
        (wrong_account, "INVALID_REQUEST"),
        (mismatched, "INVALID_REQUEST"),
        (malformed, "INVALID_REQUEST"),
        (invalid, "INVALID_PROOF"),
    ] {
        let status = client
            .v2()
            .submit_authenticated_tx_batch(v2::SubmitAuthenticatedTxBatchRequest {
                validator_config_commitment: store.admission_commitment(),
                batch: Some(batch),
            })
            .await
            .unwrap_err();
        assert_eq!(status.code(), Code::InvalidArgument);
        error_info(&status, reason);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn v2_submit_proven_tx_reports_pending_account_commitment_mismatch() {
    let fixture = build_valid_batch_fixture(true).await;
    let store = TestStore::start_from_mock_genesis(&fixture.chain).await;
    let transaction = fixture.proposed_batch.transactions()[0].as_ref();
    let current_commitment = transaction.account_update().final_state_commitment();
    let guard = TestServerGuard(CancellationToken::new());
    let block_producer = BlockProducerApi::new(
        Arc::clone(&store.state),
        store.state.committed_tip(),
        BlockProducerApiConfig::default(),
        guard.0.clone(),
    );

    let (validator, _, _, _validator_guard) = start_validator(test_encryption_key(), None).await;
    let validators = vec![validator];
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let rpc = Rpc {
        listener,
        state: Arc::clone(&store.state),
        mode: RpcMode::sequencer(
            block_producer,
            validator_clients(validators),
            AccountAdmission::enabled(store.bootstrap_allowlist()),
        ),
        ntx_builder: None,
        transaction_encryption_key_refresh_interval: Rpc::DEFAULT_KEY_REFRESH_INTERVAL,
        grpc_options: GrpcOptions::test(),
        network_tx_auth: None,
        sync_account: crate::SyncAccountConfig::default(),
    };
    task::spawn(rpc.serve(guard.0.clone()));

    let mut client = connect_rpc::<RpcV2Client>(address).await;
    let request = || {
        let mut request = Request::new(v2::SubmitProvenTxRequest {
            submission: Some(proto::submission::ProvenTransactionSubmission {
                transaction: Some(transaction.into()),
                sealed_transaction_inputs: Some(test_sealed_transaction_inputs()),
            }),
        });
        let accept =
            format!("application/vnd.miden; genesis={}", store.genesis_commitment().to_hex());
        request.metadata_mut().insert(ACCEPT.as_str(), accept.parse().unwrap());
        request
    };

    client.submit_proven_tx(request()).await.unwrap();
    let status = client.submit_proven_tx(request()).await.unwrap_err();
    assert_eq!(status.code(), Code::Aborted, "{status}");
    let info = error_info(&status, "ACCOUNT_COMMITMENT_MISMATCH");
    assert_eq!(info.metadata["accountId"], transaction.account_id().to_hex());
    assert_eq!(info.metadata["currentCommitment"], current_commitment.to_hex());
}

#[tokio::test(flavor = "multi_thread")]
async fn v2_single_and_batch_preserve_submission_failures() {
    use v2::node_service_server::NodeService as V2Api;

    let mut fixture = build_valid_batch_fixture(true).await;
    let mut store = TestStore::start_from_mock_genesis(&fixture.chain).await;
    let transaction = fixture.proposed_batch.transactions()[0].as_ref();
    {
        fixture.chain.add_pending_proven_transaction(transaction.clone());
        let (header, body, signatures, _) = fixture.chain.prove_next_block().unwrap().into_parts();
        let block = SignedBlock::new(header, body, signatures).unwrap();
        store.writer.apply_block(block, None).await.unwrap();
    }
    let (validator, _, _, _validator_guard) = start_validator(test_encryption_key(), None).await;
    let validators = vec![validator];
    let clients = validator_clients(validators);
    let guard = TestServerGuard(CancellationToken::new());
    let producer = BlockProducerApi::new(
        Arc::clone(&store.state),
        store.state.committed_tip(),
        BlockProducerApiConfig::default(),
        guard.0.clone(),
    );
    let rpc = RpcService::new(
        Arc::clone(&store.state),
        RpcBackend::sequencer(
            producer,
            clients,
            AccountAdmission::enabled(store.bootstrap_allowlist()),
        ),
        None,
        NonZeroUsize::MIN,
        None,
        crate::SyncAccountConfig::default(),
    );
    let single = V2Api::submit_proven_tx(
        &rpc,
        Request::new(v2::SubmitProvenTxRequest {
            submission: Some(proto::submission::ProvenTransactionSubmission {
                transaction: Some(transaction.into()),
                sealed_transaction_inputs: Some(test_sealed_transaction_inputs()),
            }),
        }),
    )
    .await
    .unwrap_err();
    let batch = V2Api::submit_proven_tx_batch(
        &rpc,
        Request::new(v2::SubmitProvenTxBatchRequest { submission: Some(fixture.request) }),
    )
    .await
    .unwrap_err();
    for status in [single, batch] {
        assert_eq!(status.code(), Code::Aborted, "{status}");
        let info = error_info(&status, "TRANSACTION_STATE_CONFLICT");
        assert!(!info.metadata.contains_key("currentCommitment"));
    }
}

#[tokio::test]
async fn authenticated_batch_reports_missing_request_fields() {
    let store = TestStore::start().await;
    let shutdown = CancellationToken::new();
    let block_producer = BlockProducerApi::new(
        Arc::clone(&store.state),
        0.into(),
        BlockProducerApiConfig::default(),
        shutdown,
    );
    let service = SequencerInternalService {
        state: Arc::clone(&store.state),
        block_producer,
        account_admission: AccountAdmission::enabled(store.bootstrap_allowlist()),
    };
    let malformed = proto::miden::sequencer::v1::AuthenticatedTransactionBatch {
        proposed_batch: Some(proto::transaction::ProposedBatch::default()),
        ..Default::default()
    };
    for (batch, missing_field) in [
        (None, "batch:"),
        (Some(malformed), "batch.proposed_batch.reference_block_header:"),
    ] {
        let error = service
            .submit_authenticated_tx_batch(Request::new(
                proto::miden::sequencer::v1::SubmitAuthenticatedTxBatchRequest {
                    validator_config_commitment: store.admission_commitment(),
                    batch,
                },
            ))
            .await
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::InvalidArgument);
        assert!(error.message().contains(missing_field), "{error}");
        assert!(error.message().contains("missing"), "{error}");
    }
}

// Batch-path coverage for the network-account gate is provided manually. The query layer is covered
// by the unit test in store::db::tests, and the RPC handler gate is covered by
// `rpc_rejects_post_deployment_network_account_tx`.

#[tokio::test]
async fn rpc_server_rejects_tx_submissions_without_genesis() {
    // Start the RPC.
    let (_, rpc_addr, store, _server) = start_rpc().await;
    let genesis = store.genesis_commitment();

    // Override the client so that the ACCEPT header is not set.
    let mut rpc_client =
        miden_node_proto::clients::Builder::new(Url::parse(&format!("http://{rpc_addr}")).unwrap())
            .without_tls()
            .with_timeout(Duration::from_secs(5))
            .without_metadata_version()
            .without_metadata_genesis()
            .without_otel_context_injection()
            .connect_lazy::<miden_node_proto::clients::RpcClient>();

    let (account, account_patch) = build_test_account([0; 32]);
    let tx = build_test_proven_tx(&account, &account_patch, genesis, store.fee_asset_id().await);

    let request = proto::submission::ProvenTransactionSubmission {
        transaction: Some((&tx).into()),
        sealed_transaction_inputs: Some(test_sealed_transaction_inputs()),
    };

    let response = rpc_client
        .submit_proven_tx(proto::miden::node::v1::SubmitProvenTxRequest {
            submission: Some(request),
        })
        .await;

    // Assert that the server rejected our request.
    assert!(response.is_err());

    // Assert that the error is due to the invalid account delta commitment.
    let err = response.as_ref().unwrap_err().message();
    assert!(
        err.contains(
            "server does not support any of the specified application/vnd.miden content types"
        ),
        "expected error message to reference incompatible content media types but got: {err:?}"
    );
}

/// Sends an arbitrary / irrelevant request to the RPC.
async fn send_request(
    rpc_client: &mut RpcClient,
) -> std::result::Result<
    tonic::Response<proto::miden::node::v1::GetBlockHeaderByNumberResponse>,
    tonic::Status,
> {
    let request = proto::miden::node::v1::GetBlockHeaderByNumberRequest {
        block_num: Some(0),
        include_mmr_proof: None,
        include_protocol_config: None,
    };
    rpc_client.get_block_header_by_number(request).await
}

async fn connect_rpc<C: GrpcClient>(address: std::net::SocketAddr) -> C {
    let endpoint = tonic::transport::Endpoint::from_shared(format!("http://{address}")).unwrap();
    let channel = endpoint.connect().await.expect("Failed to build channel");
    let interceptor = Interceptor::default();
    C::with_interceptor(
        miden_node_proto::clients::RecoveringChannel::new(endpoint, channel),
        interceptor,
    )
    .with_timeout(REQUEST_TIMEOUT)
}

/// Binds a socket on an available port, runs the RPC server on it, and returns a client to talk to
/// the server, along with the socket address.
async fn start_rpc() -> (RpcClient, std::net::SocketAddr, TestStore, TestServerGuard) {
    start_rpc_with_allowlist(false).await
}

async fn start_rpc_v2() -> (RpcV2Client, std::net::SocketAddr, TestStore, TestServerGuard) {
    start_rpc_with_allowlist(false).await
}

async fn start_rpc_with_allowlist<C: GrpcClient>(
    disabled: bool,
) -> (C, std::net::SocketAddr, TestStore, TestServerGuard) {
    let grpc_options = GrpcOptions::test();
    let store = TestStore::start().await;
    let allowlist = store.bootstrap_allowlist();
    let account_admission = if disabled {
        AccountAdmission::disabled(allowlist)
    } else {
        AccountAdmission::enabled(allowlist)
    };
    let block_producer_dir = new_tempdir();
    TestStore::bootstrap(&block_producer_dir).await;
    let (block_producer_state, ..) = State::for_tests(&block_producer_dir).await;
    let state = Arc::clone(&store.state);

    // Start the rpc component.
    let rpc_listener = TcpListener::bind("127.0.0.1:0").await.expect("Failed to bind rpc");
    let rpc_addr = rpc_listener.local_addr().expect("Failed to get rpc address");
    let shutdown = CancellationToken::new();
    task::spawn({
        let shutdown = shutdown.clone();
        async move {
            // SAFETY: Using dummy validator URL for test - not actually contacted in this test
            let validator_url = Url::parse("http://127.0.0.1:0").unwrap();
            let block_producer = BlockProducerApi::new(
                block_producer_state,
                0.into(),
                BlockProducerApiConfig::default(),
                shutdown.clone(),
            );
            let validator = Builder::new(validator_url)
                .without_tls()
                .without_metadata_version()
                .without_metadata_genesis()
                .with_otel_context_injection()
                .connect_lazy::<ValidatorClient>();
            Rpc {
                listener: rpc_listener,
                state,
                mode: RpcMode::sequencer(
                    block_producer,
                    validator_clients(vec![validator]),
                    account_admission,
                ),
                ntx_builder: None,
                transaction_encryption_key_refresh_interval: Rpc::DEFAULT_KEY_REFRESH_INTERVAL,
                grpc_options,
                network_tx_auth: None,
                sync_account: crate::SyncAccountConfig::default(),
            }
            .serve(shutdown)
            .await
            .expect("Failed to start serving RPC");
        }
    });
    let rpc_client = connect_rpc(rpc_addr).await;

    (rpc_client, rpc_addr, store, TestServerGuard(shutdown))
}

#[tokio::test]
async fn register_account_validates_input_and_preserves_registrations() {
    let (mut rpc, addr, store, _server) = start_rpc().await;
    let allowlist = AccountAllowlist::load(
        DataDirectory::load(store.data_directory.clone())
            .unwrap()
            .allowlist_database_path(),
    )
    .unwrap();
    let [account, other] = [[0; 15], [1; 15]].map(|bytes| {
        AccountId::dummy(
            bytes,
            AccountIdVersion::Version1,
            AccountType::Private,
            AssetCallbackFlag::Disabled,
        )
    });
    let request = proto::miden::node::v1::RegisterAccountRequest {
        invitation_code: "abc".to_owned(),
        account_id: Some(account.into()),
    };
    let query =
        proto::miden::node::v1::IsAccountAllowedRequest { account_id: Some(account.into()) };
    assert!(!rpc.is_account_allowed(query).await.unwrap().into_inner().allowed);
    assert_eq!(
        rpc.register_account(request.clone()).await.unwrap_err().code(),
        tonic::Code::InvalidArgument
    );
    rpc = Builder::new(Url::parse(&format!("http://{addr}")).unwrap())
        .without_tls()
        .with_timeout(REQUEST_TIMEOUT)
        .without_metadata_version()
        .with_metadata_genesis(store.genesis_commitment())
        .without_otel_context_injection()
        .connect_lazy::<RpcClient>();
    for invalid in [
        proto::miden::node::v1::RegisterAccountRequest {
            invitation_code: String::new(),
            ..request.clone()
        },
        proto::miden::node::v1::RegisterAccountRequest { account_id: None, ..request.clone() },
        proto::miden::node::v1::RegisterAccountRequest {
            account_id: Some(proto::account::AccountId::default()),
            ..request.clone()
        },
    ] {
        assert_eq!(
            rpc.register_account(invalid).await.unwrap_err().code(),
            tonic::Code::InvalidArgument
        );
    }
    assert_eq!(
        rpc.register_account(request.clone()).await.unwrap_err().code(),
        tonic::Code::NotFound
    );
    let invitation = InvitationCode::from_hex_digest(
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    )
    .unwrap();
    allowlist
        .import_invitation(InvitationEntry {
            invitation_code: invitation.clone(),
            account_id: None,
        })
        .await
        .unwrap();
    let imported = allowlist.invitation_info(invitation.clone()).await.unwrap().unwrap();
    rpc.register_account(request.clone()).await.unwrap();
    rpc.register_account(request.clone()).await.unwrap();
    assert!(rpc.is_account_allowed(query).await.unwrap().into_inner().allowed);
    let conflict = proto::miden::node::v1::RegisterAccountRequest {
        account_id: Some(other.into()),
        ..request.clone()
    };
    assert_eq!(
        rpc.register_account(conflict).await.unwrap_err().code(),
        tonic::Code::AlreadyExists
    );
    let registered = allowlist.invitation_info(invitation).await.unwrap().unwrap();
    assert_eq!(registered.account_id, Some(account));
    assert_eq!(registered.allowlisted_at, imported.allowlisted_at);
    assert!(!allowlist.contains_account(other).await.unwrap());

    let unused = InvitationCode::new("unused").unwrap();
    allowlist
        .import_invitation(InvitationEntry {
            invitation_code: unused.clone(),
            account_id: None,
        })
        .await
        .unwrap();
    assert_eq!(
        rpc.register_account(proto::miden::node::v1::RegisterAccountRequest {
            invitation_code: "unused".to_owned(),
            ..request
        })
        .await
        .unwrap_err()
        .code(),
        tonic::Code::AlreadyExists
    );
    assert_eq!(allowlist.invitation_info(unused).await.unwrap().unwrap().account_id, None);
}

#[tokio::test]
async fn register_account_and_lookup_preserve_conversion_errors() {
    let (_, addr, store, _server) = start_rpc().await;
    let mut rpc = Builder::new(Url::parse(&format!("http://{addr}")).unwrap())
        .without_tls()
        .with_timeout(REQUEST_TIMEOUT)
        .without_metadata_version()
        .with_metadata_genesis(store.genesis_commitment())
        .without_otel_context_injection()
        .connect_lazy::<RpcClient>();
    for (account_id, stage, cause) in [
        (None, "failed to decode", "missing"),
        (Some(proto::account::AccountId::default()), "failed to decode", "version"),
        (
            Some(proto::account::AccountId {
                version: Some(proto::account::account_id::Version::V1(
                    proto::account::AccountIdV1 {
                        prefix: Some(proto::primitives::Felt { value: 0 }),
                        suffix: Some(proto::primitives::Felt { value: 0 }),
                    },
                )),
            }),
            "failed to verify",
            "not a known account ID version",
        ),
    ] {
        let registration_error = rpc
            .register_account(proto::miden::node::v1::RegisterAccountRequest {
                account_id,
                invitation_code: "abc".to_owned(),
            })
            .await
            .unwrap_err();
        let lookup_error = rpc
            .is_account_allowed(proto::miden::node::v1::IsAccountAllowedRequest { account_id })
            .await
            .unwrap_err();
        for error in [registration_error, lookup_error] {
            assert_eq!(error.code(), tonic::Code::InvalidArgument);
            assert!(error.message().contains("account_id"), "{error}");
            assert!(error.message().starts_with(stage), "{error}");
            assert!(error.message().contains(cause), "{error}");
        }
    }
}

#[rstest::rstest]
#[case::enabled(false)]
#[case::disabled(true)]
#[tokio::test]
async fn allowlist_database_failures_hide_the_cause(#[case] disabled: bool) {
    let (mut rpc, _addr, store, _server) = start_rpc_with_allowlist::<RpcClient>(disabled).await;
    let path = DataDirectory::load(store.data_directory.clone())
        .unwrap()
        .allowlist_database_path();
    fs_err::remove_file(path).unwrap();

    let account = AccountId::dummy(
        [0; 15],
        AccountIdVersion::Version1,
        AccountType::Private,
        AssetCallbackFlag::Disabled,
    );
    let mut request = Request::new(proto::miden::node::v1::RegisterAccountRequest {
        invitation_code: "abc".to_owned(),
        account_id: Some(account.into()),
    });
    request.metadata_mut().insert(
        ACCEPT.as_str(),
        format!("application/vnd.miden; genesis={}", store.genesis_commitment())
            .parse()
            .unwrap(),
    );

    let error = rpc.register_account(request).await.unwrap_err();
    assert_eq!(error.code(), tonic::Code::Internal);
    assert_eq!(error.message(), "account registry database operation failed");

    let query =
        proto::miden::node::v1::IsAccountAllowedRequest { account_id: Some(account.into()) };
    if disabled {
        assert!(rpc.is_account_allowed(query).await.unwrap().into_inner().allowed);
    } else {
        let error = rpc.is_account_allowed(query).await.unwrap_err();
        assert_eq!(error.code(), tonic::Code::Internal);
        assert_eq!(error.message(), "database error");
    }
}

#[tokio::test]
async fn full_nodes_forward_allowlist_requests_to_the_sequencer() {
    let (source_rpc, _addr, source_store, _server) = start_rpc().await;
    let source_dir = DataDirectory::load(source_store.data_directory.clone()).unwrap();
    let allowlist = AccountAllowlist::load(source_dir.allowlist_database_path()).unwrap();
    let store = TestStore::start().await;
    for (index, pre_auth) in [None, Some(pre_auth_submission(vec![dummy_client()], dummy_client()))]
        .into_iter()
        .enumerate()
    {
        let account = AccountId::dummy(
            [u8::try_from(index).unwrap(); 15],
            AccountIdVersion::Version1,
            AccountType::Private,
            AssetCallbackFlag::Disabled,
        );
        let code = format!(" invitation-\u{e9}-{index}\n");
        let invitation = InvitationCode::new(&code).unwrap();
        let rpc = RpcService::new(
            Arc::clone(&store.state),
            RpcBackend::full_node(source_rpc.clone(), pre_auth),
            None,
            NonZeroUsize::new(1).unwrap(),
            None,
            crate::SyncAccountConfig::default(),
        );
        let registration = proto::miden::node::v1::RegisterAccountRequest {
            invitation_code: code.clone(),
            account_id: Some(account.into()),
        };
        let code_query = || {
            Request::new(proto::miden::node::v1::IsInvitationCodeValidRequest {
                invitation_code: code.clone(),
            })
        };
        let request = || {
            let mut request = Request::new(registration.clone());
            request.metadata_mut().insert(
                ACCEPT.as_str(),
                format!("application/vnd.miden; genesis={}", source_store.genesis_commitment())
                    .parse()
                    .unwrap(),
            );
            request
        };
        let query = || {
            let mut query = Request::new(proto::miden::node::v1::IsAccountAllowedRequest {
                account_id: Some(account.into()),
            });
            *query.metadata_mut() = request().metadata().clone();
            query
        };
        assert!(!rpc.is_account_allowed(query()).await.unwrap().into_inner().allowed);
        let response = rpc.is_invitation_code_valid(code_query()).await.unwrap().into_inner();
        assert!(!response.valid);
        assert_eq!(response.account_id, None);
        assert_eq!(
            rpc.register_account(request()).await.unwrap_err().code(),
            tonic::Code::NotFound
        );
        allowlist
            .import_invitation(InvitationEntry {
                invitation_code: invitation.clone(),
                account_id: None,
            })
            .await
            .unwrap();
        let response = rpc.is_invitation_code_valid(code_query()).await.unwrap().into_inner();
        assert!(response.valid);
        assert_eq!(response.account_id, None);
        rpc.register_account(request()).await.unwrap();
        rpc.register_account(request()).await.unwrap();
        assert!(rpc.is_account_allowed(query()).await.unwrap().into_inner().allowed);
        let response = rpc.is_invitation_code_valid(code_query()).await.unwrap().into_inner();
        assert!(!response.valid);
        assert_eq!(response.account_id, Some(account.into()));
        let mut wrong_network = query();
        wrong_network.metadata_mut().insert(
            ACCEPT.as_str(),
            format!("application/vnd.miden; genesis={}", Word::empty()).parse().unwrap(),
        );
        assert_eq!(
            rpc.is_account_allowed(wrong_network).await.unwrap_err().code(),
            tonic::Code::InvalidArgument
        );
        assert_eq!(
            allowlist.invitation_info(invitation).await.unwrap().unwrap().account_id,
            Some(account)
        );
    }
    assert!(
        !DataDirectory::load(store.data_directory.clone())
            .unwrap()
            .allowlist_database_path()
            .exists()
    );
}

#[tokio::test]
async fn get_limits_endpoint() {
    // Start the RPC and store
    let (mut rpc_client, _rpc_addr, _store, _server) = start_rpc().await;

    // Call the get_limits endpoint
    let response = rpc_client
        .get_limits(proto::miden::node::v1::GetLimitsRequest {})
        .await
        .expect("get_limits should succeed");
    let limits = response.into_inner();

    // Verify the response contains expected endpoints and limits
    assert!(!limits.endpoints.is_empty(), "endpoints should not be empty");

    let sync_transactions =
        limits.endpoints.get("SyncTransactions").expect("SyncTransactions should exist");
    assert_eq!(
        sync_transactions.parameters.get(QueryParamAccountIdLimit::PARAM_NAME),
        Some(&(QueryParamAccountIdLimit::LIMIT as u32)),
        "SyncTransactions {} limit should be {}",
        QueryParamAccountIdLimit::PARAM_NAME,
        QueryParamAccountIdLimit::LIMIT
    );

    // Verify SyncNullifiers endpoint
    let sync_nullifiers =
        limits.endpoints.get("SyncNullifiers").expect("SyncNullifiers should exist");
    assert_eq!(
        sync_nullifiers.parameters.get(QueryParamNullifierPrefixLimit::PARAM_NAME),
        Some(&(QueryParamNullifierPrefixLimit::LIMIT as u32)),
        "SyncNullifiers {} limit should be {}",
        QueryParamNullifierPrefixLimit::PARAM_NAME,
        QueryParamNullifierPrefixLimit::LIMIT
    );

    // Verify SyncNotes endpoint
    let sync_notes = limits.endpoints.get("SyncNotes").expect("SyncNotes should exist");
    assert_eq!(
        sync_notes.parameters.get(QueryParamNoteTagLimit::PARAM_NAME),
        Some(&(QueryParamNoteTagLimit::LIMIT as u32)),
        "SyncNotes {} limit should be {}",
        QueryParamNoteTagLimit::PARAM_NAME,
        QueryParamNoteTagLimit::LIMIT
    );

    // The account vault and storage-map endpoints accept a singular account_id, not a repeated
    // list, so they do not have list parameter limits.
    assert!(
        !limits.endpoints.contains_key("SyncAccountVault"),
        "SyncAccountVault should not have list parameter limits"
    );
    assert!(
        !limits.endpoints.contains_key("SyncAccountStorageMaps"),
        "SyncAccountStorageMaps should not have list parameter limits"
    );

    // Verify GetNotesById endpoint
    let get_notes_by_id = limits.endpoints.get("GetNotesById").expect("GetNotesById should exist");
    assert_eq!(
        get_notes_by_id.parameters.get(QueryParamNoteIdLimit::PARAM_NAME),
        Some(&(QueryParamNoteIdLimit::LIMIT as u32)),
        "GetNotesById {} limit should be {}",
        QueryParamNoteIdLimit::PARAM_NAME,
        QueryParamNoteIdLimit::LIMIT
    );

    // Verify GetAccount endpoint advertises both the per-key and per-slot storage map limits.
    let get_account = limits.endpoints.get("GetAccount").expect("GetAccount should exist");
    assert_eq!(
        get_account.parameters.get(QueryParamVaultAssetLimit::PARAM_NAME),
        Some(&(QueryParamVaultAssetLimit::LIMIT as u32)),
    );
    assert_eq!(
        get_account.parameters.get(QueryParamStorageMapKeyTotalLimit::PARAM_NAME),
        Some(&(QueryParamStorageMapKeyTotalLimit::LIMIT as u32)),
        "GetAccount {} limit should be {}",
        QueryParamStorageMapKeyTotalLimit::PARAM_NAME,
        QueryParamStorageMapKeyTotalLimit::LIMIT
    );
    assert_eq!(
        get_account.parameters.get(QueryParamStorageMapSlotLimit::PARAM_NAME),
        Some(&(QueryParamStorageMapSlotLimit::LIMIT as u32)),
        "GetAccount {} limit should be {}",
        QueryParamStorageMapSlotLimit::PARAM_NAME,
        QueryParamStorageMapSlotLimit::LIMIT
    );
}

#[tokio::test]
async fn sync_endpoints_preserve_account_verification_context() {
    let (mut rpc_client, _rpc_addr, _store, _server) = start_rpc().await;
    let invalid_id = proto::account::AccountId {
        version: Some(proto::account::account_id::Version::V1(proto::account::AccountIdV1 {
            prefix: Some(proto::primitives::Felt { value: 0 }),
            suffix: Some(proto::primitives::Felt { value: 0 }),
        })),
    };
    let block_range = Some(proto::miden::node::v1::BlockRange { block_from: 0, block_to: 0 });
    let storage_error = rpc_client
        .sync_account_storage_maps(proto::miden::node::v1::SyncAccountStorageMapsRequest {
            account_id: Some(invalid_id),
            block_range,
        })
        .await
        .unwrap_err();
    let vault_error = rpc_client
        .sync_account_vault(proto::miden::node::v1::SyncAccountVaultRequest {
            account_id: Some(invalid_id),
            block_range,
        })
        .await
        .unwrap_err();
    let valid_id = AccountId::dummy(
        [7; 15],
        AccountIdVersion::Version1,
        AccountType::Public,
        AssetCallbackFlag::Disabled,
    );
    let transactions_error = rpc_client
        .sync_transactions(proto::miden::node::v1::SyncTransactionsRequest {
            account_ids: vec![valid_id.into(), invalid_id],
            block_range,
        })
        .await
        .unwrap_err();

    for (error, field) in [
        (storage_error, "account_id:"),
        (vault_error, "account_id:"),
        (transactions_error, "account_ids[1]:"),
    ] {
        assert_eq!(error.code(), tonic::Code::InvalidArgument);
        assert_eq!(error.details(), &[2]);
        assert!(error.message().starts_with(field), "{error}");
        assert!(error.message().contains("not a known account ID version"), "{error}");
    }
}

#[tokio::test]
async fn sync_endpoints_reject_filters_over_the_advertised_limit() {
    let (mut client, _addr, _store, _server) = start_rpc().await;
    let block_range = Some(proto::miden::node::v1::BlockRange { block_from: 0, block_to: 0 });
    let notes = client
        .sync_notes(proto::miden::node::v1::SyncNotesRequest {
            note_tags: vec![0; QueryParamNoteTagLimit::LIMIT + 1],
            block_range,
        })
        .await
        .unwrap_err();
    assert_eq!(notes.code(), tonic::Code::OutOfRange);
    assert!(notes.message().contains("note_tag exceeded limit"), "{notes}");

    let nullifiers = client
        .sync_nullifiers(proto::miden::node::v1::SyncNullifiersRequest {
            nullifiers: vec![0; QueryParamNullifierPrefixLimit::LIMIT + 1],
            prefix_len: 16,
            block_range,
        })
        .await
        .unwrap_err();
    assert_eq!(nullifiers.code(), tonic::Code::OutOfRange);
    assert!(nullifiers.message().contains("nullifier_prefix exceeded limit"), "{nullifiers}");
}

#[tokio::test]
async fn sync_transactions_rejects_oversized_requests_before_decoding_fields() {
    let (mut rpc_client, _rpc_addr, _store, _server) = start_rpc().await;
    let error = rpc_client
        .sync_transactions(proto::miden::node::v1::SyncTransactionsRequest {
            block_range: Some(proto::miden::node::v1::BlockRange { block_from: 0, block_to: 0 }),
            account_ids: vec![
                proto::account::AccountId::default();
                QueryParamAccountIdLimit::LIMIT + 1
            ],
        })
        .await
        .unwrap_err();

    assert_eq!(error.code(), tonic::Code::OutOfRange);
    assert!(error.message().contains("account_id exceeded limit"), "{error}");
}

#[tokio::test]
async fn sync_chain_mmr_returns_delta() {
    use miden_protocol::block::BlockHeader;
    let (mut rpc_client, _rpc_addr, _store, _server) = start_rpc().await;

    let request = proto::miden::node::v1::SyncChainMmrRequest {
        current_client_block_height: 0,
        finality_level: proto::miden::node::v1::FinalityLevel::Committed.into(),
    };
    let response = rpc_client.sync_chain_mmr(request).await.expect("sync_chain_mmr should succeed");
    let response = response.into_inner();

    let mmr_delta = response.mmr_delta.expect("mmr_delta should exist");
    assert_eq!(mmr_delta.forest, 0);
    assert_eq!(mmr_delta.update_data, []);
    let config: ProtocolConfig = response
        .protocol_config
        .expect("genesis config")
        .decode_fields()
        .unwrap()
        .verify()
        .unwrap();
    let header: BlockHeader = response
        .block_header
        .unwrap()
        .decode_fields()
        .unwrap()
        .build_unchecked()
        .unwrap();
    assert_eq!(config.to_commitment(), header.protocol_config_commitment());
}

#[tokio::test]
async fn header_protocol_config_is_opt_in() {
    use miden_protocol::block::BlockHeader;
    let (mut client, _, _store, _server) = start_rpc().await;
    for include in [None, Some(false), Some(true)] {
        let response = client
            .get_block_header_by_number(proto::miden::node::v1::GetBlockHeaderByNumberRequest {
                block_num: Some(0),
                include_mmr_proof: Some(true),
                include_protocol_config: include,
            })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(response.protocol_config.is_some(), include == Some(true));
        assert!(response.mmr_path.is_some());
        if let Some(config) = response.protocol_config {
            let config: ProtocolConfig = config.decode_fields().unwrap().verify().unwrap();
            let header: BlockHeader = response
                .block_header
                .unwrap()
                .decode_fields()
                .unwrap()
                .build_unchecked()
                .unwrap();
            assert_eq!(config.to_commitment(), header.protocol_config_commitment());
        }
    }
    let response = client
        .get_block_header_by_number(proto::miden::node::v1::GetBlockHeaderByNumberRequest {
            block_num: Some(1),
            include_mmr_proof: None,
            include_protocol_config: Some(true),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(response.block_header.is_none());
    assert!(response.protocol_config.is_none());
}

#[test]
fn sync_chain_mmr_block_header_matches_chain_commitment() {
    use miden_protocol::block::BlockHeader;
    use miden_protocol::crypto::merkle::mmr::{Forest, Mmr, MmrPeaks, PartialMmr};

    // Build 5 blocks, each with chain_commitment = MMR peaks hash before the block was added.
    let mut server_mmr = Mmr::new();
    let mut headers = Vec::new();
    for i in 0..5u32 {
        let chain_commitment = server_mmr.peaks().hash_peaks();
        let header = BlockHeader::mock(i, Some(chain_commitment), None, &[]);
        server_mmr.add(header.commitment()).unwrap();
        headers.push(header);
    }

    // Client bootstraps with genesis.
    let mut client_mmr =
        PartialMmr::from_peaks(MmrPeaks::new(Forest::new(0).unwrap(), vec![]).unwrap());
    client_mmr.add(headers[0].commitment(), false).unwrap();

    // First delta: block_from=0, block_to=2, so from_forest=1, to_forest=2.
    let delta = server_mmr.get_delta(Forest::new(1).unwrap(), Forest::new(2).unwrap()).unwrap();
    client_mmr.apply(delta).unwrap();
    assert_eq!(client_mmr.peaks().hash_peaks(), headers[2].chain_commitment());
    client_mmr.add(headers[2].commitment(), false).unwrap();

    // Second delta: block_from=2, block_to=4, so from_forest=3, to_forest=4.
    let delta = server_mmr.get_delta(Forest::new(3).unwrap(), Forest::new(4).unwrap()).unwrap();
    client_mmr.apply(delta).unwrap();
    assert_eq!(client_mmr.peaks().hash_peaks(), headers[4].chain_commitment());
    client_mmr.add(headers[4].commitment(), false).unwrap();

    assert_eq!(client_mmr.peaks().hash_peaks(), server_mmr.peaks().hash_peaks());
}

#[tokio::test]
async fn sync_nullifiers_accepts_raw_high_bit_prefixes() {
    use miden_node_proto::generated::miden::node::v1::{BlockRange, SyncNullifiersRequest};

    let (mut client, _, _store, _server) = start_rpc().await;
    let response = client
        .sync_nullifiers(SyncNullifiersRequest {
            block_range: Some(BlockRange { block_from: 0, block_to: 0 }),
            prefix_len: 16,
            nullifiers: vec![0x7fff, 0x8000, 0xffff],
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(response.nullifiers, []);
}

/// A nullifier prefix that does not fit in the requested 16-bit prefix length must be rejected with
/// `InvalidArgument`. The store narrows prefixes with `prefix as u16`, so without this check 65536
/// would be truncated to 0 and silently query a different prefix than the client requested.
#[tokio::test]
async fn sync_nullifiers_rejects_prefix_above_u16() {
    let (mut rpc_client, _rpc_addr, _store, _server) = start_rpc().await;

    let status = rpc_client
        .sync_nullifiers(proto::miden::node::v1::SyncNullifiersRequest {
            block_range: Some(proto::miden::node::v1::BlockRange { block_from: 0, block_to: 0 }),
            prefix_len: 16,
            nullifiers: vec![u32::from(u16::MAX) + 1],
        })
        .await
        .expect_err("sync_nullifiers should reject a prefix that does not fit in 16 bits");

    assert_eq!(status.code(), tonic::Code::InvalidArgument);
    assert!(
        status.message().contains("does not fit"),
        "error should mention the prefix does not fit, got: {}",
        status.message()
    );
}

#[tokio::test]
async fn block_subscription_starts_with_matching_config() {
    let (mut client, _, _store, _server) = start_rpc().await;
    let mut stream = client
        .block_subscription(proto::miden::node::v1::BlockSubscriptionRequest { block_from: 0 })
        .await
        .unwrap()
        .into_inner();
    let event = stream.message().await.unwrap().unwrap();
    let block: SignedBlock =
        event.block.unwrap().decode_fields().unwrap().build_unchecked().unwrap();
    let config: ProtocolConfig = event
        .protocol_config
        .expect("initial config")
        .decode_fields()
        .unwrap()
        .verify()
        .unwrap();
    assert_eq!(config.to_commitment(), block.header().protocol_config_commitment());
}

#[tokio::test]
async fn subscriptions_allow_more_than_ten_concurrent_clients() {
    let (mut client, _, _store, _server) = start_rpc().await;
    let mut block_streams = Vec::new();
    let mut proof_streams = Vec::new();

    for _ in 0..16 {
        block_streams.push(
            client
                .block_subscription(proto::miden::node::v1::BlockSubscriptionRequest {
                    block_from: 1,
                })
                .await
                .expect("block subscription should be accepted")
                .into_inner(),
        );
        proof_streams.push(
            client
                .proof_subscription(proto::miden::node::v1::ProofSubscriptionRequest {
                    block_from: 1,
                })
                .await
                .expect("proof subscription should be accepted")
                .into_inner(),
        );
    }
}

async fn next_block_with_protocol_config(
    store: &TestStore,
    config: &ProtocolConfig,
) -> SignedBlock {
    next_sync_test_block(store, config, None, vec![]).await
}

async fn next_sync_test_block(
    store: &TestStore,
    config: &ProtocolConfig,
    validators: Option<ValidatorConfig>,
    notes: Vec<OutputNote>,
) -> SignedBlock {
    use miden_protocol::block::{BlockBody, BlockHeader};
    use miden_protocol::crypto::merkle::mmr::Mmr;

    let headers = store
        .state
        .read(|view| {
            let chain_tip = view.block_num().as_u32();
            view.select_block_headers((0..=chain_tip).map(BlockNumber::from))
        })
        .await
        .unwrap();
    let parent = headers.last().expect("chain should have a parent block").clone();
    let mut mmr = Mmr::new();
    for header in &headers {
        mmr.add(header.commitment()).unwrap();
    }
    let batches = if notes.is_empty() {
        vec![]
    } else {
        vec![notes.into_iter().enumerate().collect()]
    };
    let body = BlockBody::new(
        vec![],
        batches,
        vec![],
        Vec::new(),
        PublicTransactionLogs::default(),
        BlockCodePatch::default(),
    )
    .unwrap();

    let header = BlockHeader::new(
        parent.commitment(),
        parent.block_num().child(),
        mmr.peaks().hash_peaks(),
        parent.account_root(),
        parent.nullifier_root(),
        parent.code_tree_root(),
        body.compute_block_note_tree().root(),
        body.compute_transactions_commitment(),
        validators.unwrap_or_else(|| parent.validator_config().clone()),
        parent.fee_parameters().clone(),
        config.to_commitment(),
        None,
        parent.timestamp() + 1,
    );
    SignedBlock::new_unchecked(header, body, BlockSignatures::new(vec![]).unwrap())
}

/// Adds a second validator at height two and raises the quorum to two at height three.
async fn commit_sync_checkpoints(store: &mut TestStore, config: &ProtocolConfig) {
    let a = genesis_validator();
    let b = replacement_validator();
    let single = ValidatorConfig::new(vec![a.public_key()], 1).unwrap();
    let validators = vec![a.public_key(), b.public_key()];
    let one_of_two = ValidatorConfig::new(validators.clone(), 1).unwrap();
    let two_of_two = ValidatorConfig::new(validators, 2).unwrap();
    let a_only: &[_] = &[&a];
    let both: &[_] = &[&a, &b];
    for (signers, validators) in [
        (a_only, single),
        (a_only, one_of_two),
        (a_only, two_of_two.clone()),
        (both, two_of_two.clone()),
        (both, two_of_two),
    ] {
        let (header, body, _) =
            next_sync_test_block(store, config, Some(validators), vec![]).await.into_parts();
        let signatures = signers
            .iter()
            .map(|key| {
                miden_protocol::block::ValidatorSignature::new(
                    key.public_key(),
                    key.sign(header.commitment()),
                )
            })
            .collect();
        let signatures = BlockSignatures::new(signatures).unwrap();
        let block = SignedBlock::new(header, body, signatures).unwrap();
        store.writer.apply_block(block, None).await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn v2_chain_checkpoints_authenticate_successive_quorums() {
    use miden_protocol::crypto::merkle::mmr::PartialMmr;

    let (mut client, _, mut store, _guard) = start_rpc_v2().await;
    let genesis = store.block_header(Some(BlockNumber::GENESIS)).await;
    let config = store.protocol_config(genesis.protocol_config_commitment()).await.unwrap();
    commit_sync_checkpoints(&mut store, &config).await;

    let mut trusted = genesis.validator_config().clone();
    let mut mmr = PartialMmr::default();
    mmr.add(genesis.commitment(), false).unwrap();
    let mut pinned = None;
    for (start, end, tip) in [(0, 2, 5), (2, 3, 6), (3, 5, 6)] {
        let response = client
            .sync_chain_mmr(v2::SyncChainMmrRequest {
                current_client_block_height: start,
                target_block_num: pinned,
                finality_level: v2::FinalityLevel::Committed.into(),
            })
            .await
            .unwrap()
            .into_inner();
        let range = response.block_range.unwrap();
        assert_eq!((range.block_from, range.block_to), (start, end));
        assert_eq!(response.chain_tip, tip);
        pinned.get_or_insert(response.chain_tip);
        let header = store.block_header(Some(end.into())).await;
        assert_eq!(response.block_header, Some(header.clone().into()));
        let signatures = response
            .block_signatures
            .into_iter()
            .map(|sig| sig.decode_fields().unwrap().verify().unwrap())
            .collect();
        BlockSignatures::new(signatures)
            .unwrap()
            .verify_against(header.commitment(), &trusted)
            .unwrap();
        mmr.apply(response.mmr_delta.unwrap().decode_fields().unwrap().verify().unwrap())
            .unwrap();
        assert_eq!(mmr.peaks().hash_peaks(), header.chain_commitment());
        mmr.add(header.commitment(), false).unwrap();
        trusted = header.validator_config().clone();
        if start == 0 {
            let later = next_sync_test_block(&store, &config, None, vec![]).await;
            store.writer.apply_block(later, None).await.unwrap();
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn sync_chain_mmr_v2_verifies_quorum_changes_at_a_pinned_target() {
    use miden_protocol::block::BlockHeader;
    use miden_protocol::crypto::merkle::mmr::PartialMmr;
    use proto::miden::node::v1::{FinalityLevel, SyncChainMmrV2Request};

    let (mut client, _, mut store, _server) = start_rpc().await;
    let genesis = store.block_header(Some(BlockNumber::GENESIS)).await;
    let config = store.protocol_config(genesis.protocol_config_commitment()).await.unwrap();
    commit_sync_checkpoints(&mut store, &config).await;
    let legacy = client
        .sync_chain_mmr(proto::miden::node::v1::SyncChainMmrRequest::default())
        .await
        .unwrap()
        .into_inner();
    assert_eq!(legacy.block_range.unwrap().block_to, 5);

    let request = |start, target, finality: FinalityLevel| SyncChainMmrV2Request {
        current_client_block_height: start,
        target_height: target,
        finality_level: finality.into(),
    };
    let mut pinned = None;
    let mut trusted = genesis.validator_config().clone();
    let mut mmr = PartialMmr::default();
    mmr.add(genesis.commitment(), false).unwrap();
    for (start, end, tip) in [(0, 2, 5), (2, 3, 6), (3, 5, 6)] {
        let response = client
            .sync_chain_mmr_v2(request(start, pinned, FinalityLevel::Unspecified))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(response.chain_tip, tip);
        pinned.get_or_insert(response.chain_tip);
        let range = response.block_range.unwrap();
        assert_eq!((range.block_from, range.block_to), (start, end));
        let header: BlockHeader = response
            .block_header
            .unwrap()
            .decode_fields()
            .unwrap()
            .build_unchecked()
            .unwrap();
        assert_eq!(header.block_num(), end.into());
        let signatures = response
            .block_signatures
            .into_iter()
            .map(|signature| {
                let sig = signature.decode_fields().unwrap().verify().unwrap();
                let key =
                    trusted.keys().iter().find(|key| sig.verify(header.commitment(), key)).unwrap();
                miden_protocol::block::ValidatorSignature::new(key.clone(), sig)
            })
            .collect();
        BlockSignatures::new(signatures)
            .unwrap()
            .verify_against(header.commitment(), &trusted)
            .unwrap();
        let delta = response.mmr_delta.unwrap().decode_fields().unwrap().verify().unwrap();
        mmr.apply(delta).unwrap();
        assert_eq!(mmr.peaks().hash_peaks(), header.chain_commitment());
        mmr.add(header.commitment(), false).unwrap();
        trusted = header.validator_config().clone();
        assert_eq!(response.protocol_config.is_some(), start == 0);
        if start == 0 {
            let later = next_sync_test_block(&store, &config, None, vec![]).await;
            store.writer.apply_block(later, None).await.unwrap();
        }
    }
    for (start, target, finality, end, tip) in [
        (0, Some(0), FinalityLevel::Committed, 0, 6),
        (0, None, FinalityLevel::Proven, 0, 0),
        (1, Some(2), FinalityLevel::Committed, 2, 6),
        (3, Some(3), FinalityLevel::Committed, 3, 6),
        (3, None, FinalityLevel::Committed, 6, 6),
    ] {
        let response = client
            .sync_chain_mmr_v2(request(start, target, finality))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(response.block_range.unwrap().block_to, end);
        assert_eq!(response.chain_tip, tip);
        if start == end {
            let delta = response.mmr_delta.unwrap();
            assert_eq!(delta.forest, u64::from(start));
            assert_eq!(delta.update_data, []);
            let trusted_header = store.block_header(Some(start.into())).await;
            assert_eq!(response.block_header.unwrap(), trusted_header.into());
        }
    }
    for invalid in [
        SyncChainMmrV2Request { finality_level: 99, ..Default::default() },
        request(2, Some(1), FinalityLevel::Committed),
        request(0, Some(1), FinalityLevel::Proven),
    ] {
        assert_eq!(
            client.sync_chain_mmr_v2(invalid).await.unwrap_err().code(),
            tonic::Code::InvalidArgument
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn protocol_config_transitions_follow_response_headers() {
    use miden_node_proto::domain::protocol_config::ensure_protocol_config_is_present_and_matches_header;
    use miden_protocol::block::BlockHeader;
    use miden_protocol::protocol_config::KernelConfig;

    let (mut client, _, mut store, _server) = start_rpc().await;
    let genesis = store.block_header(Some(BlockNumber::GENESIS)).await;
    let a = store.protocol_config(genesis.protocol_config_commitment()).await.unwrap();
    let b = ProtocolConfig::new(
        a.fee_asset_id(),
        KernelConfig::new(Word::from([42u32, 0, 0, 0]), vec![]).unwrap(),
        a.batch_kernel().clone(),
        a.block_kernel().clone(),
        a.proof_verification().clone(),
    )
    .unwrap();

    for config in [&a, &b, &b, &a] {
        let block = next_block_with_protocol_config(&store, config).await;
        store.writer.apply_block(block, Some(config.clone())).await.unwrap();
    }

    for (height, included) in [(0, true), (1, false), (2, true), (3, true), (4, false)] {
        let response = client
            .sync_chain_mmr(proto::miden::node::v1::SyncChainMmrRequest {
                current_client_block_height: height,
                finality_level: proto::miden::node::v1::FinalityLevel::Committed.into(),
            })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(response.protocol_config.is_some(), included);
        let header: BlockHeader = response
            .block_header
            .unwrap()
            .decode_fields()
            .unwrap()
            .build_unchecked()
            .unwrap();
        assert_eq!(header.block_num(), 4.into());
        if included {
            assert_eq!(
                ensure_protocol_config_is_present_and_matches_header(
                    response.protocol_config,
                    &header
                )
                .unwrap(),
                a
            );
        }
    }

    let proven = client
        .sync_chain_mmr(proto::miden::node::v1::SyncChainMmrRequest {
            current_client_block_height: 0,
            finality_level: proto::miden::node::v1::FinalityLevel::Proven.into(),
        })
        .await
        .unwrap()
        .into_inner();
    let header: BlockHeader =
        proven.block_header.unwrap().decode_fields().unwrap().build_unchecked().unwrap();
    assert_eq!(header.block_num(), 0.into());
    assert_eq!(
        ensure_protocol_config_is_present_and_matches_header(proven.protocol_config, &header)
            .unwrap(),
        a
    );

    for start in [1, 2] {
        let mut stream = client
            .block_subscription(proto::miden::node::v1::BlockSubscriptionRequest {
                block_from: start,
            })
            .await
            .unwrap()
            .into_inner();
        for height in start..=4 {
            let response = stream.message().await.unwrap().unwrap();
            let block: SignedBlock =
                response.block.unwrap().decode_fields().unwrap().build_unchecked().unwrap();
            assert_eq!(block.header().block_num(), height.into());
            let included = height == start || height == 2 || height == 4;
            assert_eq!(response.protocol_config.is_some(), included);
            if included {
                let expected = if height == 2 || height == 3 { &b } else { &a };
                assert_eq!(
                    &ensure_protocol_config_is_present_and_matches_header(
                        response.protocol_config,
                        block.header()
                    )
                    .unwrap(),
                    expected
                );
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn invalid_protocol_config_does_not_advance_store() {
    use miden_protocol::asset::AssetId;
    use miden_protocol::testing::account_id::ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET_1;

    let mut store = TestStore::start().await;
    let header = store.block_header(None).await;
    let initial = store.protocol_config(header.protocol_config_commitment()).await.unwrap();
    let config = ProtocolConfig::current(AssetId::new_fungible(
        ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET_1.try_into().unwrap(),
    ))
    .unwrap();
    assert_ne!(config.to_commitment(), initial.to_commitment());

    let block = next_block_with_protocol_config(&store, &config).await;

    // Try applying without a matching protocol config
    assert!(store.writer.apply_block(block.clone(), None).await.is_err());
    assert!(store.writer.apply_block(block.clone(), Some(initial)).await.is_err());
    assert_eq!(store.state.committed_tip(), 0.into());
    assert!(store.state.load_block(1.into()).await.unwrap().is_none());
    assert!(store.protocol_config(config.to_commitment()).await.is_none());

    // Then apply with the matching protocol config
    store.writer.apply_block(block, Some(config.clone())).await.unwrap();
    assert_eq!(store.state.committed_tip(), 1.into());
    assert_eq!(store.protocol_config(config.to_commitment()).await, Some(config));
}

/// All paginated sync endpoints must reject a `block_to` that is greater than the chain tip.
///
/// After bootstrapping, the chain tip is the genesis block (0), so a range ending at block 1 is
/// beyond the tip. The range `0..=1` is otherwise valid (non-empty, start <= end), which isolates
/// the chain-tip check from the range-validity check.
#[tokio::test]
async fn sync_endpoints_reject_block_to_beyond_chain_tip() {
    let (mut rpc_client, rpc_addr, _store, _server) = start_rpc().await;

    // A range ending one block past the genesis tip; otherwise valid (non-empty, start <= end).
    let block_range = || Some(proto::miden::node::v1::BlockRange { block_from: 0, block_to: 1 });
    // Any public account id works: the chain-tip check happens before the account is queried.
    let account_id = || {
        Some(
            AccountId::dummy(
                [0; 15],
                AccountIdVersion::Version1,
                AccountType::Public,
                AssetCallbackFlag::Disabled,
            )
            .into(),
        )
    };

    let status = rpc_client
        .sync_nullifiers(proto::miden::node::v1::SyncNullifiersRequest {
            block_range: block_range(),
            prefix_len: 16,
            nullifiers: vec![],
        })
        .await
        .expect_err("sync_nullifiers should reject block_to beyond chain tip");
    assert_beyond_tip(&status, "sync_nullifiers");
    assert_eq!(status.details(), &[4]);

    let status = rpc_client
        .sync_notes(proto::miden::node::v1::SyncNotesRequest {
            block_range: block_range(),
            note_tags: vec![],
        })
        .await
        .expect_err("sync_notes should reject block_to beyond chain tip");
    assert_beyond_tip(&status, "sync_notes");
    assert_eq!(status.details(), &[2]);

    let status = rpc_client
        .sync_account_storage_maps(proto::miden::node::v1::SyncAccountStorageMapsRequest {
            block_range: block_range(),
            account_id: account_id(),
        })
        .await
        .expect_err("sync_account_storage_maps should reject block_to beyond chain tip");
    assert_beyond_tip(&status, "sync_account_storage_maps");
    assert_eq!(status.details(), &[5]);

    let status = rpc_client
        .sync_account_vault(proto::miden::node::v1::SyncAccountVaultRequest {
            block_range: block_range(),
            account_id: account_id(),
        })
        .await
        .expect_err("sync_account_vault should reject block_to beyond chain tip");
    assert_beyond_tip(&status, "sync_account_vault");
    assert_eq!(status.details(), &[4]);

    let status = connect_rpc::<RpcV2Client>(rpc_addr)
        .await
        .sync_account_vault(v2::SyncAccountVaultRequest {
            account_id: account_id(),
            range: Some(v2::SyncRange {
                from_block_exclusive: None,
                to_block_inclusive: 1,
            }),
        })
        .await
        .expect_err("v2 SyncAccountVault should reject block_to beyond chain tip");
    assert_eq!(status.code(), tonic::Code::OutOfRange);
    assert_eq!(error_info(&status, "FUTURE_TARGET").metadata["targetBlock"], "1");

    let status = rpc_client
        .sync_transactions(proto::miden::node::v1::SyncTransactionsRequest {
            block_range: block_range(),
            account_ids: vec![],
        })
        .await
        .expect_err("sync_transactions should reject block_to beyond chain tip");
    assert_beyond_tip(&status, "sync_transactions");
    assert_eq!(status.details(), &[5]);
}

fn block_with_many_empty_logs(template: &SignedBlock) -> (SignedBlock, TransactionLogs) {
    use miden_protocol::block::{BlockBody, BlockHeader};
    use miden_protocol::testing::account_id::{
        ACCOUNT_ID_PRIVATE_SENDER,
        ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET_1,
    };
    use miden_protocol::transaction::{
        InputNotes,
        LogTopic,
        OrderedTransactionHeaders,
        PublicTransactionLogs,
        TransactionHeader,
        TransactionLog,
        TransactionLogs,
    };
    let native = ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET_1.try_into().unwrap();
    let emitter = ACCOUNT_ID_PRIVATE_SENDER.try_into().unwrap();
    let log =
        TransactionLog::new(emitter, LogTopic::new(3_u32.into(), 4_u32.into()), vec![]).unwrap();
    let logs = TransactionLogs::new(vec![log; 64]).unwrap();
    let headers: Vec<_> = (1_u32..=2048)
        .map(|seed| {
            TransactionHeader::new(
                native,
                Word::from([seed; 4]),
                Word::from([seed + 1; 4]),
                InputNotes::default(),
                vec![],
                logs.commitment(),
                TransactionCodePatch::default().commitment(),
            )
            .unwrap()
        })
        .collect();
    let entries = headers.iter().map(|header| (header.id(), logs.clone())).collect();
    let public = PublicTransactionLogs::new(entries, headers.iter()).unwrap();
    let groups = headers
        .chunks(1024)
        .map(|chunk| OrderedTransactionHeaders::new_unchecked(chunk.to_vec()))
        .collect();
    let body =
        BlockBody::new(vec![], vec![], vec![], groups, public, BlockCodePatch::default()).unwrap();
    let t = template.header();
    let header = BlockHeader::new(
        t.prev_block_commitment(),
        t.block_num(),
        t.chain_commitment(),
        t.account_root(),
        t.nullifier_root(),
        t.code_tree_root(),
        body.compute_block_note_tree().root(),
        body.compute_transactions_commitment(),
        t.validator_config().clone(),
        t.fee_parameters().clone(),
        t.protocol_config_commitment(),
        None,
        t.timestamp(),
    );
    (
        SignedBlock::new_unchecked(header, body, BlockSignatures::new(vec![]).unwrap()),
        logs,
    )
}

async fn append_empty_blocks(store: &mut TestStore, previous: &BlockHeader, mut mmr: Mmr) {
    use miden_protocol::block::{BlockBody, BlockHeader};
    use miden_protocol::transaction::PublicTransactionLogs;
    let empty = BlockBody::new(
        vec![],
        vec![],
        vec![],
        vec![],
        PublicTransactionLogs::default(),
        BlockCodePatch::default(),
    )
    .unwrap();
    let mut previous = previous.clone();
    for _ in 0..512 {
        mmr.add(previous.commitment()).unwrap();
        let header = BlockHeader::new(
            previous.commitment(),
            previous.block_num().child(),
            mmr.peaks().hash_peaks(),
            previous.account_root(),
            previous.nullifier_root(),
            previous.code_tree_root(),
            empty.compute_block_note_tree().root(),
            empty.compute_transactions_commitment(),
            previous.validator_config().clone(),
            previous.fee_parameters().clone(),
            previous.protocol_config_commitment(),
            None,
            previous.timestamp() + 1,
        );
        let block = SignedBlock::new_unchecked(
            header.clone(),
            empty.clone(),
            BlockSignatures::new(vec![]).unwrap(),
        );
        store.writer.apply_block(block, None).await.unwrap();
        previous = header;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn block_subscription_preserves_public_logs_and_enforces_message_size() {
    use miden_node_proto::prost::Message;
    let (client, _, mut store, _server) = start_rpc().await;
    let parent = store.block_header(None).await;
    let config = store.protocol_config(parent.protocol_config_commitment()).await.unwrap();
    let template = next_block_with_protocol_config(&store, &config).await;
    let (expected, logs) = block_with_many_empty_logs(&template);
    let start = expected.header().block_num().as_u32();
    let mut large_client = client.clone().max_decoding_message_size(16 * 1024 * 1024);
    let mut live = large_client
        .block_subscription(BlockSubscriptionRequest { block_from: start })
        .await
        .unwrap()
        .into_inner();
    store.writer.apply_block(expected.clone(), None).await.unwrap();
    let wire = timeout(Duration::from_secs(5), live.message()).await.unwrap().unwrap().unwrap();
    let wire_size = wire.encoded_len();
    assert!(
        wire_size > 4 * 1024 * 1024,
        "zero-content log metadata can exceed the default limit"
    );
    let actual: SignedBlock =
        wire.block.unwrap().decode_fields().unwrap().build_unchecked().unwrap();
    assert_eq!(actual, expected);
    assert_eq!(actual.body().public_logs().entries()[0].1, logs);

    drop(live);
    let mut mmr = Mmr::new();
    mmr.add(parent.commitment()).unwrap();
    append_empty_blocks(&mut store, expected.header(), mmr).await;
    let mut at_limit = client.clone().max_decoding_message_size(wire_size);
    let mut historical = at_limit
        .block_subscription(BlockSubscriptionRequest { block_from: start })
        .await
        .unwrap()
        .into_inner();
    let wire = historical.message().await.unwrap().unwrap();
    let actual: SignedBlock =
        wire.block.unwrap().decode_fields().unwrap().build_unchecked().unwrap();
    assert_eq!(actual, expected);
    let mut too_small = client.max_decoding_message_size(wire_size - 1);
    let mut stream = too_small
        .block_subscription(BlockSubscriptionRequest { block_from: start })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(stream.message().await.unwrap_err().code(), Code::OutOfRange);
}

#[cfg(test)]
pub(crate) async fn transaction_log_test_service() -> RpcService {
    let store = TestStore::start().await;
    RpcService::new(
        Arc::clone(&store.state),
        RpcBackend::full_node(source_rpc_client(), None),
        None,
        NonZeroUsize::new(10).unwrap(),
        None,
        crate::SyncAccountConfig::default(),
    )
}

/// Malformed requests and private accounts must fail before streaming. Empty public results must
/// complete.
#[tokio::test]
async fn v2_sync_account_vault_validates_requests_and_completes_empty_stream() {
    let (mut rpc_client, _rpc_addr, _store, _guard) = start_rpc_v2().await;
    let public_account = AccountId::dummy(
        [0; 15],
        AccountIdVersion::Version1,
        AccountType::Public,
        AssetCallbackFlag::Disabled,
    );

    let status = rpc_client
        .sync_account_vault(v2::SyncAccountVaultRequest {
            range: None,
            account_id: Some(public_account.into()),
        })
        .await
        .expect_err("v2 SyncAccountVault should require a block range");
    assert_eq!(status.code(), tonic::Code::InvalidArgument);

    let private_account = AccountId::dummy(
        [1; 15],
        AccountIdVersion::Version1,
        AccountType::Private,
        AssetCallbackFlag::Disabled,
    );
    let status = rpc_client
        .sync_account_vault(v2::SyncAccountVaultRequest {
            account_id: Some(private_account.into()),
            range: Some(v2::SyncRange {
                from_block_exclusive: None,
                to_block_inclusive: 0,
            }),
        })
        .await
        .expect_err("v2 SyncAccountVault should reject private accounts");
    assert_eq!(status.code(), tonic::Code::FailedPrecondition);
    error_info(&status, "ACCOUNT_NOT_PUBLIC");

    let mut stream = rpc_client
        .sync_account_vault(v2::SyncAccountVaultRequest {
            account_id: Some(public_account.into()),
            range: Some(v2::SyncRange {
                from_block_exclusive: None,
                to_block_inclusive: 0,
            }),
        })
        .await
        .expect("v2 SyncAccountVault should accept a public account at the chain tip")
        .into_inner();
    assert_eq!(stream.message().await.expect("stream should complete successfully"), None);
}

/// A changed vault key must expose its final target value, including deletion.
#[tokio::test]
async fn v2_sync_account_vault_streams_squashed_updates() {
    let (mut rpc_client, _rpc_addr, store, _guard) = start_rpc_v2().await;
    let account_id = AccountId::try_from(ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET).unwrap();
    let other_faucet = AccountId::try_from(ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET_1).unwrap();
    let asset_a = Asset::from(FungibleAsset::new(account_id, 100).unwrap());
    let asset_b = Asset::from(FungibleAsset::new(other_faucet, 200).unwrap());
    miden_node_store::test_support::seed_account_vault(
        &store.data_directory_path().join("miden-store.sqlite3"),
        account_id,
        BlockNumber::GENESIS,
        &[(asset_a.id(), Some(asset_a)), (asset_b.id(), Some(asset_b))],
    )
    .await;

    let mut stream = rpc_client
        .sync_account_vault(v2::SyncAccountVaultRequest {
            account_id: Some(account_id.into()),
            range: Some(v2::SyncRange {
                from_block_exclusive: None,
                to_block_inclusive: 0,
            }),
        })
        .await
        .expect("v2 SyncAccountVault should return a stream")
        .into_inner();

    let mut assets = Vec::new();
    while let Some(update) = stream.message().await.expect("stream should complete successfully") {
        assert_eq!(update.last_updated_at, 0);
        assets.push(
            update
                .asset
                .expect("seeded values are additions")
                .decode_fields()
                .unwrap()
                .verify()
                .unwrap(),
        );
    }
    assets.sort_by_key(Asset::id);

    let mut expected = vec![asset_a, asset_b];
    expected.sort_by_key(Asset::id);
    assert_eq!(assets, expected);
}

/// The response must retain every changed key when one block exceeds the database page size.
#[tokio::test]
async fn v2_sync_account_vault_streams_every_key_across_database_pages() {
    let (mut rpc_client, _rpc_addr, store, _guard) = start_rpc_v2().await;
    let account_id = AccountId::try_from(ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET).unwrap();
    let values = vault_stream_values(300);
    miden_node_store::test_support::seed_account_vault(
        &store.data_directory_path().join("miden-store.sqlite3"),
        account_id,
        BlockNumber::GENESIS,
        &values,
    )
    .await;
    let mut stream = rpc_client
        .sync_account_vault(v2::SyncAccountVaultRequest {
            account_id: Some(account_id.into()),
            range: Some(v2::SyncRange {
                from_block_exclusive: None,
                to_block_inclusive: 0,
            }),
        })
        .await
        .unwrap()
        .into_inner();
    let mut actual = Vec::new();
    while let Some(update) = stream.message().await.unwrap() {
        assert_eq!(update.last_updated_at, 0);
        actual.push(update.asset.unwrap().decode_fields().unwrap().verify().unwrap());
    }
    actual.sort_by_key(Asset::id);
    let mut expected: Vec<_> = values.into_iter().map(|(_, asset)| asset.unwrap()).collect();
    expected.sort_by_key(Asset::id);
    assert_eq!(actual, expected);
}

/// Builds distinct vault keys so stream tests can detect missing rows across database pages.
fn vault_stream_values(count: u32) -> Vec<(AssetId, Option<Asset>)> {
    (0_u32..count)
        .map(|index| {
            let mut bytes = [0; 15];
            bytes[5..9].copy_from_slice(&index.to_le_bytes());
            let issuer = AccountId::dummy(
                bytes,
                AccountIdVersion::Version1,
                AccountType::Public,
                AssetCallbackFlag::Disabled,
            );
            let asset = Asset::from(FungibleAsset::new(issuer, u64::from(index) + 1).unwrap());
            (asset.id(), Some(asset))
        })
        .collect()
}

/// Bootstrap must include genesis. An already synchronized target must return an empty delta.
#[tokio::test]
async fn v2_sync_account_vault_accepts_bootstrap_and_empty_delta_ranges() {
    let (mut client, _, store, _guard) = start_rpc_v2().await;
    let account_id = AccountId::try_from(ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET).unwrap();
    miden_node_store::test_support::seed_account_vault(
        &store.data_directory_path().join("miden-store.sqlite3"),
        account_id,
        BlockNumber::GENESIS,
        &vault_stream_values(2),
    )
    .await;
    for (from, expected) in [(None, 2), (Some(0), 0)] {
        let mut stream = client
            .sync_account_vault(v2::SyncAccountVaultRequest {
                account_id: Some(account_id.into()),
                range: Some(v2::SyncRange {
                    from_block_exclusive: from,
                    to_block_inclusive: 0,
                }),
            })
            .await
            .unwrap()
            .into_inner();
        let mut count = 0;
        while stream.message().await.unwrap().is_some() {
            count += 1;
        }
        assert_eq!(count, expected);
    }
}

/// Invalid ranges and future targets must fail, including when the delta is empty.
#[tokio::test]
async fn v2_sync_account_vault_rejects_invalid_ranges_and_future_empty_targets() {
    let (mut client, _, _store, _guard) = start_rpc_v2().await;
    let account_id = AccountId::try_from(ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET).unwrap();
    for (from, target, code, reason) in [
        (1, 0, tonic::Code::InvalidArgument, "INVALID_RANGE"),
        (1, 1, tonic::Code::OutOfRange, "FUTURE_TARGET"),
    ] {
        let request = v2::SyncAccountVaultRequest {
            account_id: Some(account_id.into()),
            range: Some(v2::SyncRange {
                from_block_exclusive: Some(from),
                to_block_inclusive: target,
            }),
        };
        let error = client.sync_account_vault(request).await.unwrap_err();
        assert_eq!(error.code(), code);
        error_info(&error, reason);
    }
}

/// A backpressured vault stream releases the store's only database reader between pages.
#[tokio::test]
async fn v2_sync_account_vault_releases_reader_under_backpressure() {
    use miden_node_proto::domain::block::SyncRange;
    use miden_node_proto::generated::server::miden_node_v2_node_service::SyncAccountVault;

    let directory = new_tempdir();
    TestStore::bootstrap(&directory).await;
    let (state, _writer, _proof_writer, _task) = State::load_with_database_options(
        &directory,
        miden_node_utils::clap::StorageOptions::default(),
        miden_node_store::DatabaseOptions { connection_pool_size: NonZeroUsize::MIN },
    )
    .await
    .unwrap()
    .start(CancellationToken::new());
    let account = AccountId::try_from(ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET).unwrap();
    miden_node_store::test_support::seed_account_vault(
        &directory.join("miden-store.sqlite3"),
        account,
        BlockNumber::GENESIS,
        &vault_stream_values(300),
    )
    .await;
    let service = RpcService::new(
        Arc::clone(&state),
        RpcBackend::full_node(source_rpc_client(), None),
        None,
        NonZeroUsize::MIN,
        None,
        crate::SyncAccountConfig::default(),
    );
    let stream = SyncAccountVault::handle(
        &service,
        (
            account,
            SyncRange {
                from_exclusive: None,
                target: BlockNumber::GENESIS,
            },
        ),
        &MetadataMap::new(),
        &Extensions::new(),
    )
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        while stream.as_ref().capacity() != 0 {
            tokio::task::yield_now().await;
        }
        state.read(|view| view.select_block_header(BlockNumber::GENESIS)).await
    })
    .await
    .expect("a full stream must leave the reader available")
    .unwrap()
    .expect("genesis header");
    drop(stream);
}

/// Concurrent vault streams must return complete results without a client or global limit.
#[tokio::test]
async fn v2_sync_account_vault_accepts_many_concurrent_streams() {
    use tokio_stream::StreamExt;
    let store = TestStore::start().await;
    let account_id = AccountId::try_from(ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET).unwrap();
    miden_node_store::test_support::seed_account_vault(
        &store.data_directory_path().join("miden-store.sqlite3"),
        account_id,
        BlockNumber::GENESIS,
        &vault_stream_values(300),
    )
    .await;
    let service = RpcService::new(
        Arc::clone(&store.state),
        RpcBackend::full_node(source_rpc_client(), None),
        None,
        NonZeroUsize::new(1).unwrap(),
        None,
        crate::SyncAccountConfig::default(),
    );
    let request = v2::SyncAccountVaultRequest {
        account_id: Some(account_id.into()),
        range: Some(v2::SyncRange {
            from_block_exclusive: None,
            to_block_inclusive: 0,
        }),
    };
    let mut expected: Vec<_> =
        vault_stream_values(300).into_iter().map(|(_, asset)| asset.unwrap()).collect();
    expected.sort_by_key(Asset::id);
    let mut streams = Vec::new();
    for _ in 0..40 {
        streams.push(
            v2::node_service_server::NodeService::sync_account_vault(
                &service,
                Request::new(request),
            )
            .await
            .unwrap()
            .into_inner(),
        );
    }
    for mut stream in streams {
        let mut actual = Vec::new();
        while let Some(item) = stream.next().await {
            let update = item.unwrap();
            assert_eq!(update.last_updated_at, 0);
            actual.push(update.asset.unwrap().decode_fields().unwrap().verify().unwrap());
        }
        actual.sort_by_key(Asset::id);
        assert_eq!(actual, expected);
    }
}

/// Storage-map streaming must preserve complete key sets and validate empty-delta targets.
#[tokio::test]
async fn storage_map_stream_returns_every_key_and_handles_empty_ranges() {
    let (mut client, _, store, _guard) = start_rpc_v2().await;
    let account_id = AccountId::try_from(ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET).unwrap();
    let db_path = store.data_directory_path().join("miden-store.sqlite3");
    miden_node_store::test_support::seed_account_vault(
        &db_path,
        account_id,
        BlockNumber::GENESIS,
        &[],
    )
    .await;
    let values: Vec<_> = (0_u32..300)
        .map(|n| {
            (
                miden_protocol::account::StorageSlotName::mock(1),
                miden_protocol::account::StorageMapKey::new(Word::from([n, 0, 0, 0])),
                Word::from([n + 1, 0, 0, 0]),
            )
        })
        .collect();
    miden_node_store::test_support::seed_storage_map(
        &db_path,
        account_id,
        BlockNumber::GENESIS,
        &values,
    )
    .await;
    for (from, expected_count) in [(None, 300), (Some(0), 0)] {
        let mut stream = client
            .sync_account_storage_maps(v2::SyncAccountStorageMapsRequest {
                range: Some(v2::SyncRange {
                    from_block_exclusive: from,
                    to_block_inclusive: 0,
                }),
                account_id: Some(account_id.into()),
            })
            .await
            .unwrap()
            .into_inner();
        let mut actual = std::collections::BTreeMap::new();
        while let Some(item) = stream.message().await.unwrap() {
            assert_eq!(item.last_updated_at, 0);
            assert_eq!(item.slot_name, values[0].0.to_string());
            let Some(v2::sync_account_storage_maps_response::Change::EntryUpdate(entry)) =
                item.change
            else {
                panic!("expected an entry update");
            };
            let key: Word = entry.key.unwrap().decode_fields().unwrap();
            let value: Word = entry.value.unwrap().decode_fields().unwrap();
            assert!(actual.insert(key, value).is_none());
        }
        assert_eq!(actual.len(), expected_count);
        if from.is_none() {
            for (_, key, value) in &values {
                assert_eq!(actual.get(&key.as_word()), Some(value));
            }
        }
    }
}

/// Invalid ranges and private-account requests must fail before map data is returned.
#[tokio::test]
async fn storage_map_stream_validates_ranges_and_account_visibility() {
    let (mut client, _, _store, _guard) = start_rpc_v2().await;
    let public = AccountId::try_from(ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET).unwrap();
    let private = AccountId::dummy(
        [1; 15],
        AccountIdVersion::Version1,
        AccountType::Private,
        AssetCallbackFlag::Disabled,
    );
    for (account_id, range, code, reason) in [
        (public, None, tonic::Code::InvalidArgument, "INVALID_REQUEST"),
        (
            public,
            Some(v2::SyncRange {
                from_block_exclusive: Some(1),
                to_block_inclusive: 0,
            }),
            tonic::Code::InvalidArgument,
            "INVALID_RANGE",
        ),
        (
            public,
            Some(v2::SyncRange {
                from_block_exclusive: Some(1),
                to_block_inclusive: 1,
            }),
            tonic::Code::OutOfRange,
            "FUTURE_TARGET",
        ),
        (
            private,
            Some(v2::SyncRange {
                from_block_exclusive: None,
                to_block_inclusive: 0,
            }),
            tonic::Code::FailedPrecondition,
            "ACCOUNT_NOT_PUBLIC",
        ),
    ] {
        let status = client
            .sync_account_storage_maps(v2::SyncAccountStorageMapsRequest {
                range,
                account_id: Some(account_id.into()),
            })
            .await
            .unwrap_err();
        assert_eq!(status.code(), code);
        error_info(&status, reason);
    }
}

/// Builds tagged public and private notes with distinct identities for exact stream reconciliation.
fn note_stream_fixture(
    sender: AccountId,
    height: u32,
    count: u32,
) -> Vec<miden_protocol::note::Note> {
    use miden_protocol::note::{
        Note,
        NoteAttachment,
        NoteAttachmentScheme,
        NoteAttachments,
        PartialNoteMetadata,
    };
    let word = Word::from([1_u32, 2, 3, 4]);
    let attachments = NoteAttachments::new(vec![
        NoteAttachment::with_word(NoteAttachmentScheme::new(42).unwrap(), word),
        NoteAttachment::with_words(NoteAttachmentScheme::new(100).unwrap(), vec![word; 2]).unwrap(),
    ])
    .unwrap();
    (0..count)
        .map(|index| {
            let base = Note::mock_noop(Word::from([height, index, 0, 0]));
            let kind = if index % 2 == 0 {
                NoteType::Private
            } else {
                NoteType::Public
            };
            Note::with_attachments(
                base.assets().clone(),
                PartialNoteMetadata::new(sender, kind).with_tag(42.into()),
                base.recipient().clone(),
                attachments.clone(),
            )
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn get_notes_by_id_authenticates_public_and_private_metadata_in_both_versions() {
    use miden_protocol::note::{NoteDetailsCommitment, NoteId, NoteMetadata};
    use miden_protocol::transaction::RawOutputNote;
    use proto::miden::node::v1;

    let (mut legacy, address, mut store, _guard) = start_rpc().await;
    let mut current = connect_rpc::<RpcV2Client>(address).await;
    let genesis = store.block_header(Some(BlockNumber::GENESIS)).await;
    let config = store.protocol_config(genesis.protocol_config_commitment()).await.unwrap();
    let sender = AccountId::try_from(ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET).unwrap();
    let notes = note_stream_fixture(sender, 1, 2);
    let outputs = notes
        .iter()
        .cloned()
        .map(|note| RawOutputNote::Full(note).into_output_note().unwrap())
        .collect();
    let block = next_sync_test_block(&store, &config, None, outputs).await;
    let root = block.header().note_root();
    store.writer.apply_block(block, None).await.unwrap();

    for expected in notes {
        let note_ids = vec![expected.id().as_word().into()];
        let legacy_response = legacy
            .get_notes_by_id(v1::GetNotesByIdRequest { note_ids: note_ids.clone() })
            .await
            .unwrap()
            .into_inner();
        let current_response = current
            .get_notes_by_id(v2::GetNotesByIdRequest { note_ids })
            .await
            .unwrap()
            .into_inner();
        for response in [legacy_response.into(), current_response] {
            let [record]: [_; 1] = response.notes.try_into().unwrap();
            let note = record.note.unwrap();
            assert_eq!(
                note.note_details.is_some(),
                expected.metadata().note_type() == NoteType::Public
            );
            let partial = note.metadata.unwrap().decode_fields().unwrap().verify().unwrap();
            let attachments =
                note.note_attachments.unwrap().decode_fields().unwrap().verify().unwrap();
            let metadata = NoteMetadata::new(partial, &attachments);
            let details = Word::try_from(record.details_commitment.as_ref().unwrap()).unwrap();
            let id = NoteId::new(NoteDetailsCommitment::from_raw(details), &metadata);
            let (proven_id, proof) =
                record.inclusion_proof.unwrap().decode_fields().unwrap().verify().unwrap();
            assert_eq!(id, expected.id());
            assert_eq!(id, proven_id);
            proof
                .note_path()
                .verify(u64::from(proof.location().block_note_tree_index()), id.as_word(), &root)
                .unwrap();
        }
    }
}

/// Reconstructs the note ID from the fields delivered to a sync client.
fn note_id_from_sync_record(record: &v2::NoteSyncRecord) -> miden_protocol::note::NoteId {
    use miden_protocol::Hasher;
    use miden_protocol::note::{NoteAttachments, NoteDetailsCommitment, NoteId};
    use v2::note_sync_attachment::Payload;

    let metadata = record.metadata.as_ref().unwrap();
    let mut schemes = Vec::new();
    let mut commitments = Vec::new();
    for attachment in &metadata.attachments {
        schemes.push(attachment.scheme);
        let commitment = match attachment.payload.as_ref().unwrap() {
            Payload::Value(value) => {
                Hasher::hash_elements(Word::try_from(value).unwrap().as_elements())
            },
            Payload::Commitment(word) => Word::try_from(word).unwrap(),
        };
        commitments.extend_from_slice(commitment.as_elements());
    }
    schemes.resize(NoteAttachments::MAX_COUNT, 0);
    let metadata = proto::note::NoteMetadata {
        version: metadata.version,
        sender: metadata.sender,
        note_type: metadata.note_type,
        tag: metadata.tag,
        attachment_schemes: schemes,
        attachments_commitment: Some(Hasher::hash_elements(&commitments).into()),
    }
    .decode_fields()
    .unwrap()
    .verify()
    .unwrap();
    let details = Word::try_from(record.details_commitment.as_ref().unwrap()).unwrap();
    NoteId::new(NoteDetailsCommitment::from_raw(details), &metadata)
}

/// Note frames must preserve every match and authenticate against the selected target after later
/// commits.
#[tokio::test(flavor = "multi_thread")]
async fn note_stream_emits_one_block_frame_across_pages_and_pins_mmr_proofs() {
    use miden_protocol::crypto::merkle::mmr::Mmr;
    use miden_protocol::note::Note;
    use miden_protocol::transaction::RawOutputNote;
    use v2::sync_notes_response::Item;
    let mut store = TestStore::start().await;
    let (genesis, config) = store
        .state
        .read(|view| {
            let genesis = view.select_block_header(BlockNumber::GENESIS)?.unwrap();
            let config = view.select_protocol_config(genesis.protocol_config_commitment())?;
            Ok::<_, miden_node_store::DatabaseError>((genesis, config.unwrap()))
        })
        .await
        .unwrap();
    let sender = AccountId::try_from(ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET).unwrap();
    let mut mmr = Mmr::new();
    mmr.add(genesis.commitment()).unwrap();
    let mut expected = vec![];
    for (height, count) in [(1_u32, 300_u32), (2, 2)] {
        let notes = note_stream_fixture(sender, height, count);
        let outputs = notes
            .iter()
            .cloned()
            .map(|note| RawOutputNote::Full(note).into_output_note().unwrap())
            .collect();
        let block = next_sync_test_block(&store, &config, None, outputs).await;
        mmr.add(block.header().commitment()).unwrap();
        expected.extend(notes);
        store.writer.apply_block(block, None).await.unwrap();
    }
    let service = RpcService::new(
        Arc::clone(&store.state),
        RpcBackend::full_node(source_rpc_client(), None),
        None,
        NonZeroUsize::MIN,
        None,
        crate::SyncAccountConfig::default(),
    );
    let mut stream = proto::server::miden_node_v2_node_service::SyncNotes::handle(
        &service,
        (
            miden_node_proto::domain::block::SyncRange { from_exclusive: None, target: 2.into() },
            vec![42],
        ),
        &MetadataMap::new(),
        &Extensions::new(),
    )
    .await
    .unwrap();
    // The first page exceeds the stream buffer. Holding the receiver here keeps the second page
    // from loading until the newer block has committed.
    let block = next_block_with_protocol_config(&store, &config).await;
    let mut latest_mmr = mmr.clone();
    latest_mmr.add(block.header().commitment()).unwrap();
    assert_ne!(
        mmr.open(2).unwrap().merkle_path(),
        latest_mmr.open(2).unwrap().merkle_path(),
        "the second page must distinguish the requested target from the latest tip"
    );
    store.writer.apply_block(block, None).await.unwrap();
    let mut blocks = vec![];
    let mut actual = vec![];
    let mut current_header = None;
    while let Some(frame) = tokio_stream::StreamExt::next(&mut stream).await {
        let frame = frame.unwrap();
        match frame.item.unwrap() {
            Item::Block(block) => {
                let header: miden_protocol::block::BlockHeader =
                    block.block_header.unwrap().decode_fields().unwrap().build_unchecked().unwrap();
                let path = block.mmr_path.unwrap().decode_fields().unwrap().verify().unwrap();
                let proof =
                    mmr.open_at(header.block_num().as_u32() as usize, mmr.forest()).unwrap();
                assert_eq!(path, *proof.merkle_path());
                mmr.peaks().verify(header.commitment(), proof).unwrap();
                blocks.push(header.block_num().as_u32());
                current_header = Some(header);
            },
            Item::Note(note) => {
                let reconstructed = note_id_from_sync_record(&note);
                let (id, proof) =
                    note.inclusion_proof.unwrap().decode_fields().unwrap().verify().unwrap();
                let header = current_header.as_ref().unwrap();
                assert_eq!(header.block_num(), proof.location().block_num());
                let expected_note = &expected[actual.len()];
                assert_eq!(reconstructed, id);
                assert_eq!(id, expected_note.id());
                proof
                    .note_path()
                    .verify(
                        u64::from(proof.location().block_note_tree_index()),
                        reconstructed.as_word(),
                        &header.note_root(),
                    )
                    .unwrap();
                actual.push(id);
            },
        }
    }
    assert_eq!(blocks, vec![1, 2]);
    assert_eq!(actual, expected.iter().map(Note::id).collect::<Vec<_>>());
}

#[tokio::test]
async fn block_header_reads_latest_and_explicit_with_optional_proof() {
    use miden_protocol::block::BlockNumber;

    let (mut client, _, _store, _server) = start_rpc().await;
    for block_num in [None, Some(0)] {
        for include_mmr_proof in [None, Some(false), Some(true)] {
            let response = client
                .get_block_header_by_number(proto::miden::node::v1::GetBlockHeaderByNumberRequest {
                    block_num,
                    include_mmr_proof,
                    include_protocol_config: None,
                })
                .await
                .unwrap()
                .into_inner();
            let header = response
                .block_header
                .unwrap()
                .decode_fields()
                .unwrap()
                .build_unchecked()
                .unwrap();
            assert_eq!(header.block_num(), BlockNumber::GENESIS);
            assert_eq!(response.mmr_path.is_some(), include_mmr_proof == Some(true));
            assert_eq!(response.chain_length, (include_mmr_proof == Some(true)).then_some(1));
            assert!(response.protocol_config.is_none());
        }
    }
    let response = client
        .get_block_header_by_number(proto::miden::node::v1::GetBlockHeaderByNumberRequest {
            block_num: Some(1),
            include_mmr_proof: Some(true),
            include_protocol_config: Some(true),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(response.block_header.is_none());
    assert!(response.mmr_path.is_none());
    assert!(response.chain_length.is_none());
    assert!(response.protocol_config.is_none());
}

#[tokio::test]
async fn both_node_services_are_discoverable_and_serving() {
    use tonic_health::pb::HealthCheckRequest;
    use tonic_health::pb::health_check_response::ServingStatus;
    use tonic_health::pb::health_client::HealthClient;
    use tonic_reflection::pb::v1::ServerReflectionRequest;
    use tonic_reflection::pb::v1::server_reflection_client::ServerReflectionClient;
    use tonic_reflection::pb::v1::server_reflection_request::MessageRequest;
    use tonic_reflection::pb::v1::server_reflection_response::MessageResponse;

    let (_, address, _store, _guard) = start_rpc().await;
    let channel = tonic::transport::Endpoint::from_shared(format!("http://{address}"))
        .unwrap()
        .connect()
        .await
        .unwrap();
    let mut reflection = ServerReflectionClient::new(channel.clone());
    let request = ServerReflectionRequest {
        message_request: Some(MessageRequest::ListServices(String::new())),
        ..Default::default()
    };
    let mut stream = reflection
        .server_reflection_info(tokio_stream::iter([request]))
        .await
        .unwrap()
        .into_inner();
    let response = stream.message().await.unwrap().unwrap().message_response.unwrap();
    let MessageResponse::ListServicesResponse(services) = response else {
        panic!("expected a list of reflected services, got {response:?}");
    };

    let mut health = HealthClient::new(channel);
    for service in ["miden.node.v1.NodeService", "miden.node.v2.NodeService"] {
        assert!(services.service.iter().any(|item| item.name == service), "{service}");
        let status = health
            .check(HealthCheckRequest { service: service.into() })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(status.status(), ServingStatus::Serving, "{service}");
    }
}

/// Both versions serve note sync at the same address. The v2 gRPC-Web stream ends with a success
/// trailer.
#[tokio::test]
async fn sync_notes_serves_v1_pages_and_v2_grpc_web_streams() {
    use miden_node_proto::prost::Message;
    let (mut v1, address, _store, _guard) = start_rpc().await;
    let response = v1
        .sync_notes(proto::miden::node::v1::SyncNotesRequest {
            block_range: Some(proto::miden::node::v1::BlockRange { block_from: 0, block_to: 0 }),
            note_tags: vec![],
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(response.pagination_info.unwrap().chain_tip, 0);
    assert_eq!(response.blocks, []);
    let request = v2::SyncNotesRequest {
        range: Some(v2::SyncRange {
            from_block_exclusive: None,
            to_block_inclusive: 0,
        }),
        note_tags: vec![],
    }
    .encode_to_vec();
    let mut framed = vec![0];
    framed.extend_from_slice(&u32::try_from(request.len()).unwrap().to_be_bytes());
    framed.extend_from_slice(&request);
    let response = miden_node_utils::http::Client::new()
        .post(format!("http://{address}/miden.node.v2.NodeService/SyncNotes"))
        .header(CONTENT_TYPE.as_str(), "application/grpc-web+proto")
        .header(
            ACCEPT.as_str(),
            concat!("application/vnd.miden; version=", env!("CARGO_PKG_VERSION")),
        )
        .body(framed)
        .send()
        .await
        .unwrap();
    assert!(response.status().is_success());
    let body = response.bytes().await.unwrap();
    assert_eq!(body[0], 0x80, "empty successful stream ends with web trailers");
    let size = usize::try_from(u32::from_be_bytes(body[1..5].try_into().unwrap())).unwrap();
    assert_eq!(size, body.len() - 5);
    let trailers = std::str::from_utf8(&body[5..]).unwrap();
    assert!(
        trailers
            .lines()
            .any(|line| line.trim() == "grpc-status:0" || line.trim() == "grpc-status: 0")
    );
}

/// Duplicate tags count toward the request limit. Invalid ranges fail before streaming.
#[tokio::test]
async fn note_stream_validates_raw_tag_limit_and_range() {
    let (mut client, _, _store, _guard) = start_rpc_v2().await;
    let status = client
        .sync_notes(v2::SyncNotesRequest { range: None, note_tags: vec![42; 1001] })
        .await
        .unwrap_err();
    assert_eq!(status.code(), tonic::Code::OutOfRange);
    for (range, code, reason) in [
        (None, tonic::Code::InvalidArgument, "INVALID_REQUEST"),
        (
            Some(v2::SyncRange {
                from_block_exclusive: Some(1),
                to_block_inclusive: 0,
            }),
            tonic::Code::InvalidArgument,
            "INVALID_RANGE",
        ),
        (
            Some(v2::SyncRange {
                from_block_exclusive: Some(1),
                to_block_inclusive: 1,
            }),
            tonic::Code::OutOfRange,
            "FUTURE_TARGET",
        ),
    ] {
        let status = client
            .sync_notes(v2::SyncNotesRequest { range, note_tags: vec![] })
            .await
            .unwrap_err();
        assert_eq!(status.code(), code);
        error_info(&status, reason);
    }
}

/// Builds distinct empty-note transaction headers for target and ID reconciliation tests.
fn transaction_stream_fixture(account: AccountId, number: u32) -> TransactionHeader {
    TransactionHeader::new(
        account,
        Word::from([number, 0, 0, 0]),
        Word::from([number + 1, 0, 0, 0]),
        InputNotes::new_unchecked(vec![]),
        vec![],
        TransactionLogs::default().commitment(),
        TransactionCodePatch::default().commitment(),
    )
    .unwrap()
}

/// Successful lookup completion must distinguish committed requested IDs from absent IDs at the
/// target.
#[tokio::test]
async fn transaction_lookup_stream_reconciles_ids_and_empty_success() {
    let (mut client, _, store, _guard) = start_rpc_v2().await;
    let account = AccountId::try_from(ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET).unwrap();
    let path = store.data_directory_path().join("miden-store.sqlite3");
    miden_node_store::test_support::seed_account_vault(&path, account, BlockNumber::GENESIS, &[])
        .await;
    let headers: Vec<_> = (1..=3).map(|n| transaction_stream_fixture(account, n)).collect();
    miden_node_store::test_support::seed_transactions(&path, BlockNumber::GENESIS, headers.clone())
        .await;
    let missing = transaction_stream_fixture(account, 9).id();
    let mut stream = client
        .get_transactions_by_id(v2::GetTransactionsByIdRequest {
            target_block_num: Some(0),
            transaction_ids: vec![
                headers[0].id().into(),
                headers[2].id().into(),
                missing.into(),
                headers[0].id().into(),
            ],
        })
        .await
        .unwrap()
        .into_inner();
    let mut actual = vec![];
    while let Some(item) = stream.message().await.unwrap() {
        let record = item.transaction.unwrap();
        assert_eq!(record.block_num, 0);
        let header: TransactionHeader =
            record.header.unwrap().decode_fields().unwrap().build_unchecked().unwrap();
        actual.push(header.id());
    }
    actual.sort_unstable();
    let mut expected = vec![headers[0].id(), headers[2].id()];
    expected.sort_unstable();
    assert_eq!(actual, expected);
    let mut stream = client
        .get_transactions_by_id(v2::GetTransactionsByIdRequest {
            target_block_num: Some(0),
            transaction_ids: vec![missing.into()],
        })
        .await
        .unwrap()
        .into_inner();
    assert!(stream.message().await.unwrap().is_none());
}

/// Transaction lookup must enforce raw-list limits and require a target, including empty requests.
#[tokio::test]
async fn transaction_lookup_stream_validates_raw_ids_and_target_presence() {
    let (mut client, _, _store, _guard) = start_rpc_v2().await;
    let status = client
        .get_transactions_by_id(v2::GetTransactionsByIdRequest {
            target_block_num: None,
            transaction_ids: vec![proto::transaction::TransactionId::default(); 1001],
        })
        .await
        .unwrap_err();
    assert_eq!(status.code(), tonic::Code::OutOfRange);
    for (target, code, reason) in [
        (None, tonic::Code::InvalidArgument, "MISSING_TARGET"),
        (Some(1), tonic::Code::OutOfRange, "FUTURE_TARGET"),
    ] {
        let status = client
            .get_transactions_by_id(v2::GetTransactionsByIdRequest {
                target_block_num: target,
                transaction_ids: vec![],
            })
            .await
            .unwrap_err();
        assert_eq!(status.code(), code);
        error_info(&status, reason);
    }
}

/// A malformed record after valid data must fail the stream instead of completing an incomplete
/// lookup.
#[tokio::test]
async fn transaction_lookup_stream_reports_a_late_invalid_record_as_error() {
    use miden_protocol::note::{
        NoteAttachments,
        NoteDetailsCommitment,
        NoteHeader,
        NoteMetadata,
        PartialNoteMetadata,
    };
    let (mut client, address, store, _guard) = start_rpc_v2().await;
    let account = AccountId::try_from(ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET).unwrap();
    let metadata = NoteMetadata::new(
        PartialNoteMetadata::new(account, NoteType::Public),
        &NoteAttachments::empty(),
    );
    let outputs = (0..=miden_protocol::MAX_OUTPUT_NOTES_PER_TX)
        .map(|index| {
            NoteHeader::new(
                NoteDetailsCommitment::from_raw(Word::from([
                    u32::try_from(index).unwrap(),
                    8,
                    0,
                    0,
                ])),
                metadata,
            )
        })
        .collect();
    let invalid = TransactionHeader::new(
        account,
        Word::from([99_u32, 0, 0, 0]),
        Word::from([100_u32, 0, 0, 0]),
        InputNotes::new_unchecked(vec![]),
        outputs,
        TransactionLogs::default().commitment(),
        TransactionCodePatch::default().commitment(),
    )
    .unwrap();
    let valid = (1..1000)
        .map(|number| transaction_stream_fixture(account, number))
        .find(|header| header.id().as_bytes() < invalid.id().as_bytes())
        .unwrap();
    let path = store.data_directory_path().join("miden-store.sqlite3");
    miden_node_store::test_support::seed_account_vault(&path, account, BlockNumber::GENESIS, &[])
        .await;
    miden_node_store::test_support::seed_transactions(
        &path,
        BlockNumber::GENESIS,
        vec![valid.clone(), invalid.clone()],
    )
    .await;
    let request = v2::GetTransactionsByIdRequest {
        target_block_num: Some(0),
        transaction_ids: vec![valid.id().into(), invalid.id().into()],
    };
    let mut stream = client.get_transactions_by_id(request.clone()).await.unwrap().into_inner();
    let first = stream.message().await.unwrap().unwrap().transaction.unwrap();
    assert_eq!(first.header.unwrap().transaction_id, Some(valid.id().into()));
    let error = stream.message().await.unwrap_err();
    assert_eq!(error.code(), tonic::Code::Internal);
    error_info(&error, "INTERNAL_ERROR");
    let (messages, status) =
        grpc_web_error(address, "miden.node.v2.NodeService/GetTransactionsById", request, None)
            .await;
    assert_eq!(messages.len(), 1);
    assert_eq!(status.code(), tonic::Code::Internal);
    error_info(&status, "INTERNAL_ERROR");
}

/// Builds full transaction records whose combined block exceeds the transport message limit.
///
/// Uses complete output proof shapes to test transport bounds independently of proof authentication.
fn large_transaction_stream_fixture(
    account: AccountId,
) -> (Vec<TransactionHeader>, Vec<miden_node_store::NoteRecord>) {
    use miden_protocol::block::BlockNoteIndex;
    use miden_protocol::crypto::merkle::SparseMerklePath;
    use miden_protocol::note::{
        NoteAttachments,
        NoteDetailsCommitment,
        NoteHeader,
        NoteMetadata,
        PartialNoteMetadata,
    };
    let metadata = NoteMetadata::new(
        PartialNoteMetadata::new(account, NoteType::Public),
        &NoteAttachments::empty(),
    );
    let mut records = vec![];
    let headers = (0_u32..10)
        .map(|number| {
            let notes: Vec<_> = (0..miden_protocol::MAX_OUTPUT_NOTES_PER_TX)
                .map(|index| {
                    let header = NoteHeader::new(
                        NoteDetailsCommitment::from_raw(Word::from([
                            number,
                            u32::try_from(index).unwrap(),
                            5,
                            0,
                        ])),
                        metadata,
                    );
                    records.push(miden_node_store::NoteRecord {
                        block_num: BlockNumber::GENESIS,
                        note_index: BlockNoteIndex::new(number as usize, index).unwrap(),
                        note_id: header.id().as_word(),
                        details_commitment: header.details_commitment().as_word(),
                        metadata,
                        details: None,
                        attachments: NoteAttachments::empty(),
                        inclusion_path: SparseMerklePath::from_parts(
                            0,
                            vec![Word::from([miden_protocol::Felt::MAX; 4]); 16],
                        )
                        .unwrap(),
                    });
                    header
                })
                .collect();
            TransactionHeader::new(
                account,
                Word::from([number + 1, 0, 0, 0]),
                Word::from([number + 2, 0, 0, 0]),
                InputNotes::new_unchecked(vec![]),
                notes,
                TransactionLogs::default().commitment(),
                TransactionCodePatch::default().commitment(),
            )
            .unwrap()
        })
        .collect();
    (headers, records)
}

/// Aggregate block size must not omit transaction events while each individual message stays
/// bounded.
#[tokio::test]
async fn transaction_history_stream_returns_a_whole_block_larger_than_four_mebibytes() {
    use miden_node_proto::prost::Message;
    let (mut client, _, store, _guard) = start_rpc_v2().await;
    let account = AccountId::try_from(ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET).unwrap();
    let (headers, notes) = large_transaction_stream_fixture(account);
    let path = store.data_directory_path().join("miden-store.sqlite3");
    miden_node_store::test_support::seed_account_vault(&path, account, BlockNumber::GENESIS, &[])
        .await;
    miden_node_store::test_support::seed_notes(&path, notes).await;
    miden_node_store::test_support::seed_transactions(&path, BlockNumber::GENESIS, headers.clone())
        .await;
    let mut stream = client
        .sync_transactions(v2::SyncTransactionsRequest {
            range: Some(v2::SyncRange {
                from_block_exclusive: None,
                to_block_inclusive: 0,
            }),
            account_ids: vec![account.into(), account.into()],
        })
        .await
        .unwrap()
        .into_inner();
    let mut actual = vec![];
    let mut total_bytes = 0;
    while let Some(item) = stream.message().await.unwrap() {
        assert!(item.encoded_len() < 4 * 1024 * 1024);
        total_bytes += item.encoded_len();
        let record = item.transaction.unwrap();
        assert_eq!(record.block_num, 0);
        assert_eq!(record.output_note_proofs.len(), 1024);
        let header: TransactionHeader =
            record.header.unwrap().decode_fields().unwrap().build_unchecked().unwrap();
        actual.push((record.transaction_index, header.id()));
    }
    assert!(total_bytes > 4 * 1024 * 1024);
    // Records arrive in execution order, which is the seeding order.
    let expected: Vec<_> = (0..).zip(headers.iter().map(TransactionHeader::id)).collect();
    assert_eq!(actual, expected);
    let mut lookup = client
        .get_transactions_by_id(v2::GetTransactionsByIdRequest {
            target_block_num: Some(0),
            transaction_ids: headers.iter().map(|header| header.id().into()).collect(),
        })
        .await
        .unwrap()
        .into_inner();
    let mut found = HashSet::new();
    while let Some(item) = lookup.message().await.unwrap() {
        let record = item.transaction.unwrap();
        assert_eq!(record.output_note_proofs.len(), 1024);
        let header: TransactionHeader =
            record.header.unwrap().decode_fields().unwrap().build_unchecked().unwrap();
        assert!(found.insert((record.transaction_index, header.id())));
    }
    assert_eq!(found, expected.into_iter().collect());
}

/// Event discovery must enforce account limits and validate the target of an empty delta.
#[tokio::test]
async fn transaction_history_stream_validates_lists_and_empty_delta_targets() {
    let (mut client, _, _store, _guard) = start_rpc_v2().await;
    let status = client
        .sync_transactions(v2::SyncTransactionsRequest {
            range: None,
            account_ids: vec![proto::account::AccountId::default(); 1001],
        })
        .await
        .unwrap_err();
    assert_eq!(status.code(), tonic::Code::OutOfRange);
    let status = client
        .sync_transactions(v2::SyncTransactionsRequest {
            range: Some(v2::SyncRange {
                from_block_exclusive: Some(1),
                to_block_inclusive: 1,
            }),
            account_ids: vec![],
        })
        .await
        .unwrap_err();
    assert_eq!(status.code(), tonic::Code::OutOfRange);
    error_info(&status, "FUTURE_TARGET");
    let mut stream = client
        .sync_transactions(v2::SyncTransactionsRequest {
            range: Some(v2::SyncRange {
                from_block_exclusive: Some(0),
                to_block_inclusive: 0,
            }),
            account_ids: vec![],
        })
        .await
        .unwrap()
        .into_inner();
    assert!(stream.message().await.unwrap().is_none());
}

/// Consumption discovery must retain every matching identity and reject invalid or oversized prefix
/// lists.
#[tokio::test]
async fn nullifier_stream_reconciles_every_record_and_validates_prefixes() {
    use miden_protocol::note::Nullifier;
    use miden_protocol::{Felt, Word};
    let (mut client, _, store, _guard) = start_rpc_v2().await;
    let expected: HashSet<_> = (0..600)
        .map(|i| {
            Nullifier::from_raw(Word::from([
                Felt::ZERO,
                Felt::ZERO,
                Felt::ZERO,
                Felt::new_unchecked((1 << 48) + i),
            ]))
        })
        .collect();
    miden_node_store::test_support::seed_nullifiers(
        &store.data_directory_path().join("miden-store.sqlite3"),
        0.into(),
        expected.iter().copied().collect(),
    )
    .await;
    let request = v2::SyncNullifiersRequest {
        range: Some(v2::SyncRange {
            from_block_exclusive: None,
            to_block_inclusive: 0,
        }),
        prefix_len: 16,
        prefixes: vec![1, 1],
    };
    let mut stream = client.sync_nullifiers(request.clone()).await.unwrap().into_inner();
    let mut found = HashSet::new();
    while let Some(item) = stream.message().await.unwrap() {
        assert_eq!(item.last_updated_at, 0);
        let word = item.nullifier.unwrap().decode_fields().unwrap();
        assert!(found.insert(Nullifier::from_raw(word)));
    }
    assert_eq!(found, expected);
    for prefixes in [vec![], vec![2]] {
        let mut stream = client
            .sync_nullifiers(v2::SyncNullifiersRequest { prefixes, ..request.clone() })
            .await
            .unwrap()
            .into_inner();
        assert!(stream.message().await.unwrap().is_none());
    }
    for (bad, code, reason) in [
        (
            v2::SyncNullifiersRequest { range: None, ..request.clone() },
            tonic::Code::InvalidArgument,
            "INVALID_REQUEST",
        ),
        (
            v2::SyncNullifiersRequest {
                range: Some(v2::SyncRange {
                    from_block_exclusive: Some(1),
                    to_block_inclusive: 0,
                }),
                ..request.clone()
            },
            tonic::Code::InvalidArgument,
            "INVALID_RANGE",
        ),
        (
            v2::SyncNullifiersRequest { prefix_len: 15, ..request.clone() },
            tonic::Code::InvalidArgument,
            "INVALID_PREFIX_LENGTH",
        ),
        (
            v2::SyncNullifiersRequest { prefixes: vec![65536], ..request.clone() },
            tonic::Code::InvalidArgument,
            "INVALID_REQUEST",
        ),
        (
            v2::SyncNullifiersRequest {
                range: Some(v2::SyncRange {
                    from_block_exclusive: Some(1),
                    to_block_inclusive: 1,
                }),
                ..request.clone()
            },
            tonic::Code::OutOfRange,
            "FUTURE_TARGET",
        ),
    ] {
        let status = client.sync_nullifiers(bad).await.unwrap_err();
        assert_eq!(status.code(), code);
        error_info(&status, reason);
    }
    let status = client
        .sync_nullifiers(v2::SyncNullifiersRequest {
            range: None,
            prefixes: vec![65536; 1001],
            ..request
        })
        .await
        .unwrap_err();
    assert_eq!(status.code(), tonic::Code::OutOfRange);
}

#[test]
fn v2_record_wire_compatibility() {
    use miden_node_proto::generated::miden::node::{v1, v2};
    use miden_node_proto::prost::Message;

    let word: proto::primitives::Word = Word::from([1u32, 2, 3, 4]).into();
    let proof = proto::note::NoteInclusionProof {
        note_index_in_block: 17,
        inclusion_path: Some(proto::primitives::SparseMerklePath {
            siblings: vec![word.clone()],
            ..Default::default()
        }),
        ..Default::default()
    };
    let note = v2::NoteSyncRecord {
        details_commitment: Some(word.clone()),
        metadata: Some(v2::NoteSyncMetadata {
            tag: 123,
            attachments: vec![v2::NoteSyncAttachment {
                scheme: 9,
                payload: Some(v2::note_sync_attachment::Payload::Value(word.clone())),
            }],
            ..Default::default()
        }),
        inclusion_proof: Some(proof.clone()),
    };
    let decoded = v1::NoteSyncRecord::decode(note.encode_to_vec().as_slice()).unwrap();
    assert_eq!(decoded.inclusion_proof, Some(proof));
    let metadata = decoded.metadata.unwrap();
    assert_eq!(metadata.tag, 123);
    assert_eq!(
        metadata.attachments,
        [v1::NoteSyncAttachment {
            scheme: 9,
            payload: Some(v1::note_sync_attachment::Payload::Value(word.clone())),
        }]
    );

    let header = proto::transaction::TransactionHeader {
        output_notes: vec![proto::note::NoteHeader::default()],
        ..Default::default()
    };
    let record = v2::TransactionRecord {
        block_num: 31,
        header: Some(header.clone()),
        output_note_proofs: vec![],
        consumed_note_refs: vec![v2::ConsumedNoteRef {
            nullifier: Some(word.clone()),
            note_id: None,
        }],
        transaction_index: 7,
    };
    let decoded = v1::TransactionRecord::decode(record.encode_to_vec().as_slice()).unwrap();
    assert_eq!(decoded.block_num, 31);
    assert_eq!(decoded.header, Some(header));
    assert_eq!(decoded.output_note_proofs, []);
    assert_eq!(
        decoded.consumed_note_refs,
        [v1::ConsumedNoteRef { nullifier: Some(word), note_id: None }]
    );
}

#[tokio::test]
async fn v2_service_parity() {
    use std::collections::BTreeSet;

    use miden_node_proto::generated::miden::node::v1;
    let (mut legacy, addr, _store, _guard) = start_rpc().await;
    let mut client = connect_rpc::<RpcV2Client>(addr).await;
    let status = client.status(v2::StatusRequest {}).await.unwrap().into_inner();
    let previous = legacy.status(v1::StatusRequest {}).await.unwrap().into_inner();
    assert_eq!(status.chain_tip, previous.chain_tip);
    assert_eq!(status.genesis_commitment, previous.genesis_commitment);
    let limits = client.get_limits(v2::GetLimitsRequest {}).await.unwrap().into_inner();
    let previous = legacy.get_limits(v1::GetLimitsRequest {}).await.unwrap().into_inner();
    assert_eq!(
        previous.endpoints.keys().map(String::as_str).collect::<BTreeSet<_>>(),
        BTreeSet::from([
            "GetNotesById",
            "SyncNotes",
            "SyncNullifiers",
            "SyncTransactions",
            "GetAccount"
        ]),
    );
    assert_eq!(
        limits.endpoints.keys().map(String::as_str).collect::<BTreeSet<_>>(),
        BTreeSet::from([
            "GetCodeWitnesses",
            "GetNotesById",
            "SyncNotes",
            "SyncNullifiers",
            "SyncTransactions",
            "SyncAccount",
            "GetTransactionsById",
            "GetAccountInfos",
            "GetAccountWitnesses",
            "GetAccountStorageWitnesses",
            "GetAccountVaultWitnesses"
        ]),
    );
    for shared in ["GetNotesById", "SyncNotes", "SyncNullifiers", "SyncTransactions"] {
        assert_eq!(limits.endpoints[shared].parameters, previous.endpoints[shared].parameters);
    }
    assert_eq!(
        limits.endpoints["GetCodeWitnesses"].parameters[QueryParamProcedureRootLimit::PARAM_NAME],
        QueryParamProcedureRootLimit::LIMIT as u32
    );
    let mut blocks = client
        .block_subscription(v2::BlockSubscriptionRequest { block_from: 0 })
        .await
        .unwrap()
        .into_inner();
    assert!(blocks.message().await.unwrap().unwrap().block.is_some());
}

#[tokio::test]
async fn code_witnesses_prove_absence_at_the_requested_root() {
    let (mut client, _, store, _guard) = start_rpc_v2().await;
    let root = store.block_header(Some(BlockNumber::GENESIS)).await.code_tree_root();
    let keys = [Word::from([1, 2, 3, 4u32]), Word::from([5, 6, 7, 8u32])];
    let request = v2::GetCodeWitnessesRequest {
        code_tree_root: Some(root.as_word().into()),
        procedure_roots: keys.map(Into::into).into(),
    };
    let response = client.get_code_witnesses(request.clone()).await.unwrap().into_inner();
    let tree = response.partial_smt.unwrap().decode_fields().unwrap().verify().unwrap();
    assert_eq!(tree.root(), root.as_word());
    for key in keys {
        tree.open(&key).unwrap().verify_unset(&key, &root.as_word()).unwrap();
    }

    let empty = v2::GetCodeWitnessesRequest { procedure_roots: vec![], ..request };
    let response = client.get_code_witnesses(empty).await.unwrap().into_inner();
    let tree = response.partial_smt.unwrap().decode_fields().unwrap().verify().unwrap();
    assert_eq!(tree.root(), root.as_word());
}

#[tokio::test]
async fn code_witness_errors_identify_the_unavailable_root_and_request_limits() {
    let (mut client, _, _store, _guard) = start_rpc_v2().await;
    let root = Word::from([42u32; 4]);
    let request = v2::GetCodeWitnessesRequest {
        code_tree_root: Some(root.into()),
        procedure_roots: vec![Word::empty().into()],
    };
    let status = client.get_code_witnesses(request.clone()).await.unwrap_err();
    assert_eq!(status.code(), Code::NotFound);
    let info = error_info(&status, "CODE_TREE_ROOT_UNAVAILABLE");
    assert_eq!(info.metadata["codeTreeRoot"], root.to_hex());

    let limit = QueryParamProcedureRootLimit::LIMIT;
    let oversized = v2::GetCodeWitnessesRequest {
        procedure_roots: vec![Word::empty().into(); limit + 1],
        ..request
    };
    let status = client.get_code_witnesses(oversized).await.unwrap_err();
    assert_eq!(status.code(), Code::OutOfRange);
    let info = error_info(&status, "REQUEST_LIMIT_EXCEEDED");
    assert_eq!(info.metadata["field"], "procedure_roots");
    assert_eq!(info.metadata["limit"], limit.to_string());
    assert_eq!(info.metadata["actualCount"], (limit + 1).to_string());
}

#[rstest::rstest]
#[case::missing_root(None, vec![], "code_tree_root")]
#[case::malformed_root(Some(proto::primitives::Word::default()), vec![], "code_tree_root")]
#[case::malformed_procedure(Some(Word::empty().into()), vec![proto::primitives::Word::default()], "procedure_roots")]
#[tokio::test]
async fn code_witness_errors_identify_invalid_fields(
    #[case] code_tree_root: Option<proto::primitives::Word>,
    #[case] procedure_roots: Vec<proto::primitives::Word>,
    #[case] field: &str,
) {
    let (mut client, _, _store, _guard) = start_rpc_v2().await;
    let request = v2::GetCodeWitnessesRequest { code_tree_root, procedure_roots };
    let status = client.get_code_witnesses(request).await.unwrap_err();
    assert_eq!(status.code(), Code::InvalidArgument);
    assert_eq!(error_info(&status, "INVALID_REQUEST").metadata["field"], field);
}

#[tokio::test(flavor = "multi_thread")]
async fn v2_chain_target() {
    use miden_protocol::protocol_config::KernelConfig;
    use v2::FinalityLevel::{Committed, Proven};
    let (mut client, _, mut store, _guard) = start_rpc_v2().await;
    let genesis = store.block_header(Some(BlockNumber::GENESIS)).await;
    let original = store.protocol_config(genesis.protocol_config_commitment()).await.unwrap();
    let changed = ProtocolConfig::new(
        original.fee_asset_id(),
        KernelConfig::new(Word::from([42u32, 0, 0, 0]), vec![]).unwrap(),
        original.batch_kernel().clone(),
        original.block_kernel().clone(),
        original.proof_verification().clone(),
    )
    .unwrap();
    let signatures = commit_signed_chain(&mut store, [&changed, &original, &original]).await;
    let request = |start, target, finality: v2::FinalityLevel| v2::SyncChainMmrRequest {
        current_client_block_height: start,
        target_block_num: target,
        finality_level: finality.into(),
    };
    for (target, level, expected) in [
        (None, Committed, 3),
        (None, Proven, 2),
        (Some(1), Proven, 1),
        (Some(0), Committed, 0),
        (Some(1), Committed, 1),
    ] {
        let response = client.sync_chain_mmr(request(0, target, level)).await.unwrap().into_inner();
        assert_eq!(response.chain_tip, if level == Proven { 2 } else { 3 });
        let expected_header = store.block_header(Some(expected.into())).await;
        if expected > 0 {
            assert_eq!(response.block_signatures, [signatures[expected as usize - 1].clone()]);
        }
        assert_eq!(response.block_header, Some(expected_header.into()));
        assert_eq!(
            response.protocol_config,
            Some(
                if expected == 1 {
                    changed.clone()
                } else {
                    original.clone()
                }
                .into()
            )
        );
        assert_eq!(response.block_range.unwrap().block_to, expected);
    }
    let equal = client
        .sync_chain_mmr(request(1, Some(1), Committed))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(equal.mmr_delta.unwrap().update_data, []);
    for (start, target, level, code, reason, tip) in [
        (1, Some(0), Committed, tonic::Code::InvalidArgument, "INVALID_RANGE", None),
        (5, Some(4), Committed, tonic::Code::InvalidArgument, "INVALID_RANGE", None),
        (0, Some(3), Proven, tonic::Code::OutOfRange, "FUTURE_TARGET", Some("2")),
        (0, Some(4), Committed, tonic::Code::OutOfRange, "FUTURE_TARGET", Some("3")),
        (3, None, Proven, tonic::Code::OutOfRange, "FUTURE_TARGET", Some("2")),
        (4, None, Committed, tonic::Code::OutOfRange, "FUTURE_TARGET", Some("3")),
    ] {
        let status = client.sync_chain_mmr(request(start, target, level)).await.unwrap_err();
        assert_eq!(status.code(), code);
        let info = error_info(&status, reason);
        assert_eq!(info.metadata["targetBlock"], target.unwrap_or(start).to_string());
        assert_eq!(info.metadata.get("chainTip").map(String::as_str), tip);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v2_rejects_unknown_finality() {
    let store = TestStore::start().await;
    let rpc = RpcService::new(
        Arc::clone(&store.state),
        RpcBackend::full_node(source_rpc_client(), None),
        None,
        NonZeroUsize::MIN,
        None,
        crate::SyncAccountConfig::default(),
    );
    let result = v2::node_service_server::NodeService::sync_chain_mmr(
        &rpc,
        Request::new(v2::SyncChainMmrRequest {
            current_client_block_height: 0,
            target_block_num: None,
            finality_level: 77,
        }),
    )
    .await;
    assert_eq!(result.unwrap_err().code(), tonic::Code::InvalidArgument);
}

async fn commit_signed_chain(
    store: &mut TestStore,
    configs: [&ProtocolConfig; 3],
) -> Vec<proto::blockchain::ValidatorSignature> {
    let signer = genesis_validator();
    let mut signatures = Vec::new();
    for config in configs {
        let (header, body, _) = next_block_with_protocol_config(store, config).await.into_parts();
        let signature =
            ValidatorSignature::new(signer.public_key(), signer.sign(header.commitment()));
        signatures.push(proto::blockchain::ValidatorSignature::from(&signature));
        let block = SignedBlock::new_unchecked(
            header,
            body,
            BlockSignatures::new(vec![signature]).unwrap(),
        );
        store.writer.apply_block(block, Some(config.clone())).await.unwrap();
    }
    for height in [1u32, 2] {
        store
            .proof_writer
            .apply_proof(height.into(), miden_protocol::testing::dummy_execution_proof().to_bytes())
            .await
            .unwrap();
    }
    signatures
}

pub(crate) fn error_info(status: &tonic::Status, reason: &str) -> tonic_types::pb::ErrorInfo {
    use miden_node_proto::prost::Message;
    let rich = tonic_types::pb::Status::decode(status.details()).expect("rich RPC status");
    assert_eq!(rich.code, status.code() as i32);
    assert_eq!(rich.message, status.message());
    let mut details = rich
        .details
        .iter()
        .filter(|detail| detail.type_url == "type.googleapis.com/google.rpc.ErrorInfo");
    let detail = details.next().expect("RPC ErrorInfo");
    assert!(details.next().is_none(), "multiple ErrorInfo details");
    let info = tonic_types::pb::ErrorInfo::decode(detail.value.as_slice()).unwrap();
    assert_eq!(info.domain, "miden.node.v2.NodeService");
    assert_eq!(info.reason, reason);
    info
}

/// The same subscription failure has a plain v1 status and a structured v2 status.
#[tokio::test]
async fn subscription_start_error_uses_the_requested_api_version() {
    let (mut legacy, address, _store, _guard) = start_rpc().await;
    let mut current = connect_rpc::<RpcV2Client>(address).await;
    let block_from = u32::MAX;

    let error = legacy
        .block_subscription(BlockSubscriptionRequest { block_from })
        .await
        .unwrap_err();
    assert_eq!(error.code(), Code::OutOfRange);
    assert_eq!(error.details(), b"");

    let error = current
        .block_subscription(v2::BlockSubscriptionRequest { block_from })
        .await
        .unwrap_err();
    assert_eq!(error.code(), Code::OutOfRange);
    let info = error_info(&error, "SUBSCRIPTION_START_TOO_FAR_AHEAD");
    assert_eq!(info.metadata["startBlock"], block_from.to_string());
    assert_eq!(info.metadata["chainTip"], "0");
}

#[tokio::test]
async fn v2_malformed_note_id_has_field_violation_and_v1_keeps_detail_byte() {
    use miden_node_proto::prost::Message;

    let (mut current, address, _store, _guard) = start_rpc_v2().await;
    let mut legacy = connect_rpc::<RpcClient>(address).await;
    let note_ids = vec![proto::note::NoteId::default()];
    let legacy_error = legacy
        .get_notes_by_id(proto::miden::node::v1::GetNotesByIdRequest { note_ids: note_ids.clone() })
        .await
        .unwrap_err();
    assert_eq!(legacy_error.code(), tonic::Code::InvalidArgument);
    assert_eq!(legacy_error.details(), &[1]);

    let error = current.get_notes_by_id(v2::GetNotesByIdRequest { note_ids }).await.unwrap_err();
    assert_eq!(error.code(), tonic::Code::InvalidArgument);
    assert_eq!(error_info(&error, "INVALID_REQUEST").metadata["field"], "note_ids");
    let status = tonic_types::pb::Status::decode(error.details()).unwrap();
    let violation = status
        .details
        .iter()
        .find(|detail| detail.type_url == "type.googleapis.com/google.rpc.BadRequest")
        .unwrap();
    let bad_request = tonic_types::pb::BadRequest::decode(violation.value.as_slice()).unwrap();
    assert_eq!(bad_request.field_violations[0].field, "note_ids");
}

async fn grpc_web_error(
    address: std::net::SocketAddr,
    route: &str,
    message: impl miden_node_proto::prost::Message,
    accept: Option<&str>,
) -> (Vec<Vec<u8>>, tonic::Status) {
    use http::{HeaderMap, HeaderName, HeaderValue};
    let message = message.encode_to_vec();
    let mut frame = vec![0];
    frame.extend_from_slice(&u32::try_from(message.len()).unwrap().to_be_bytes());
    frame.extend_from_slice(&message);
    let mut request = miden_node_utils::http::Client::new()
        .post(format!("http://{address}/{route}"))
        .header(CONTENT_TYPE.as_str(), "application/grpc-web+proto");
    if let Some(accept) = accept {
        request = request.header(ACCEPT.as_str(), accept);
    }
    let response = request.body(frame).send().await.unwrap();
    assert!(response.status().is_success());
    assert_eq!(response.headers().get(CONTENT_TYPE).unwrap(), "application/grpc-web+proto");
    let initial = tonic::Status::from_header_map(response.headers());
    let body = response.bytes().await.unwrap();
    let mut remaining = body.as_ref();
    let mut messages = Vec::new();
    while !remaining.is_empty() {
        let size = u32::from_be_bytes(remaining[1..5].try_into().unwrap()) as usize;
        let (payload, rest) = remaining[5..].split_at(size);
        match remaining[0] {
            0 => messages.push(payload.to_vec()),
            0x80 => {
                let mut trailers = HeaderMap::new();
                for line in std::str::from_utf8(payload).unwrap().lines() {
                    let (key, value) = line.split_once(':').unwrap();
                    trailers.insert(
                        HeaderName::from_bytes(key.as_bytes()).unwrap(),
                        HeaderValue::from_str(value.trim()).unwrap(),
                    );
                }
                assert_eq!(rest, [] as [u8; 0]);
                return (messages, tonic::Status::from_header_map(&trailers).unwrap());
            },
            other => panic!("unexpected gRPC-Web frame type {other}"),
        }
        remaining = rest;
    }
    (messages, initial.expect("trailers-only gRPC-Web response"))
}

#[tokio::test]
async fn v2_admission_errors_are_rich_over_grpc_and_grpc_web() {
    let (mut client, address, store, _guard) = start_rpc_v2().await;
    let mut legacy = connect_rpc::<RpcClient>(address).await;
    let legacy_error = legacy
        .submit_proven_tx(proto::miden::node::v1::SubmitProvenTxRequest::default())
        .await
        .unwrap_err();
    assert_eq!(legacy_error.code(), tonic::Code::InvalidArgument);
    assert_eq!(
        legacy_error.message(),
        "server does not support any of the specified application/vnd.miden content types"
    );
    assert_eq!(legacy_error.details(), [] as [u8; 0]);

    let request = v2::SubmitProvenTxRequest::default();
    let native = client.submit_proven_tx(request.clone()).await.unwrap_err();
    assert_eq!(native.code(), tonic::Code::InvalidArgument);
    error_info(&native, "GENESIS_REQUIRED");
    let (messages, web) =
        grpc_web_error(address, "miden.node.v2.NodeService/SubmitProvenTx", request, None).await;
    assert_eq!(messages, Vec::<Vec<u8>>::new());
    assert_eq!(web.code(), native.code());
    error_info(&web, "GENESIS_REQUIRED");

    let mut request = Request::new(v2::SubmitProvenTxRequest::default());
    request.metadata_mut().insert("accept", "text/plain".parse().unwrap());
    let native = client.submit_proven_tx(request).await.unwrap_err();
    assert_eq!(native.code(), tonic::Code::InvalidArgument);
    error_info(&native, "UNSUPPORTED_ACCEPT_MEDIA_TYPE");
    let (_, web) = grpc_web_error(
        address,
        "miden.node.v2.NodeService/SubmitProvenTx",
        v2::SubmitProvenTxRequest::default(),
        Some("text/plain"),
    )
    .await;
    error_info(&web, "UNSUPPORTED_ACCEPT_MEDIA_TYPE");
    let mut request = Request::new(v2::SubmitProvenTxRequest {
        submission: Some(proto::submission::ProvenTransactionSubmission::default()),
    });
    let accept = format!("application/vnd.miden; genesis={}", store.genesis_commitment().to_hex());
    request.metadata_mut().insert("accept", accept.parse().unwrap());
    let missing_inputs = client.submit_proven_tx(request).await.unwrap_err();
    assert_eq!(missing_inputs.code(), tonic::Code::InvalidArgument);
    error_info(&missing_inputs, "INVALID_SEALED_INPUTS");
}

async fn start_rejecting_grpc_stub(
    route: &'static str,
    failures: Vec<tonic::Status>,
) -> (std::net::SocketAddr, task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = task::spawn(async move {
        let (io, _) = listener.accept().await.unwrap();
        let mut connection = h2::server::handshake(io).await.unwrap();
        let mut failures = failures.into_iter();
        while let Some(request) = connection.accept().await {
            let (request, mut respond) = request.unwrap();
            assert_eq!(request.uri().path(), route);
            let mut response = http::Response::new(());
            response.headers_mut().insert(CONTENT_TYPE, "application/grpc".parse().unwrap());
            failures.next().unwrap().add_header(response.headers_mut()).unwrap();
            respond.send_response(response, true).unwrap();
        }
    });
    (address, server)
}

#[tokio::test(flavor = "multi_thread")]
async fn v2_batch_submission_distinguishes_invalid_proposals_from_invalid_proofs() {
    let fixture = build_valid_batch_fixture(false).await;
    let store = TestStore::start_from_mock_genesis(&fixture.chain).await;
    let full_node = RpcService::new(
        Arc::clone(&store.state),
        RpcBackend::full_node(source_rpc_client(), None),
        None,
        NonZeroUsize::MIN,
        None,
        crate::SyncAccountConfig::default(),
    );
    let submit = |submission| {
        v2::node_service_server::NodeService::submit_proven_tx_batch(
            &full_node,
            Request::new(v2::SubmitProvenTxBatchRequest { submission: Some(submission) }),
        )
    };
    let mut duplicate = fixture.request.clone();
    let transactions = &mut duplicate.proposed_batch.as_mut().unwrap().transactions;
    transactions.push(transactions[0].clone());
    duplicate.sealed_transaction_inputs.push(test_sealed_transaction_inputs());
    let failure = submit(duplicate).await.unwrap_err();
    assert_eq!(failure.code(), Code::InvalidArgument);
    error_info(&failure, "INVALID_REQUEST");

    let mut invalid = fixture.request.clone();
    invalid.proposed_batch.as_mut().unwrap().transactions[0].proof =
        Some(miden_protocol::testing::dummy_execution_proof().into());
    let failure = submit(invalid).await.unwrap_err();
    assert_eq!(failure.code(), Code::InvalidArgument);
    error_info(&failure, "INVALID_PROOF");

    let mut mismatched = fixture.request.clone();
    mismatched
        .batch
        .as_mut()
        .unwrap()
        .expiration_block_num
        .as_mut()
        .unwrap()
        .block_num -= 1;
    let failure = submit(mismatched).await.unwrap_err();
    assert_eq!(failure.code(), Code::InvalidArgument);
    error_info(&failure, "INVALID_REQUEST");
}

#[tokio::test(flavor = "multi_thread")]
async fn v2_full_node_preserves_forwarded_batch_errors() {
    use tonic_types::{ErrorDetail, ErrorInfo, StatusExt};

    let fixture = build_valid_batch_fixture(false).await;
    let store = TestStore::start_from_mock_genesis(&fixture.chain).await;
    let account = fixture.proposed_batch.transactions()[0].account_id();
    let commitment = Word::from([1_u32, 2, 3, 4]);
    let mismatch = tonic::Status::with_error_details_vec(
        Code::Aborted,
        "account commitment mismatch",
        vec![ErrorDetail::from(ErrorInfo::new(
            "ACCOUNT_COMMITMENT_MISMATCH",
            "miden.node.v2.NodeService",
            HashMap::from([
                ("accountId".into(), account.to_hex()),
                ("currentCommitment".into(), commitment.to_hex()),
            ]),
        ))],
    );
    let forwarded = vec![
        tonic::Status::with_error_details_vec(
            Code::ResourceExhausted,
            "mempool at capacity",
            vec![ErrorDetail::from(ErrorInfo::new(
                "MEMPOOL_CAPACITY_EXCEEDED",
                "miden.node.v2.NodeService",
                HashMap::new(),
            ))],
        ),
        tonic::Status::deadline_exceeded("upstream timed out"),
        mismatch,
    ];
    let (address, upstream) = start_rejecting_grpc_stub(
        "/miden.node.v2.NodeService/SubmitProvenTxBatch",
        forwarded.clone(),
    )
    .await;
    let full_node = RpcService::new(
        Arc::clone(&store.state),
        RpcBackend::full_node(connect_rpc(address).await, None),
        None,
        NonZeroUsize::MIN,
        None,
        crate::SyncAccountConfig::default(),
    );
    let submit = |submission| {
        v2::node_service_server::NodeService::submit_proven_tx_batch(
            &full_node,
            Request::new(v2::SubmitProvenTxBatchRequest { submission: Some(submission) }),
        )
    };

    for expected in forwarded {
        let failure = submit(fixture.request.clone()).await.unwrap_err();
        assert_eq!(failure.code(), expected.code());
        assert_eq!(failure.message(), expected.message());
        assert_eq!(failure.details(), expected.details());
    }
    upstream.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn v2_sequencer_classifies_validator_batch_rejections() {
    let fixture = build_valid_batch_fixture(false).await;
    let store = TestStore::start_from_mock_genesis(&fixture.chain).await;
    let (address, validator) = start_rejecting_grpc_stub(
        "/miden.validator.v1.ValidatorService/StoreValidatedPrivateRecord",
        vec![
            tonic::Status::failed_precondition("private key diagnostic"),
            tonic::Status::invalid_argument("sealed input failed to authenticate"),
            tonic::Status::invalid_argument("sealed input framing was rejected"),
        ],
    )
    .await;
    let (processor, _, _, _guard) = start_validator(test_encryption_key(), None).await;
    let validators = ValidatorClients::new(
        miden_node_block_producer::Processor::new(
            processor.endpoint().parse().unwrap(),
            std::time::Duration::from_secs(5),
            16 * 1024 * 1024,
        )
        .unwrap(),
        vec![connect_rpc(address).await],
        miden_node_block_producer::DEFAULT_VALIDATOR_TRANSACTION_REQUEST_TIMEOUT,
    )
    .unwrap();
    let sequencer = RpcService::new(
        Arc::clone(&store.state),
        RpcBackend::sequencer(
            BlockProducerApi::new(
                Arc::clone(&store.state),
                store.state.committed_tip(),
                BlockProducerApiConfig::default(),
                CancellationToken::new(),
            ),
            validators,
            AccountAdmission::disabled(store.bootstrap_allowlist()),
        ),
        None,
        NonZeroUsize::MIN,
        None,
        crate::SyncAccountConfig::default(),
    );
    for (code, reason) in [
        (Code::FailedPrecondition, "TRANSACTION_ENCRYPTION_KEY_UNAVAILABLE"),
        (Code::InvalidArgument, "UPSTREAM_REQUEST_REJECTED"),
        (Code::InvalidArgument, "UPSTREAM_REQUEST_REJECTED"),
    ] {
        let failure = v2::node_service_server::NodeService::submit_proven_tx_batch(
            &sequencer,
            Request::new(v2::SubmitProvenTxBatchRequest {
                submission: Some(fixture.request.clone()),
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(failure.code(), code);
        error_info(&failure, reason);
        if reason == "UPSTREAM_REQUEST_REJECTED" {
            assert_eq!(failure.message(), "A required backend rejected the request.");
        }
    }
    validator.abort();
}

#[rstest::rstest]
#[case::v1(false, "/miden.sequencer.v1.SequencerService/SubmitAuthenticatedTxBatch")]
#[case::v2(true, "/miden.sequencer.v2.SequencerService/SubmitAuthenticatedTxBatch")]
#[tokio::test(flavor = "multi_thread")]
async fn full_node_forwards_authenticated_batches_and_errors_on_the_same_api_version(
    #[case] use_v2: bool,
    #[case] route: &'static str,
) {
    let fixture = build_valid_batch_fixture(false).await;
    let store = TestStore::start_from_mock_genesis(&fixture.chain).await;
    let (validator, _, _, _validator_guard) = start_validator(test_encryption_key(), None).await;
    let mut expected = if use_v2 {
        use tonic_types::{ErrorDetail, ErrorInfo, StatusExt};

        tonic::Status::with_error_details_vec(
            Code::Aborted,
            "account commitment mismatch",
            vec![ErrorDetail::from(ErrorInfo::new(
                "ACCOUNT_COMMITMENT_MISMATCH",
                "miden.node.v2.NodeService",
                HashMap::new(),
            ))],
        )
    } else {
        tonic::Status::with_details(Code::InvalidArgument, "account state conflict", vec![2].into())
    };
    expected.metadata_mut().insert("test-context", "sequencer".parse().unwrap());
    let (address, upstream) = start_rejecting_grpc_stub(route, vec![expected.clone()]).await;
    let validators = vec![validator];
    let full_node = RpcService::new(
        Arc::clone(&store.state),
        RpcBackend::full_node(
            dummy_client(),
            Some(pre_auth_submission(validators, connect_rpc(address).await)),
        ),
        None,
        NonZeroUsize::MIN,
        None,
        crate::SyncAccountConfig::default(),
    );
    let submission = Some(fixture.request);
    let failure = if use_v2 {
        v2::node_service_server::NodeService::submit_proven_tx_batch(
            &full_node,
            Request::new(v2::SubmitProvenTxBatchRequest { submission }),
        )
        .await
        .unwrap_err()
    } else {
        Api::submit_proven_tx_batch(
            &full_node,
            Request::new(proto::miden::node::v1::SubmitProvenTxBatchRequest { submission }),
        )
        .await
        .unwrap_err()
    };
    assert_eq!(failure.code(), expected.code(), "{failure}");
    assert_eq!(failure.message(), expected.message());
    assert_eq!(failure.details(), expected.details());
    assert_eq!(failure.metadata().get("test-context"), expected.metadata().get("test-context"));
    upstream.abort();
}

use proto::miden::processor::v1 as wire;

#[tonic::async_trait]
impl wire::private_processor_service_server::PrivateProcessorService for FixedValidator {
    async fn get_transaction_encryption_key(
        &self,
        _: tonic::Request<wire::GetTransactionEncryptionKeyRequest>,
    ) -> tonic::Result<tonic::Response<wire::GetTransactionEncryptionKeyResponse>> {
        Ok(tonic::Response::new(wire::GetTransactionEncryptionKeyResponse {
            key: Some(self.encryption_key.clone()),
        }))
    }
    async fn process_private_transaction(
        &self,
        request: tonic::Request<wire::ProcessPrivateTransactionRequest>,
    ) -> tonic::Result<tonic::Response<wire::ProcessPrivateTransactionResponse>> {
        let submission = request.into_inner().submission.unwrap();
        if let Some(submissions) = &self.submissions {
            submissions.lock().unwrap().push(submission.clone());
        }
        submission.transaction.unwrap().decode_and_build_unchecked().unwrap();
        Ok(tonic::Response::new(wire::ProcessPrivateTransactionResponse {
            result: Some(wire::SignedPrivateRecord::default()),
        }))
    }
    async fn status(
        &self,
        _: tonic::Request<wire::StatusRequest>,
    ) -> tonic::Result<tonic::Response<wire::StatusResponse>> {
        Err(tonic::Status::unimplemented("unused"))
    }
}
