mod block_checks;
mod proving_inputs;
mod recovery;
use std::collections::BTreeMap;
use std::sync::Arc;

// TEST HELPERS
// ================================================================================================
use miden_node_private_record::LocalX25519TransactionInputDecrypter;
use miden_node_proto::domain::encryption::{
    TransactionEncryptionScheme,
    TrustedTransactionEncryptionState,
    transaction_inputs_associated_data,
};
use miden_node_proto::generated::{self as proto};
use miden_node_proto::prost::Message;
use miden_node_proto::server::{
    miden_processor_v1_private_processor_service as api,
    miden_validator_v1_validator_service,
};
use miden_node_proto::{
    BuildUnchecked,
    DecodeMessage,
    DecodeMessageExt,
    SignBlockRequest,
    Verify,
    VerifyWith,
};
use miden_node_store::GenesisState;
use miden_node_utils::fee::{test_fee_params, test_protocol_config};
use miden_node_utils::testing::{DeferredTransactionFixture, proof_with_missing_deferred_witness};
use miden_private_processor::PrivateProcessor;
use miden_protocol::Word;
use miden_protocol::account::AccountUpdateDetails;
use miden_protocol::account::auth::AuthScheme;
use miden_protocol::asset::{Asset, AssetId, FungibleAsset};
use miden_protocol::batch::{BatchCodePatch, OrderedBatches};
use miden_protocol::block::code_tree::PartialCodeTree;
use miden_protocol::block::{
    BlockHeader,
    BlockInputs,
    BlockNumber,
    BlockSignatures,
    ProposedBlock,
    SignedBlock,
    ValidatorConfig,
    ValidatorSignature,
};
use miden_protocol::crypto::dsa::ecdsa_k256_keccak::SigningKey;
use miden_protocol::crypto::dsa::eddsa_25519_sha512::KeyExchangeKey;
use miden_protocol::note::NoteType;
use miden_protocol::protocol_config::{KernelConfig, ProtocolConfig};
use miden_protocol::testing::account_id::{
    ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET,
    ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET_1,
    ACCOUNT_ID_SENDER,
};
use miden_protocol::testing::random_secret_key::random_secret_key;
use miden_protocol::transaction::{
    InputNoteCommitment,
    OutputNote,
    PartialBlockchain,
    ProvenTransaction,
    PublicTransactionLogs,
    TransactionCodePatch,
    TransactionEffects,
    TransactionId,
    TransactionInputs,
    TxAccountUpdate,
};
use miden_protocol::vm::ExecutionProof;
use miden_testing::{Auth, MockChainBuilder};
use miden_tx::LocalTransactionProver;
use miden_tx::utils::serde::{Deserializable, Serializable};
use proto::miden::processor::v1 as wire;
use proto::miden::validator::v1 as validator;
use rand_chacha_03::ChaCha20Rng;
use rand_chacha_03::rand_core::SeedableRng;
use tokio::sync::OnceCell;

use super::{ValidatorError, ValidatorService};
use crate::db::{ValidatorDbWriter, setup};
use crate::metrics::InitialMetrics;
use crate::{
    PrivateRecordCombiner,
    PrivateRecordFormatVersion,
    PrivateRecordSealer,
    PrivateRecordShareRequest,
    StoredPrivateRecord,
    ValidatorSigner,
    operator_keys,
};

const TEST_ENCRYPTION_SECRET: [u8; 32] = [3u8; 32];

fn processor_key() -> SigningKey {
    SigningKey::read_from_bytes(&[77; 32]).unwrap()
}

fn test_policy() -> crate::PrivateRecordPolicy {
    crate::PrivateRecordPolicy::new(
        vec![processor_key().public_key()],
        operator_keys()[0].sealing_bundle(),
    )
}

fn test_decrypter() -> LocalX25519TransactionInputDecrypter {
    let key = KeyExchangeKey::read_from_bytes(&TEST_ENCRYPTION_SECRET)
        .expect("test secret should be a valid key exchange key");
    LocalX25519TransactionInputDecrypter::new(key)
}

/// Test harness that wraps a [`Validator`] and tracks the chain MMR state needed to construct valid
/// [`ProposedBlock`]s.
struct TestValidator {
    processor: PrivateProcessor,
    encryption_key_info: miden_node_proto::domain::encryption::TransactionEncryptionKeyInfo,
    server: ValidatorService,
    chain: PartialBlockchain,
    chain_tip: BlockHeader,
    protocol_config: ProtocolConfig,
    // Keeps the database's temp directory alive for the validator's lifetime: the reader pool opens
    // connections lazily, so the file must still exist when the first read runs.
    temp_dir: tempfile::TempDir,
}

impl TestValidator {
    /// Creates a correctly configured [`ValidatorService`]: the validator signs blocks with the
    /// same key that is designated as the `validator_key` in the genesis block.
    async fn new() -> Self {
        let key = random_secret_key();
        let validators = ValidatorConfig::new(vec![key.public_key()], 1).unwrap();
        Self::with_validators(key, validators).await
    }

    async fn with_validators(key: SigningKey, validators: ValidatorConfig) -> Self {
        let signer = ValidatorSigner::new_local(key);
        let (temp_dir, db, genesis_header, protocol_config) =
            setup_db_with_validators(validators).await;

        Self {
            processor: PrivateProcessor::new(
                genesis_header.commitment(),
                processor_key(),
                KeyExchangeKey::read_from_bytes(&TEST_ENCRYPTION_SECRET).unwrap(),
                operator_keys()[0].sealing_bundle(),
            )
            .unwrap(),
            encryption_key_info: test_decrypter().encryption_key(),
            server: ValidatorService::new(
                signer,
                db,
                test_policy(),
                Arc::default(),
                InitialMetrics::default(),
            )
            .await
            .unwrap(),
            chain: PartialBlockchain::default(),
            chain_tip: genesis_header,
            protocol_config,
            temp_dir,
        }
    }

    /// Builds an empty [`ProposedBlock`] extending the current chain tip.
    fn propose_empty_block(&self) -> ProposedBlock {
        empty_block(&self.chain_tip, &self.chain)
    }

    async fn register_pending_quorum(&self, quorum: u16) {
        self.server
            .db
            .write("register test quorum", move |tx| tx.insert_pending_validator_quorum(quorum))
            .await
            .unwrap();
    }

    /// Seeds the `MockChain` reference header used by a submission fixture.
    async fn seed_reference_header(&self, inputs: &TransactionInputs) {
        self.server
            .db
            .upsert_block_header_with_protocol_config(
                inputs.block_header().clone(),
                Some(inputs.protocol_config().clone()),
            )
            .await
            .unwrap();
    }

    async fn process(
        &self,
        tx: &ProvenTransaction,
        sealed: proto::submission::SealedTransactionInputs,
    ) -> tonic::Result<validator::StoreValidatedPrivateRecordRequest> {
        let submission = proto::submission::ProvenTransactionSubmission {
            transaction: Some(tx.into()),
            sealed_transaction_inputs: Some(sealed),
        };
        let response = api::ProcessPrivateTransaction::full(
            &self.processor,
            tonic::Request::new(wire::ProcessPrivateTransactionRequest {
                submission: Some(submission),
            }),
        )
        .await?;
        Ok(validator::StoreValidatedPrivateRecordRequest {
            transaction: Some(tx.into()),
            result: response.result,
        })
    }

    async fn store(
        &self,
        request: validator::StoreValidatedPrivateRecordRequest,
    ) -> tonic::Result<()> {
        let ack = miden_validator_v1_validator_service::StoreValidatedPrivateRecord::full(
            &self.server,
            tonic::Request::new(request),
        )
        .await?;
        assert_eq!(ack.validator_public_key, Some(self.server.signer.public_key().into()));
        Ok(())
    }

    async fn submit(
        &self,
        tx: &ProvenTransaction,
        sealed: proto::submission::SealedTransactionInputs,
    ) -> tonic::Result<()> {
        self.store(self.process(tx, sealed).await?).await
    }

    /// Seals `plaintext` exactly as a well-behaved client would: against the key the processor
    /// serves, bound to `tx_id` and this network's genesis commitment.
    fn seal(
        &self,
        tx_id: TransactionId,
        plaintext: &[u8],
    ) -> proto::submission::SealedTransactionInputs {
        let key = &self.encryption_key_info;
        let associated_data = transaction_inputs_associated_data(
            key.scheme.as_u32(),
            &key.key_id,
            self.server.genesis_commitment,
            tx_id,
        );
        let sealed = test_decrypter()
            .sealing_key()
            .seal_bytes_with_associated_data(&mut rand::rng(), plaintext, &associated_data)
            .expect("sealing should succeed");

        proto::submission::SealedTransactionInputs {
            key_id: key.key_id.clone(),
            ciphertext: sealed.to_bytes(),
        }
    }

    /// Calls `sign_block` on the validator server.
    async fn call_sign_block(
        &self,
        proposed_block: &ProposedBlock,
    ) -> Result<proto::miden::validator::v1::SignBlockResponse, tonic::Status> {
        self.call_sign_block_with_protocol_config(proposed_block, Some(&self.protocol_config))
            .await
    }

    /// Calls `sign_block` with the selected active protocol configuration payload.
    async fn call_sign_block_with_protocol_config(
        &self,
        proposed_block: &ProposedBlock,
        protocol_config: Option<&ProtocolConfig>,
    ) -> Result<proto::miden::validator::v1::SignBlockResponse, tonic::Status> {
        let block_inputs = BlockInputs::new(
            proposed_block.prev_block_header().clone(),
            proposed_block.partial_blockchain().clone(),
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new(),
            PartialCodeTree::default(),
        );
        let (block_header, _) = proposed_block.clone().into_header_and_body().unwrap();
        let request: proto::miden::validator::v1::SignBlockRequest = SignBlockRequest {
            tx_batches: OrderedBatches::new(proposed_block.batches().as_slice().to_vec()),
            block_header,
            block_inputs,
            protocol_config: protocol_config.cloned(),
        }
        .into();
        let request = tonic::Request::new(request);
        miden_validator_v1_validator_service::SignBlock::full(&self.server, request).await
    }

    /// Opens a block subscription starting from `block_from`.
    async fn call_block_subscription(
        &self,
        block_from: u32,
    ) -> <ValidatorService as proto::server::miden_validator_v1_validator_service::BlockSubscription>::ItemStream{
        self.try_call_block_subscription(block_from)
            .await
            .expect("subscription should open")
    }

    /// Opens a block subscription starting from `block_from`, returning the raw result so callers
    /// can assert on rejection.
    async fn try_call_block_subscription(
        &self,
        block_from: u32,
    ) -> Result<
        <ValidatorService as proto::server::miden_validator_v1_validator_service::BlockSubscription>::ItemStream,
        tonic::Status,
    >{
        let request = tonic::Request::new(proto::miden::validator::v1::BlockSubscriptionRequest {
            block_from,
        });
        miden_validator_v1_validator_service::BlockSubscription::full(&self.server, request).await
    }

    /// Calls the `status` endpoint on the validator server.
    async fn call_status(&self) -> proto::miden::validator::v1::StatusResponse {
        miden_validator_v1_validator_service::Status::full(
            &self.server,
            tonic::Request::new(proto::miden::validator::v1::StatusRequest {}),
        )
        .await
        .expect("status should always be available")
    }

    /// Returns whether `tx_id` has a validated transaction marker.
    async fn transaction_exists(&self, tx_id: TransactionId) -> bool {
        self.server.db.transaction_exists(tx_id).await.unwrap()
    }

    /// Returns the persisted validated transaction count.
    async fn validated_transaction_count(&self) -> i64 {
        self.server.db.count_validated_transactions().await.unwrap()
    }

    /// Asserts that a rejected transaction did not change either validated count.
    async fn assert_transaction_absent(&self, tx_id: TransactionId, expected_count: i64) {
        assert!(!self.transaction_exists(tx_id).await);
        assert_eq!(self.validated_transaction_count().await, expected_count);
        assert_eq!(
            self.call_status().await.validated_transactions_count,
            u64::try_from(expected_count).unwrap(),
        );
    }

    /// Calls the `get_transaction_encryption_key` endpoint on the validator server.
    async fn call_get_transaction_encryption_key(
        &self,
    ) -> proto::submission::TransactionEncryptionKey {
        let key = api::GetTransactionEncryptionKey::full(
            &self.processor,
            tonic::Request::new(wire::GetTransactionEncryptionKeyRequest {}),
        )
        .await
        .unwrap()
        .key
        .unwrap();
        let attestation =
            miden_validator_v1_validator_service::EndorseTransactionEncryptionKey::full(
                &self.server,
                tonic::Request::new(validator::EndorseTransactionEncryptionKeyRequest {
                    key: Some(key.clone()),
                }),
            )
            .await
            .expect("encryption key should always be available")
            .attestation
            .expect("validator attestation");
        proto::submission::TransactionEncryptionKey { attestations: vec![attestation], ..key }
    }

    /// Asserts that opening a backup subscription is rejected with `resource_exhausted`. The
    /// success type ([`Self::ItemStream`]) is not `Debug`, so we match rather than `expect_err`.
    async fn assert_backup_rejected(&self, block_from: u32) {
        match self.try_call_block_subscription(block_from).await {
            Ok(_) => panic!("backup subscription should have been rejected"),
            Err(status) => {
                assert_eq!(status.code(), tonic::Code::ResourceExhausted, "got: {status:?}");
            },
        }
    }

    /// Loads the current chain tip from the validator's database.
    async fn load_chain_tip(&self) -> BlockHeader {
        self.server.db.load_chain_tip().await.unwrap().expect("chain tip should exist")
    }

    /// Builds, submits, and applies an empty block, advancing the chain tip.
    ///
    /// Panics if the block is rejected.
    async fn apply_empty_block(&mut self) {
        self.apply_block(self.propose_empty_block()).await;
    }

    /// Submits a proposal and advances the local chain state.
    async fn apply_block(&mut self, proposed: ProposedBlock) {
        self.call_sign_block(&proposed).await.unwrap();
        let (header, _) = proposed.into_header_and_body().unwrap();
        // Advance our local chain state to match what the server now has.
        self.chain.add_block(&self.chain_tip, false);
        self.chain_tip = header;
    }
}

/// Creates a validator database seeded with a genesis block whose `validator_key` is the public key
/// of `key`. Returns the database handle and the genesis block header.
async fn setup_db_with_genesis(
    key: &SigningKey,
) -> (tempfile::TempDir, ValidatorDbWriter, BlockHeader, ProtocolConfig) {
    setup_db_with_validators(ValidatorConfig::new(vec![key.public_key()], 1).unwrap()).await
}

async fn setup_db_with_validators(
    validators: ValidatorConfig,
) -> (tempfile::TempDir, ValidatorDbWriter, BlockHeader, ProtocolConfig) {
    let protocol_config = test_protocol_config();
    let genesis_state =
        GenesisState::new(vec![], test_fee_params(), 0, validators, protocol_config.clone());
    let genesis_block = genesis_state.into_block_with_empty_registry().unwrap();
    let genesis_header = genesis_block.inner().header().clone();

    let dir = tempfile::tempdir().unwrap();
    let db = setup(dir.path().join("validator.sqlite3")).await.unwrap();
    db.insert_legacy_signed_block(
        genesis_block.inner().clone(),
        protocol_config.clone(),
        Vec::new(),
    )
    .await
    .unwrap();

    (dir, db, genesis_header, protocol_config)
}

/// Builds an empty [`ProposedBlock`] that extends the given parent block header using the provided
/// partial blockchain state.
fn empty_block(parent_header: &BlockHeader, chain: &PartialBlockchain) -> ProposedBlock {
    ProposedBlock::new(empty_block_inputs(parent_header, chain), vec![]).unwrap()
}

/// Builds an empty proposal with an explicit timestamp.
fn empty_block_at(
    parent_header: &BlockHeader,
    chain: &PartialBlockchain,
    timestamp: u32,
) -> ProposedBlock {
    ProposedBlock::new_at(empty_block_inputs(parent_header, chain), vec![], timestamp).unwrap()
}

/// Builds the inputs for an empty proposal extending the given parent.
fn empty_block_inputs(parent_header: &BlockHeader, chain: &PartialBlockchain) -> BlockInputs {
    BlockInputs::new(
        parent_header.clone(),
        chain.clone(),
        BTreeMap::new(),
        BTreeMap::new(),
        BTreeMap::new(),
        PartialCodeTree::default(),
    )
}

/// Builds a syntactically valid [`ProvenTransaction`] with a dummy proof.
fn dummy_proven_tx(seed: u8) -> ProvenTransaction {
    dummy_proven_tx_at(seed, Word::empty())
}

fn dummy_proven_tx_at(seed: u8, reference_block: Word) -> ProvenTransaction {
    let account_update = TxAccountUpdate::new(
        miden_protocol::testing::account_id::ACCOUNT_ID_PRIVATE_SENDER
            .try_into()
            .unwrap(),
        Word::empty(),
        Word::from([u32::from(seed), 0, 0, 0]),
        Word::empty(),
        AccountUpdateDetails::Private,
    )
    .unwrap();

    let logs = miden_protocol::transaction::TransactionLogs::default();
    let log_details =
        miden_protocol::transaction::TransactionLogDetails::Private(logs.commitment());

    // The account state changes, which is what keeps this from being rejected as an empty
    // transaction; no input or output notes are needed.
    ProvenTransaction::new(
        account_update,
        Vec::<InputNoteCommitment>::new(),
        Vec::<OutputNote>::new(),
        BlockNumber::GENESIS,
        reference_block,
        BlockNumber::from(u32::from(seed) + 1),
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
    {
        let update = transaction.account_update().clone();
        ProvenTransaction::new(
            update,
            transaction.input_notes().iter().cloned(),
            transaction.output_notes().iter().cloned(),
            transaction.ref_block_num(),
            transaction.ref_block_commitment(),
            transaction.expiration_block_num(),
            proof,
            transaction.log_details().clone(),
            transaction.code_patch().clone(),
        )
    }
    .unwrap()
}

/// A proven transaction and alternate inputs used to reach each validation stage.
struct ProvenTransactionFixture {
    transaction: ProvenTransaction,
    inputs: TransactionInputs,
    execution_failure_inputs: TransactionInputs,
    mismatch_inputs: TransactionInputs,
}

fn read_fixture<T: miden_node_persistence::ProtobufValue>(dir: &std::path::Path, name: &str) -> T {
    let path = dir.join(name);
    let bytes = fs_err::read(&path).unwrap_or_else(|e| panic!("reading {}: {e}", path.display()));
    miden_node_persistence::decode(&bytes)
        .unwrap_or_else(|e| panic!("decoding {}: {e}", path.display()))
}

fn write_fixture<T: miden_node_persistence::ProtobufValue>(
    dir: &std::path::Path,
    name: &str,
    value: &T,
) {
    fs_err::write(dir.join(name), miden_node_persistence::encode(value)).unwrap();
    let _: T = read_fixture(dir, name);
}

async fn deferred_transaction_fixture() -> &'static DeferredTransactionFixture {
    static FIXTURE: OnceCell<DeferredTransactionFixture> = OnceCell::const_new();
    if let Some(dir) = std::env::var_os("MIDEN_VALIDATOR_DEFERRED_FIXTURE") {
        FIXTURE
            .get_or_init(|| async {
                let dir = std::path::Path::new(&dir);
                DeferredTransactionFixture {
                    transaction: read_fixture(dir, "transaction"),
                    inputs: read_fixture(dir, "inputs"),
                }
            })
            .await
    } else {
        miden_node_utils::testing::deferred_transaction_fixture().await
    }
}

/// Builds one real proof and two alternate, well-formed input sets.
async fn proven_transaction_fixture() -> &'static ProvenTransactionFixture {
    static FIXTURE: OnceCell<ProvenTransactionFixture> = OnceCell::const_new();

    FIXTURE
        .get_or_init(|| async {
            if let Some(dir) = std::env::var_os("MIDEN_VALIDATOR_PROVEN_FIXTURE") {
                let dir = std::path::Path::new(&dir);
                return ProvenTransactionFixture {
                    transaction: read_fixture(dir, "transaction"),
                    inputs: read_fixture(dir, "inputs"),
                    execution_failure_inputs: read_fixture(dir, "execution_failure_inputs"),
                    mismatch_inputs: read_fixture(dir, "mismatch_inputs"),
                };
            }
            let mut chain_builder = MockChainBuilder::new();
            let auth = Auth::BasicAuth { auth_scheme: AuthScheme::Falcon512Eidos };
            let account_a = chain_builder.add_existing_wallet(auth.clone()).unwrap();
            let account_b = chain_builder.add_existing_wallet(auth).unwrap();
            assert_ne!(account_a.id(), account_b.id());

            let asset: Asset =
                FungibleAsset::new(ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET.try_into().unwrap(), 100)
                    .unwrap()
                    .into();
            let note_a = chain_builder
                .add_p2id_note(
                    ACCOUNT_ID_SENDER.try_into().unwrap(),
                    account_a.id(),
                    &[asset],
                    NoteType::Private,
                )
                .unwrap();
            let note_b = chain_builder
                .add_p2id_note(
                    ACCOUNT_ID_SENDER.try_into().unwrap(),
                    account_b.id(),
                    &[asset],
                    NoteType::Private,
                )
                .unwrap();
            let chain = chain_builder.build().unwrap();

            let script = miden_standards::code_builder::CodeBuilder::default()
                .compile_tx_script(
                    "use miden::protocol::tx
                     @transaction_script
                     pub proc main
                         push.5 exec.tx::update_expiration_block_delta
                     end",
                )
                .unwrap();

            let context_a = chain
                .build_transaction(account_a)
                .authenticated_input_note(note_a.clone())
                .tx_script(script.clone())
                .build()
                .unwrap();
            let executed_a = Box::pin(context_a.execute_provable()).await.unwrap();
            let inputs = executed_a.executed_transaction().tx_inputs().clone();
            let transaction = LocalTransactionProver::default().prove(executed_a).unwrap();

            let context_b = chain
                .build_transaction(account_b)
                .authenticated_input_note(note_b.clone())
                .tx_script(script)
                .build()
                .unwrap();
            let mismatch_inputs = Box::pin(context_b.execute()).await.unwrap().tx_inputs().clone();
            let mut execution_failure_inputs = inputs.clone();
            execution_failure_inputs.set_input_notes(
                miden_protocol::transaction::InputNotes::new(vec![
                    miden_protocol::transaction::InputNote::unauthenticated(note_b),
                ])
                .unwrap(),
            );

            ProvenTransactionFixture {
                transaction,
                inputs,
                execution_failure_inputs,
                mismatch_inputs,
            }
        })
        .await
}

/// Builds fixtures for a nextest run before its individual test processes start.
#[tokio::test]
#[ignore = "fixture generator for nextest setup"]
async fn generate_nextest_fixture() {
    let Some(dir) = std::env::var_os("MIDEN_FIXTURE_OUTPUT") else {
        return;
    };
    let dir = std::path::PathBuf::from(dir);
    fs_err::create_dir_all(&dir).unwrap();
    match std::env::var("MIDEN_FIXTURE_KIND").unwrap().as_str() {
        "proven" => {
            let fixture = proven_transaction_fixture().await;
            write_fixture(&dir, "transaction", &fixture.transaction);
            write_fixture(&dir, "inputs", &fixture.inputs);
            write_fixture(&dir, "execution_failure_inputs", &fixture.execution_failure_inputs);
            write_fixture(&dir, "mismatch_inputs", &fixture.mismatch_inputs);
        },
        "deferred" => {
            let fixture = deferred_transaction_fixture().await;
            write_fixture(&dir, "transaction", &fixture.transaction);
            write_fixture(&dir, "inputs", &fixture.inputs);
        },
        kind => panic!("unknown fixture kind: {kind}"),
    }
}

/// Combines a threshold of operator decryption shares and decodes the record.
fn open_transaction_effects(record: &StoredPrivateRecord) -> TransactionEffects {
    let operator_keys = operator_keys();
    let request = PrivateRecordShareRequest::for_record(record);
    let shares = [0, 1].map(|index| {
        let mut rng = ChaCha20Rng::from_seed([40 + index; 32]);
        operator_keys[usize::from(index)]
            .issue_private_record_share(&mut rng, &request, record)
            .unwrap()
    });

    let opened = PrivateRecordCombiner::from_operator_key(&operator_keys[2])
        .unwrap()
        .open(&request, record, &shares)
        .unwrap();

    proto::transaction::TransactionEffects::decode(opened.as_slice())
        .unwrap()
        .decode_and_verify()
        .unwrap()
}

// TESTS
// ================================================================================================

/// A validator whose signing key does not match the `validator_key` designated by the chain
/// (carried forward from genesis) must fail to start, rather than coming up and silently producing
/// signatures that the block producer cannot verify.
#[tokio::test]
async fn signing_key_mismatch_rejected() {
    // Seed a database whose genesis designates `genesis_key` as the validator key.
    let genesis_key = random_secret_key();
    let (_temp_dir, db, genesis_header, _) = setup_db_with_genesis(&genesis_key).await;

    // Start a validator with a different key, modelling a validator configured with the wrong key.
    let rogue_signer = ValidatorSigner::new_local(random_secret_key());
    assert!(
        !genesis_header.validator_config().keys().contains(&rogue_signer.public_key()),
        "test requires a signing key that is not a member of the genesis validator set",
    );

    let result = ValidatorService::new(
        rogue_signer,
        db,
        test_policy(),
        Arc::default(),
        InitialMetrics::default(),
    )
    .await;
    assert!(
        matches!(result, Err(ValidatorError::ValidatorKeyNotInSet { .. })),
        "expected ValidatorKeyNotInSet error",
    );
}

/// The `SignBlock` response reports the commitment of the block the validator signed, and it
/// matches the commitment the caller derives from the same proposed block. This lets the block
/// producer detect a block-hash mismatch between itself and the validator.
#[tokio::test]
async fn sign_block_returns_signed_commitment() {
    let tv = TestValidator::new().await;

    let proposed = tv.propose_empty_block();
    let response = tv.call_sign_block(&proposed).await.expect("block should be signed");

    let (header, _) = proposed.into_header_and_body().unwrap();
    let returned: Word = response
        .block_commitment
        .expect("response should carry the signed commitment")
        .try_into()
        .unwrap();
    assert_eq!(
        returned,
        header.commitment(),
        "returned commitment must match the proposed block's commitment",
    );
    let signature: miden_protocol::crypto::dsa::ecdsa_k256_keccak::Signature =
        response.signature.unwrap().decode_fields().unwrap().verify().unwrap();
    let public_key: miden_protocol::crypto::dsa::ecdsa_k256_keccak::PublicKey =
        response.public_key.unwrap().decode_fields().unwrap().verify().unwrap();
    assert_eq!(public_key, tv.server.signer.public_key());
    assert!(signature.verify(header.commitment(), &public_key));
}

#[tokio::test]
async fn sign_block_accepts_an_omitted_unchanged_protocol_config() {
    let tv = TestValidator::new().await;
    let proposed = tv.propose_empty_block();

    tv.call_sign_block_with_protocol_config(&proposed, None)
        .await
        .expect("an unchanged active config may be omitted");
}

#[tokio::test]
async fn sign_block_rejects_a_mismatched_protocol_config_before_signing() {
    let tv = TestValidator::new().await;
    let proposed = tv.propose_empty_block();
    let mismatched = ProtocolConfig::current(AssetId::new_fungible(
        ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET_1.try_into().unwrap(),
    ))
    .unwrap();

    let status = tv
        .call_sign_block_with_protocol_config(&proposed, Some(&mismatched))
        .await
        .expect_err("a config that does not match the reconstructed header must be rejected");

    assert_eq!(status.code(), tonic::Code::InvalidArgument);
    assert_eq!(tv.load_chain_tip().await.block_num(), BlockNumber::GENESIS);
    assert_eq!(tv.call_status().await.signed_blocks_count, 1);
}

/// An empty block at chain tip + 1 with the correct previous block commitment should be accepted.
#[tokio::test]
async fn chain_tip_plus_one_succeeds() {
    let tv = TestValidator::new().await;

    let proposed = tv.propose_empty_block();
    let result = tv.call_sign_block(&proposed).await;

    assert!(result.is_ok(), "chain tip + 1 should succeed, got: {:?}", result.err());
}

/// A replacement block at the same height as the current chain tip should be accepted.
#[tokio::test]
async fn chain_tip_replacement_succeeds() {
    use tokio_stream::StreamExt;

    let mut tv = TestValidator::new().await;

    // The genesis block can never be replaced, so we advance the chain to block 1, which we can
    // then replace.
    let genesis_header = tv.chain_tip.clone();
    let chain_at_genesis = tv.chain.clone();
    let original =
        empty_block_at(&genesis_header, &chain_at_genesis, genesis_header.timestamp() + 1);
    tv.apply_block(original).await;
    let original_header = tv.chain_tip.clone();

    // Submit a block at the same height with a different commitment.
    let replacement =
        empty_block_at(&genesis_header, &chain_at_genesis, genesis_header.timestamp() + 2);
    let (replacement_header, _) = replacement.clone().into_header_and_body().unwrap();

    assert_eq!(replacement_header.block_num(), original_header.block_num());
    assert_ne!(
        replacement_header.commitment(),
        original_header.commitment(),
        "replacement block should differ from the original"
    );

    let result = tv.call_sign_block(&replacement).await;
    assert!(result.is_ok(), "chain tip replacement should succeed, got: {:?}", result.err());
    tv.call_sign_block_with_protocol_config(&replacement, None)
        .await
        .expect("repeated signing must retain the stored configuration");

    let stored = tv.server.db.load_block(replacement_header.block_num()).await.unwrap().unwrap();
    assert_eq!(stored.header(), &replacement_header);
    let mut stream = tv.call_block_subscription(1).await;
    let response = stream.next().await.unwrap().unwrap();
    assert_eq!(response.block, Some(stored.into()));
    drop(stream);

    // Verify that the chain tip in the database is now the replacement block, not the original.
    let new_chain_tip = tv.load_chain_tip().await;
    assert_eq!(
        new_chain_tip.commitment(),
        replacement_header.commitment(),
        "chain tip should be the replacement block"
    );
    assert_ne!(
        new_chain_tip.commitment(),
        original_header.commitment(),
        "chain tip should no longer be the original block"
    );
    assert_eq!(
        tv.server
            .db
            .load_protocol_config(replacement_header.protocol_config_commitment())
            .await
            .unwrap(),
        Some(tv.protocol_config.clone()),
        "replacement persistence must retain the active protocol config"
    );
}

#[tokio::test]
async fn chain_tip_replacement_does_not_change_signed_blocks_count() {
    let mut tv = TestValidator::new().await;
    let genesis_header = tv.chain_tip.clone();
    let chain_at_genesis = tv.chain.clone();
    assert_eq!(tv.call_status().await.signed_blocks_count, 1);
    let original =
        empty_block_at(&genesis_header, &chain_at_genesis, genesis_header.timestamp() + 1);
    tv.apply_block(original).await;
    assert_eq!(tv.call_status().await.signed_blocks_count, 2);

    let replacement =
        empty_block_at(&genesis_header, &chain_at_genesis, genesis_header.timestamp() + 2);
    tv.call_sign_block(&replacement)
        .await
        .expect("chain tip replacement should succeed");

    assert_eq!(tv.call_status().await.signed_blocks_count, 2);
}

/// A block at chain tip + 2 (skipping a block number) should be rejected.
#[tokio::test]
async fn chain_tip_plus_two_rejected() {
    let mut tv = TestValidator::new().await;

    // Apply block 1.
    tv.apply_empty_block().await;

    // Build block 2 locally without applying it, then build block 3 on top.
    let block_2 = tv.propose_empty_block();
    let (block_2_header, _) = block_2.into_header_and_body().unwrap();
    let mut chain_after_1 = tv.chain.clone();
    chain_after_1.add_block(&tv.chain_tip, false);
    let block_3 = empty_block(&block_2_header, &chain_after_1);

    let result = tv.call_sign_block(&block_3).await;
    assert!(result.is_err(), "chain tip + 2 should be rejected");
    let status = result.unwrap_err();
    assert!(
        status.message().contains("block number mismatch"),
        "expected block number mismatch error, got: {}",
        status.message()
    );
}

/// A block at chain tip - 1 (behind the tip) should be rejected.
#[tokio::test]
async fn chain_tip_minus_one_rejected() {
    let mut tv = TestValidator::new().await;

    // Save genesis state.
    let genesis_header = tv.chain_tip.clone();
    let chain_at_genesis = tv.chain.clone();

    // Advance the chain to block 2.
    tv.apply_empty_block().await;
    tv.apply_empty_block().await;

    // Try to submit a block at height 1 (chain tip - 1). This is neither a replacement (which would
    // need to match tip height 2) nor the next block (which would be 3).
    let stale_block = empty_block(&genesis_header, &chain_at_genesis);

    let result = tv.call_sign_block(&stale_block).await;
    assert!(result.is_err(), "chain tip - 1 should be rejected");
    let status = result.unwrap_err();
    assert!(
        status.message().contains("block number mismatch"),
        "expected block number mismatch error, got: {}",
        status.message()
    );
}

/// A block with the wrong previous block commitment should be rejected.
#[tokio::test]
async fn commitment_mismatch_rejected() {
    let tv = TestValidator::new().await;

    // Build a valid ProposedBlock on a *different* genesis so its prev_block_commitment won't match
    // the validator's actual chain tip.
    let other_genesis_signer = random_secret_key();
    let other_genesis_state = GenesisState::new(
        vec![],
        test_fee_params(),
        1,
        ValidatorConfig::new(vec![other_genesis_signer.public_key()], 1).unwrap(),
        test_protocol_config(),
    );
    let other_genesis_block = other_genesis_state.into_block_with_empty_registry().unwrap();
    let other_genesis_header = other_genesis_block.inner().header().clone();
    let mismatched_block = empty_block(&other_genesis_header, &PartialBlockchain::default());

    let result = tv.call_sign_block(&mismatched_block).await;
    assert!(result.is_err(), "commitment mismatch should be rejected");
    let status = result.unwrap_err();
    assert!(
        status.message().contains("previous block commitment"),
        "expected commitment mismatch error, got: {}",
        status.message()
    );
}

/// A replacement block (same height as chain tip) with the wrong parent commitment should be
/// rejected.
#[tokio::test]
async fn replacement_commitment_mismatch_rejected() {
    let mut tv = TestValidator::new().await;

    // Advance past genesis so we have a replaceable block.
    tv.apply_empty_block().await;

    // Build a replacement block at the same height but using a *different* genesis so its
    // prev_block_commitment won't match the validator's actual parent of the chain tip.
    let other_genesis_signer = random_secret_key();
    let other_genesis_state = GenesisState::new(
        vec![],
        test_fee_params(),
        1,
        ValidatorConfig::new(vec![other_genesis_signer.public_key()], 1).unwrap(),
        test_protocol_config(),
    );
    let other_genesis_block = other_genesis_state.into_block_with_empty_registry().unwrap();
    let other_genesis_header = other_genesis_block.inner().header().clone();
    let mismatched_replacement = empty_block(&other_genesis_header, &PartialBlockchain::default());

    let result = tv.call_sign_block(&mismatched_replacement).await;
    assert!(result.is_err(), "replacement with mismatched commitment should be rejected");
    let status = result.unwrap_err();
    assert!(
        status.message().contains("previous block commitment"),
        "expected commitment mismatch error, got: {}",
        status.message()
    );
}

/// An empty block (no transactions, no batches) should be accepted.
#[tokio::test]
async fn empty_block_succeeds() {
    let tv = TestValidator::new().await;

    let proposed = tv.propose_empty_block();
    assert_eq!(proposed.transactions().count(), 0, "block should have no transactions");

    let result = tv.call_sign_block(&proposed).await;
    assert!(result.is_ok(), "empty block should succeed, got: {:?}", result.err());
}

/// Builds a batch for metadata checks using only the transaction header and reference block.
fn batch_with_tx(
    header: miden_protocol::transaction::TransactionHeader,
    reference: &BlockHeader,
) -> miden_protocol::batch::ProvenBatch {
    use miden_protocol::batch::{BatchAccountUpdate, BatchId, ProvenBatch};
    use miden_protocol::transaction::{InputNotes, OrderedTransactionHeaders};

    let update = BatchAccountUpdate::new_unchecked(
        header.account_id(),
        header.initial_state_commitment(),
        header.final_state_commitment(),
        AccountUpdateDetails::Private,
    );
    ProvenBatch::new_unchecked(
        BatchId::from_ids([(header.id(), header.account_id())]),
        reference.commitment(),
        reference.block_num(),
        BTreeMap::from([(header.account_id(), update)]),
        InputNotes::default(),
        vec![],
        BlockNumber::MAX,
        OrderedTransactionHeaders::new_unchecked(vec![header]),
        PublicTransactionLogs::default(),
        BatchCodePatch::default(),
        miden_protocol::testing::dummy_execution_proof(),
    )
    .unwrap()
}

/// A block containing transactions that were not previously validated should be rejected.
#[tokio::test]
async fn unknown_transactions_rejected() {
    use miden_protocol::Word;
    use miden_protocol::testing::account_id::ACCOUNT_ID_SENDER;
    use miden_protocol::transaction::{InputNoteCommitment, InputNotes, TransactionHeader};

    let tv = TestValidator::new().await;
    let genesis_header = tv.chain_tip.clone();

    // Build a dummy transaction header with a transaction ID that has NOT been submitted through
    // `submit_proven_transaction`.
    let account_id = ACCOUNT_ID_SENDER.try_into().unwrap();
    let tx_header = TransactionHeader::new(
        account_id,
        Word::default(),
        Word::default(),
        InputNotes::<InputNoteCommitment>::default(),
        vec![],
        miden_protocol::transaction::TransactionLogs::default().commitment(),
        TransactionCodePatch::default().commitment(),
    )
    .unwrap();
    let tx_id = tx_header.id();

    let batch = batch_with_tx(tx_header, &genesis_header);

    // Build a ProposedBlock containing the batch with the unknown transaction.
    let block_inputs = BlockInputs::new(
        genesis_header,
        PartialBlockchain::default(),
        BTreeMap::new(),
        BTreeMap::new(),
        BTreeMap::new(),
        PartialCodeTree::default(),
    );
    let proposed = ProposedBlock::new(block_inputs, vec![batch.clone()]).unwrap();

    let (header, _) = proposed.into_header_and_body().unwrap();
    let chain = tv
        .server
        .db
        .read("test chain state", |tx| tx.select_chain_state())
        .await
        .unwrap()
        .unwrap();
    let result = tv.server.validate_block(&header, &[batch], &[], &chain).await;
    assert!(result.is_err(), "block with unknown transactions should be rejected");
    match result.unwrap_err() {
        ValidatorError::UnvalidatedTransactions(ids) => {
            assert_eq!(ids, vec![tx_id], "should report the unknown transaction ID");
        },
        other => panic!("expected UnvalidatedTransactions error, got: {other}"),
    }
}

/// Signing a block records which block includes each of its transactions, so the administration API
/// can filter validated transactions by block range.
#[tokio::test]
async fn sign_block_links_transactions_to_the_signed_block() {
    use miden_protocol::batch::ProposedBatch;
    use miden_protocol::block::account_tree::AccountTree;
    use miden_tx_batch::{BatchExecutor, LocalBatchProver};
    use tokio_stream::StreamExt;

    use crate::db::{ListTransactionsParams, ValidatedTransactionMetadata};

    let tv = TestValidator::new().await;
    let genesis_header = tv.chain_tip.clone();

    let tx = dummy_proven_tx_at(1, genesis_header.commitment());
    let metadata = ValidatedTransactionMetadata::from(&tx);
    let account_id = tx.account_update().account_id();
    let tx_id = tx.id();
    let record = block_checks::private_record_for(&tv, tx_id);

    // Build a block containing the transaction and have the validator sign it.
    let proposal = ProposedBatch::new_unverified(
        vec![tx.into()],
        genesis_header.clone(),
        tv.chain.clone(),
        BTreeMap::new(),
    )
    .unwrap();
    let batch = LocalBatchProver::default()
        .prove(BatchExecutor::new().execute(proposal).unwrap())
        .unwrap();
    let accounts: AccountTree = AccountTree::default();
    let block_inputs = BlockInputs::new(
        genesis_header,
        tv.chain.clone(),
        BTreeMap::from([(account_id, accounts.open(account_id))]),
        BTreeMap::new(),
        BTreeMap::new(),
        PartialCodeTree::default(),
    );
    let proposed = ProposedBlock::new(block_inputs.clone(), vec![batch]).unwrap();
    let request: proto::miden::validator::v1::SignBlockRequest = SignBlockRequest {
        tx_batches: proposed.batches().clone(),
        block_header: proposed.clone().into_header_and_body().unwrap().0,
        block_inputs: block_inputs.clone(),
        protocol_config: Some(tv.protocol_config.clone()),
    }
    .into();

    let sign = |request| {
        miden_validator_v1_validator_service::SignBlock::full(
            &tv.server,
            tonic::Request::new(request),
        )
    };
    let mut invalid = request.clone();
    invalid.batches[0].proof = Some(miden_protocol::testing::dummy_execution_proof().into());
    let status = sign(invalid).await.unwrap_err();
    assert_eq!(status.code(), tonic::Code::InvalidArgument);
    assert!(status.message().contains("invalid batch proof"), "{status}");
    assert!(tv.server.db.load_block(1.into()).await.unwrap().is_none());

    let error = sign(request.clone()).await.unwrap_err();
    assert_eq!(error.code(), tonic::Code::InvalidArgument);
    assert!(error.message().contains(&tx_id.to_string()), "{error}");
    assert!(tv.server.db.load_block(1.into()).await.unwrap().is_none());
    tv.server.db.insert_validated_transaction(record, metadata).await.unwrap();

    sign(request).await.expect("block should be signed");

    // Backup streaming retains the ordered nonempty batches and the original state witnesses.
    let mut backup = tv.call_block_subscription(1).await;
    let event = tokio::time::timeout(std::time::Duration::from_secs(5), backup.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let restored: miden_node_proto::BlockProofRequest =
        event.proving_inputs.unwrap().decode_and_build_unchecked().unwrap();
    assert_eq!(restored.tx_batches, OrderedBatches::new(proposed.batches().as_slice().to_vec()));
    assert_eq!(
        proto::block_proving::BlockInputs::from(&restored.block_inputs),
        proto::block_proving::BlockInputs::from(&block_inputs)
    );
    let signed: SignedBlock = event.block.unwrap().decode_and_build_unchecked().unwrap();
    restored.validate_against(&signed).unwrap();
    drop(backup);

    // The signed block links its transaction to block 1 at index 0.
    let listed = tv
        .server
        .db
        .list_validated_transactions(ListTransactionsParams {
            start: Some((BlockNumber::from(1u32), 0)),
            block_to: Some(BlockNumber::from(1u32)),
            limit: 10,
            include_records: false,
        })
        .await
        .unwrap();
    assert_eq!(listed.transactions.len(), 1);
    let linked = &listed.transactions[0];
    assert_eq!(linked.transaction_id, tx_id);
    assert_eq!(linked.block_num, BlockNumber::from(1u32));
    assert_eq!(linked.block_tx_index, 0);
}

/// After replacing the chain tip, a new block built against the pre-replacement tip should be
/// rejected because its previous block commitment no longer matches.
#[tokio::test]
async fn new_block_after_replacement_with_stale_commitment_rejected() {
    let mut tv = TestValidator::new().await;

    // Advance to block 1 and save the state needed to build on top of it.
    let genesis_header = tv.chain_tip.clone();
    let chain_at_genesis = tv.chain.clone();
    let original =
        empty_block_at(&genesis_header, &chain_at_genesis, genesis_header.timestamp() + 1);
    tv.apply_block(original).await;
    let original_block_1_header = tv.chain_tip.clone();
    let chain_after_block_1 = tv.chain.clone();

    // Replace block 1 with a different block at the same height.
    let replacement =
        empty_block_at(&genesis_header, &chain_at_genesis, genesis_header.timestamp() + 2);
    let (replacement_header, _) = replacement.clone().into_header_and_body().unwrap();
    assert_ne!(
        replacement_header.commitment(),
        original_block_1_header.commitment(),
        "replacement block should differ from the original"
    );
    tv.call_sign_block(&replacement).await.unwrap();

    // Now try to submit block 2 built on top of the *original* block 1. Its prev_block_commitment
    // points to the old block 1, not the replacement.
    let stale_block_2 = empty_block(&original_block_1_header, &chain_after_block_1);

    let result = tv.call_sign_block(&stale_block_2).await;
    assert!(
        result.is_err(),
        "block with stale commitment after replacement should be rejected"
    );
    let status = result.unwrap_err();
    assert!(
        status.message().contains("previous block commitment"),
        "expected commitment mismatch error, got: {}",
        status.message()
    );
}

/// Verify that `validate_block` rejects blocks with a non-sequential block number.
#[tokio::test]
async fn missing_recovery_endpoint_is_a_signing_precondition() {
    let tv = TestValidator::new().await;
    let (parent, _) = tv.propose_empty_block().into_header_and_body().unwrap();
    let mut chain = tv.chain.clone();
    chain.add_block(&tv.chain_tip, false);
    let skipped = empty_block(&parent, &chain);
    let error = tv.call_sign_block(&skipped).await.unwrap_err();
    assert_eq!(error.code(), tonic::Code::FailedPrecondition);
    assert!(error.message().contains("--recovery.url"));
}

#[tokio::test]
async fn validate_block_number_mismatch() {
    let mut tv = TestValidator::new().await;

    // Advance to block 1.
    tv.apply_empty_block().await;
    let block_1_header = tv.chain_tip.clone();

    // Build block 2 and 3 locally, then try to submit block 3 with chain_tip = block 1.
    let mut chain = tv.chain.clone();
    let block_2 = empty_block(&block_1_header, &chain);
    let (block_2_header, _) = block_2.into_header_and_body().unwrap();

    chain.add_block(&block_1_header, false);
    let block_3 = empty_block(&block_2_header, &chain);

    let (header, _) = block_3.into_header_and_body().unwrap();
    let chain = tv
        .server
        .db
        .read("test chain state", |tx| tx.select_chain_state())
        .await
        .unwrap()
        .unwrap();
    let result = tv.server.validate_block(&header, &[], &[], &chain).await;
    assert!(result.is_err());
    assert!(
        matches!(result.unwrap_err(), ValidatorError::BlockNumberMismatch { .. }),
        "expected BlockNumberMismatch error"
    );
}

/// A block subscription replays the backed-up blocks from the requested height. While the
/// subscription is live it holds the exclusive backup lock, so signing is frozen for its duration
/// and no further blocks can be produced or streamed.
#[tokio::test]
async fn block_subscription_replays_then_freezes_signing() {
    use std::time::Duration;

    use miden_protocol::block::SignedBlock;
    use tokio_stream::StreamExt;

    let mut tv = TestValidator::new().await;

    // Sign blocks 1 and 2 so the validator backs them up to its block store.
    tv.apply_empty_block().await;
    tv.apply_empty_block().await;

    // Subscribe from the first signed block and confirm the backed-up blocks are replayed in order.
    let mut stream = tv.call_block_subscription(1).await;
    for expected in 1..=2 {
        let response = tokio::time::timeout(Duration::from_secs(5), stream.next())
            .await
            .expect("replayed block should arrive promptly")
            .expect("stream should not end")
            .expect("stream item should not be an error");
        let block: SignedBlock = response
            .block
            .expect("response should carry a block")
            .decode_fields()
            .expect("valid signed block")
            .build_unchecked()
            .expect("valid signed block");
        assert_eq!(block.header().block_num().as_u32(), expected);
        assert_eq!(response.committed_chain_tip, 2);
        if expected == 1 {
            let config: ProtocolConfig = response
                .protocol_config
                .expect("the first response must carry the active protocol config")
                .decode_fields()
                .unwrap()
                .verify()
                .unwrap();
            assert_eq!(config, tv.protocol_config);
        } else {
            assert!(
                response.protocol_config.is_none(),
                "an unchanged protocol config must be omitted"
            );
        }
    }

    // The live subscription holds the backup lock, so no new block can be signed while it is open.
    // The validator therefore cannot produce a block to stream, and signing is rejected until the
    // subscriber disconnects.
    let proposed = tv.propose_empty_block();
    let status = tv
        .call_sign_block(&proposed)
        .await
        .expect_err("sign_block must be rejected while a backup subscription is live");
    assert_eq!(status.code(), tonic::Code::ResourceExhausted, "got: {status:?}");

    // Once the subscriber disconnects, signing resumes.
    drop(stream);
    tv.call_sign_block(&proposed)
        .await
        .expect("sign_block should succeed once the subscription is dropped");
}

#[tokio::test]
async fn protocol_config_transition_is_streamed_and_used_for_next_signature() {
    use std::time::Duration;

    use tokio_stream::StreamExt;

    let mut tv = TestValidator::new().await;
    tv.apply_empty_block().await;

    let block_2 = tv.propose_empty_block();
    tv.call_sign_block(&block_2).await.unwrap();
    let (header_2, body_2) = block_2.into_header_and_body().unwrap();
    tv.chain.add_block(&tv.chain_tip, false);
    tv.chain_tip = header_2.clone();

    let next_config = ProtocolConfig::new(
        tv.protocol_config.fee_asset_id(),
        KernelConfig::new(Word::from([42u32, 0, 0, 0]), vec![]).unwrap(),
        tv.protocol_config.batch_kernel().clone(),
        tv.protocol_config.block_kernel().clone(),
        tv.protocol_config.proof_verification().clone(),
    )
    .unwrap();
    let transitioned_header = BlockHeader::new(
        header_2.prev_block_commitment(),
        header_2.block_num(),
        header_2.chain_commitment(),
        header_2.account_root(),
        header_2.nullifier_root(),
        header_2.code_tree_root(),
        header_2.note_root(),
        header_2.transactions_commitment(),
        header_2.validator_config().clone(),
        header_2.fee_parameters().clone(),
        next_config.to_commitment(),
        header_2.next_protocol_config().cloned(),
        header_2.timestamp(),
    );
    let signature = tv
        .server
        .signer
        .sign_commitment(transitioned_header.commitment())
        .await
        .unwrap();
    let transitioned_block = SignedBlock::new_unchecked(
        transitioned_header.clone(),
        body_2,
        BlockSignatures::new(vec![ValidatorSignature::new(
            tv.server.signer.public_key(),
            signature,
        )])
        .unwrap(),
    );
    tv.server
        .db
        .replace_legacy_signed_block(transitioned_block.clone(), next_config.clone(), Vec::new())
        .await
        .unwrap();
    tv.chain_tip = transitioned_header;

    let mut stream = tv.call_block_subscription(1).await;
    let first = tokio::time::timeout(Duration::from_secs(5), stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let first_config: ProtocolConfig =
        first.protocol_config.unwrap().decode_fields().unwrap().verify().unwrap();
    assert_eq!(first_config, tv.protocol_config);
    let transition = tokio::time::timeout(Duration::from_secs(5), stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let streamed_config: ProtocolConfig =
        transition.protocol_config.unwrap().decode_fields().unwrap().verify().unwrap();
    assert_eq!(streamed_config, next_config);
    drop(stream);

    let block_3 = tv.propose_empty_block();
    tv.call_sign_block_with_protocol_config(&block_3, None)
        .await
        .expect("the validator must sign with the transitioned active config");
}

// BACKUP CONCURRENCY TESTS
// ================================================================================================

/// While a backup subscription is streaming, `sign_block` is rejected, and it succeeds again once
/// the subscription is dropped and the lock released.
#[tokio::test]
async fn backup_stream_blocks_sign_block_until_dropped() {
    let mut tv = TestValidator::new().await;
    tv.apply_empty_block().await;

    // Open a backup subscription; the returned stream holds the exclusive lock.
    let stream = tv.call_block_subscription(1).await;

    let proposed = tv.propose_empty_block();
    let status = tv
        .call_sign_block(&proposed)
        .await
        .expect_err("sign_block must be rejected while a backup is streaming");
    assert_eq!(status.code(), tonic::Code::ResourceExhausted, "got: {status:?}");

    // Dropping the subscription releases the lock, so the same request now succeeds.
    drop(stream);
    tv.call_sign_block(&proposed)
        .await
        .expect("sign_block should succeed once the backup stream is dropped");
}

/// Status reports `BACKUP` until the subscription is dropped.
#[tokio::test]
async fn status_reports_backup_while_streaming() {
    let mut tv = TestValidator::new().await;
    tv.apply_empty_block().await;

    assert_eq!(tv.call_status().await.status, "OK");

    let stream = tv.call_block_subscription(1).await;
    assert_eq!(
        tv.call_status().await.status,
        "BACKUP",
        "status must report BACKUP while a backup is streaming",
    );

    drop(stream);
    assert_eq!(
        tv.call_status().await.status,
        "OK",
        "status must revert to OK once the backup stream is dropped",
    );
}

/// Only one backup subscription can run at a time: opening a second while the first is live is
/// rejected.
#[tokio::test]
async fn concurrent_backups_rejected() {
    let tv = TestValidator::new().await;

    let first = tv.call_block_subscription(0).await;

    tv.assert_backup_rejected(0).await;

    // The slot frees up once the first subscription is dropped.
    drop(first);
    let _stream = tv.call_block_subscription(0).await;
}

// TRANSACTION ENCRYPTION KEY
// ================================================================================================

/// The endpoint returns the shared encryption key attested by this validator's own signing key. The
/// signature verifies over a commitment recomputed from the response fields and the chain's genesis
/// commitment, so a client needs nothing beyond the response and the chain data it already trusts.
#[tokio::test]
async fn transaction_encryption_key_is_attested() {
    let tv = TestValidator::new().await;
    // The chain has not advanced, so the chain tip is the genesis header.
    let genesis = tv.chain_tip.commitment();
    let response = tv.call_get_transaction_encryption_key().await;

    let info = test_decrypter().encryption_key();
    let scheme = TransactionEncryptionScheme::try_from(response.scheme).unwrap();
    assert_eq!(scheme, info.scheme);
    assert_eq!(response.key_id, info.key_id);
    assert_eq!(response.public_key, info.public_key);

    let [attestation] = response.attestations.as_slice() else {
        panic!("response must carry exactly the serving validator's attestation");
    };
    assert_eq!(
        attestation.validator_public_key,
        Some((&tv.server.signer.public_key()).into()),
        "attestation must identify the serving validator",
    );
    let trusted_keys = [tv.server.signer.public_key()];
    let verified = response
        .verify_with(TrustedTransactionEncryptionState::new(genesis, &trusted_keys))
        .expect("attestation must verify against this validator's signing key");
    assert_eq!(verified.info(), &info);
}

/// Validators endorsing the same processor key return different signatures.
#[tokio::test]
async fn shared_key_is_attested_per_validator() {
    let tv_a = TestValidator::new().await;
    let tv_b = TestValidator::new().await;

    let response_a = tv_a.call_get_transaction_encryption_key().await;
    let response_b = tv_b.call_get_transaction_encryption_key().await;

    assert_eq!(response_a.scheme, response_b.scheme);
    assert_eq!(response_a.key_id, response_b.key_id);
    assert_eq!(response_a.public_key, response_b.public_key);
    assert_ne!(
        response_a.attestations[0].signature, response_b.attestations[0].signature,
        "each validator must attest with its own signing key",
    );
}

/// The attestation signature must not survive tampering with any field of the response, nor a
/// swapped chain.
#[tokio::test]
async fn tampered_attestation_fails_verification() {
    let tv = TestValidator::new().await;
    let genesis = tv.chain_tip.commitment();
    let response = tv.call_get_transaction_encryption_key().await;
    let trusted_keys = [tv.server.signer.public_key()];
    let trusted = TrustedTransactionEncryptionState::new(genesis, &trusted_keys);

    let mut changed_scheme = response.clone();
    changed_scheme.scheme += 1;
    let mut changed_key_id = response.clone();
    changed_key_id.key_id[0] ^= 0x01;
    let mut changed_public_key = response.clone();
    changed_public_key.public_key =
        KeyExchangeKey::read_from_bytes(&[4u8; 32]).unwrap().public_key().to_bytes();
    let mut injected_next_key = response.clone();
    injected_next_key.next_key = Some(proto::submission::NextTransactionEncryptionKey {
        scheme: response.scheme,
        key_id: response.key_id.clone(),
        public_key: response.public_key.clone(),
        rotation_block_num: 100,
    });

    for tampered in [changed_scheme, changed_key_id, changed_public_key, injected_next_key] {
        assert!(
            tampered.verify_with(trusted).is_err(),
            "attestation must not verify over tampered fields",
        );
    }

    let tampered_genesis = Word::try_from([9u64, 9, 9, 9]).unwrap();
    assert!(
        response
            .verify_with(TrustedTransactionEncryptionState::new(tampered_genesis, &trusted_keys))
            .is_err(),
        "attestation must not verify for another network",
    );
}

#[tokio::test]
async fn sealed_inputs_omit_builtin_dependencies_and_replay_foreign_calls() -> anyhow::Result<()> {
    use miden_node_proto::domain::encryption::TransactionInputsSealer;
    use miden_protocol::MastForest;
    use miden_protocol::account::AccountCode;
    use miden_protocol::assembly::mast::SparseMastForest;
    use proto::transaction::transaction_inputs::Version;

    let (execution, ..) = miden_node_utils::testing::captured_foreign_execution().await;
    let inputs = execution.executed_transaction().tx_inputs();

    // Model GetAccount responses with the library dependencies linked into each account.
    let chain = MockChainBuilder::new().build()?;
    let linked = |code: &AccountCode| -> anyhow::Result<proto::account::AccountCode> {
        let (source, _) =
            MastForest::merge([chain.code_registry().mast().as_ref(), code.mast().as_ref()])?;
        let roots = code
            .procedure_roots()
            .map(|root| source.find_procedure_root(root).unwrap())
            .collect::<Vec<_>>();
        let selected =
            SparseMastForest::from_procedure_roots_with_externals(&source, &roots, |_| false)?;
        let (mast, _) = selected.to_mast_forest_with_externals()?;
        Ok(AccountCode::from_parts(Arc::new(mast), code.procedures().to_vec())?.into())
    };
    let mut wire = proto::transaction::TransactionInputs::from(inputs);
    let Version::V1(v1) = wire.version.as_mut().unwrap();
    v1.account.as_mut().unwrap().code = Some(linked(inputs.account().code())?);
    let foreign = inputs.foreign_accounts().values().next().unwrap();
    v1.foreign_accounts[0].account.as_mut().unwrap().code = Some(linked(foreign.code())?);
    let minimal = foreign.code().to_minimal();
    let expanded = wire.decode_and_build_unchecked()?;
    let tx = LocalTransactionProver::default().prove(execution)?;

    let tv = TestValidator::new().await;
    let trusted_keys = [tv.server.signer.public_key()];
    let trusted = TrustedTransactionEncryptionState::new(tv.chain_tip.commitment(), &trusted_keys);
    let key = tv.call_get_transaction_encryption_key().await.verify_with(trusted)?;
    let sealer = TransactionInputsSealer::new(key);
    let compact = sealer.seal(tx.id(), &expanded)?;
    let full = tv.seal(tx.id(), &miden_node_persistence::encode(&expanded));
    assert!(compact.encoded_len() < full.encoded_len());
    tv.seed_reference_header(&expanded).await;
    tv.submit(&tx, compact).await?;
    assert!(tv.transaction_exists(tx.id()).await);

    // The previous request supplied this faucet's procedures. A second request still needs them.
    let mut wire = proto::transaction::TransactionInputs::from(&expanded);
    let Version::V1(v1) = wire.version.as_mut().unwrap();
    v1.foreign_accounts[0].account.as_mut().unwrap().code = Some(minimal.into());
    let incomplete = wire.decode_and_build_unchecked()?;
    let error = tv.process(&tx, sealer.seal(tx.id(), &incomplete)?).await.unwrap_err();
    assert_eq!(error.code(), tonic::Code::InvalidArgument);
    assert_eq!(error.message(), "Invalid transaction: transaction could not be re-executed");
    assert_eq!(error.details(), b"");
    Ok(())
}

/// The processor can unseal a client payload only with matching associated data.
#[tokio::test]
async fn response_key_seals_for_the_private_processor() {
    use miden_protocol::crypto::dsa::eddsa_25519_sha512::PublicKey as EncryptionPublicKey;
    use miden_protocol::crypto::ies::SealingKey;

    let tv = TestValidator::new().await;
    let response = tv.call_get_transaction_encryption_key().await;

    let public_key = EncryptionPublicKey::read_from_bytes(&response.public_key)
        .expect("response public key should deserialize");
    let sealing_key = SealingKey::X25519XChaCha20Poly1305(public_key);

    let mut rng = rand::rng();
    let plaintext = b"transaction inputs";
    let associated_data = b"scheme|key_id|chain|tx";
    let sealed = sealing_key
        .seal_bytes_with_associated_data(&mut rng, plaintext, associated_data)
        .unwrap();

    let sealed = sealed.to_bytes();
    let opened = test_decrypter()
        .decrypt_transaction_inputs(&sealed, associated_data)
        .await
        .unwrap();
    assert_eq!(opened.as_slice(), plaintext);

    assert!(
        test_decrypter()
            .decrypt_transaction_inputs(&sealed, b"other associated data")
            .await
            .is_err(),
        "decryption must fail under mismatched associated data",
    );
}

/// The encryption key stays available while a backup subscription is open.
#[tokio::test]
async fn encryption_key_available_during_backup() {
    let mut tv = TestValidator::new().await;
    tv.apply_empty_block().await;

    let stream = tv.call_block_subscription(1).await;

    // `call_get_transaction_encryption_key` panics on rejection, so completing proves availability
    // during the backup.
    let response = tv.call_get_transaction_encryption_key().await;
    assert_ne!(response.public_key, [] as [u8; 0]);

    drop(stream);
}

// SUBMIT PATH: TRANSACTION INPUT SEALING
// ================================================================================================

#[tokio::test]
async fn store_requires_signed_result() {
    let tv = TestValidator::new().await;
    let status = tv
        .store(validator::StoreValidatedPrivateRecordRequest {
            transaction: Some((&dummy_proven_tx(2)).into()),
            result: None,
        })
        .await
        .unwrap_err();
    assert_eq!(status.code(), tonic::Code::InvalidArgument);
    assert_eq!(tv.validated_transaction_count().await, 0);
}

#[tokio::test]
async fn endorsement_requires_trusted_processor() {
    let tv = TestValidator::new().await;
    let mut key = api::GetTransactionEncryptionKey::full(
        &tv.processor,
        tonic::Request::new(wire::GetTransactionEncryptionKeyRequest {}),
    )
    .await
    .unwrap()
    .key
    .unwrap();
    key.key_id[0] ^= 1;
    for key in [key, tv.call_get_transaction_encryption_key().await] {
        let status = miden_validator_v1_validator_service::EndorseTransactionEncryptionKey::full(
            &tv.server,
            tonic::Request::new(validator::EndorseTransactionEncryptionKeyRequest {
                key: Some(key),
            }),
        )
        .await
        .unwrap_err();
        assert_eq!(status.code(), tonic::Code::InvalidArgument);
    }
}

/// Plaintext transaction inputs must be impossible to submit. This is the central guarantee of the
/// whole change.
#[tokio::test]
async fn submit_rejects_plaintext_inputs() {
    let tv = TestValidator::new().await;
    let tx = dummy_proven_tx_at(3, tv.chain_tip.commitment());
    let sealed = proto::submission::SealedTransactionInputs {
        key_id: tv.encryption_key_info.key_id.clone(),
        ciphertext: b"not a sealed message, just bytes".to_vec(),
    };

    let status = tv.submit(&tx, sealed).await.unwrap_err();

    assert_eq!(status.code(), tonic::Code::InvalidArgument);
    assert!(status.message().contains("unseal"), "got: {}", status.message());
    tv.assert_transaction_absent(tx.id(), 0).await;
}

/// A key id that does not match the processor's earns a distinct, actionable status so a client
/// knows to re-fetch rather than retry the same blob, without disclosing the processor's own key
/// id.
#[tokio::test]
async fn submit_rejects_unknown_key_id() {
    let tv = TestValidator::new().await;
    let tx = dummy_proven_tx(4);
    let mut sealed = tv.seal(tx.id(), b"transaction inputs");
    sealed.key_id = vec![0xAA, 0xBB, 0xCC, 0xDD];

    let status = tv.submit(&tx, sealed).await.unwrap_err();

    assert_eq!(status.code(), tonic::Code::FailedPrecondition);
    assert!(
        status.message().contains("GetTransactionEncryptionKey"),
        "the rejection must tell the client to re-fetch the key, got: {}",
        status.message(),
    );
    // This status reaches the client verbatim through the RPC.
    let own_key_id = hex::encode(&tv.encryption_key_info.key_id);
    assert!(
        !status.message().contains(&own_key_id),
        "the rejection must not echo the processor's key id",
    );
    tv.assert_transaction_absent(tx.id(), 0).await;
}

/// The processor enforces the associated data, so a ciphertext captured from one transaction cannot
/// be replayed onto another. Which fields the transcript covers is pinned separately by the golden
/// vector in `miden_node_proto::domain::encryption`.
#[tokio::test]
async fn submit_rejects_inputs_sealed_for_a_different_transaction() {
    let tv = TestValidator::new().await;
    let tx_a = dummy_proven_tx_at(6, tv.chain_tip.commitment());
    let tx_b = dummy_proven_tx_at(7, tv.chain_tip.commitment());
    assert_ne!(tx_a.id(), tx_b.id());

    let sealed_for_a = tv.seal(tx_a.id(), b"transaction inputs");

    let status = tv.submit(&tx_b, sealed_for_a).await.unwrap_err();

    assert_eq!(status.code(), tonic::Code::InvalidArgument);
    assert!(status.message().contains("unseal"), "got: {}", status.message());
    tv.assert_transaction_absent(tx_b.id(), 0).await;
}

/// Correctly sealed inputs get past the unseal and fail later, at deserialization. Without this the
/// tests above would all still pass if the unseal simply always failed.
#[tokio::test]
async fn correctly_sealed_inputs_reach_the_deserialization_stage() {
    let tv = TestValidator::new().await;
    let tx = dummy_proven_tx_at(10, tv.chain_tip.commitment());
    let sealed = tv.seal(tx.id(), b"not really transaction inputs");

    let status = tv.submit(&tx, sealed).await.unwrap_err();

    assert_eq!(status.code(), tonic::Code::InvalidArgument);
    assert_eq!(status.message(), "Invalid transaction inputs");
    tv.assert_transaction_absent(tx.id(), 0).await;
}

/// Native transaction inputs from protocol 0.18 cannot cross the coordinated protobuf cutover.
#[tokio::test]
async fn legacy_native_transaction_inputs_are_rejected_without_persistence() {
    let tv = TestValidator::new().await;
    let tx = dummy_proven_tx_at(10, tv.chain_tip.commitment());
    let bytes = include_bytes!("tests/transaction-inputs-v0.18.bin");
    let envelope = tv.seal(tx.id(), bytes);
    let status = tv.submit(&tx, envelope).await.unwrap_err();
    assert_eq!(status.code(), tonic::Code::InvalidArgument);
    assert!(status.message().contains("Invalid transaction inputs"));
    tv.assert_transaction_absent(tx.id(), 0).await;
}

#[tokio::test]
async fn single_signature_backup_reopens_and_streams_with_multiple_validators() {
    use tokio_stream::StreamExt;

    let key = random_secret_key();
    let other_key = random_secret_key();
    let config = test_protocol_config();
    let genesis = GenesisState::new(
        vec![],
        test_fee_params(),
        0,
        ValidatorConfig::new(vec![key.public_key(), other_key.public_key()], 2).unwrap(),
        config.clone(),
    )
    .into_block()
    .unwrap();
    let parent = genesis.inner().header().clone();
    let dir = tempfile::tempdir().unwrap();
    let db = setup(dir.path().join("validator.sqlite3")).await.unwrap();
    db.insert_legacy_signed_block(genesis.inner().clone(), config.clone(), Vec::new())
        .await
        .unwrap();
    let service = ValidatorService::new(
        ValidatorSigner::new_local(key.clone()),
        db,
        test_policy(),
        Arc::default(),
        InitialMetrics::default(),
    )
    .await
    .unwrap();
    let chain = PartialBlockchain::default();
    let proposed = empty_block(&parent, &chain);
    let (header, _) = proposed.into_header_and_body().unwrap();
    let request = SignBlockRequest {
        tx_batches: OrderedBatches::new(vec![]),
        block_header: header.clone(),
        block_inputs: BlockInputs::new(
            parent,
            chain,
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new(),
            PartialCodeTree::default(),
        ),
        protocol_config: Some(config),
    };
    miden_validator_v1_validator_service::SignBlock::full(
        &service,
        tonic::Request::new(request.into()),
    )
    .await
    .unwrap();
    drop(service);
    let db = crate::db::load(dir.path().join("validator.sqlite3")).await.unwrap();
    let backed_up = db.load_block(1.into()).await.unwrap().unwrap();
    assert_eq!(backed_up.signatures().len(), 1);
    assert_eq!(backed_up.header().validator_config().keys().len(), 2);
    let service = ValidatorService::new(
        ValidatorSigner::new_local(key),
        db,
        test_policy(),
        Arc::default(),
        InitialMetrics::default(),
    )
    .await
    .unwrap();
    let mut stream = miden_validator_v1_validator_service::BlockSubscription::full(
        &service,
        tonic::Request::new(proto::miden::validator::v1::BlockSubscriptionRequest {
            block_from: 1,
        }),
    )
    .await
    .unwrap();
    let item = stream.next().await.unwrap().unwrap();
    let streamed: SignedBlock = item.block.unwrap().decode_and_build_unchecked().unwrap();
    let proving_inputs: miden_node_proto::BlockProofRequest =
        item.proving_inputs.unwrap().decode_and_build_unchecked().unwrap();
    proving_inputs.validate_against(&streamed).unwrap();
    assert_eq!(streamed, backed_up);
    assert_eq!(streamed.header(), &header);
    assert!(stream.next().await.is_none());
}

#[tokio::test]
async fn restored_validator_config_is_confirmed_by_a_child_and_survives_restart() {
    let mut tv = TestValidator::new().await;
    let active = tv.chain_tip.validator_config().clone();
    let signer = tv.server.signer.public_key();
    let next = ValidatorConfig::new(vec![signer, random_secret_key().public_key()], 2).unwrap();
    let proposed = tv.propose_empty_block().with_next_validator_config(next.clone());
    assert_eq!(
        tv.call_sign_block(&proposed).await.unwrap_err().code(),
        tonic::Code::InvalidArgument
    );

    tv.register_pending_quorum(next.quorum()).await;
    tv.apply_empty_block().await;
    let transition = tv.propose_empty_block().with_next_validator_config(next.clone());
    let (header, _) = transition.clone().into_header_and_body().unwrap();
    tv.server
        .db
        .insert_legacy_signed_block(
            crate::db::block_with_header(header.clone()),
            tv.protocol_config.clone(),
            vec![],
        )
        .await
        .unwrap();
    tv.chain.add_block(&tv.chain_tip, false);
    tv.chain_tip = header;
    drop(tv.server.db);
    tv.server.db = crate::db::load(tv.temp_dir.path().join("validator.sqlite3")).await.unwrap();

    let (chain, pending) = tv
        .server
        .db
        .read("configuration status", |tx| {
            Ok::<_, miden_node_db::DatabaseError>((
                tx.select_chain_state()?.unwrap(),
                tx.select_pending_validator_quorum()?,
            ))
        })
        .await
        .unwrap();
    assert_eq!(chain.tip.validator_config(), &active);
    assert_eq!(chain.pending.unwrap().validator_config(), &next);
    assert_eq!(pending, Some(next.quorum()));
    let child = tv.propose_empty_block();
    let mut keys = next.keys().to_vec();
    keys.push(random_secret_key().public_key());
    let unregistered =
        child.clone().with_next_validator_config(ValidatorConfig::new(keys, 3).unwrap());
    assert_eq!(
        tv.call_sign_block(&unregistered).await.unwrap_err().code(),
        tonic::Code::InvalidArgument
    );
    let pending = tv
        .server
        .db
        .read("pending configuration", |tx| tx.select_pending_validator_quorum())
        .await
        .unwrap();
    assert_eq!(pending, Some(next.quorum()));

    tv.apply_block(child).await;
    let (chain, pending) = tv
        .server
        .db
        .read("configuration status", |tx| {
            Ok::<_, miden_node_db::DatabaseError>((
                tx.select_chain_state()?.unwrap(),
                tx.select_pending_validator_quorum()?,
            ))
        })
        .await
        .unwrap();
    assert_eq!(chain.tip.validator_config(), &next);
    assert_eq!(pending, None);
}

#[tokio::test]
async fn replacing_a_transition_block_can_restore_the_previous_validator_config() {
    let mut tv = TestValidator::new().await;
    let active = tv.chain_tip.validator_config().clone();
    let next = ValidatorConfig::new(
        vec![tv.server.signer.public_key(), random_secret_key().public_key()],
        2,
    )
    .unwrap();
    let original = tv.propose_empty_block();
    let transition = original.clone().with_next_validator_config(next.clone());
    tv.register_pending_quorum(next.quorum()).await;
    let (header, _) = transition.clone().into_header_and_body().unwrap();
    tv.server
        .db
        .insert_legacy_signed_block(
            crate::db::block_with_header(header),
            tv.protocol_config.clone(),
            vec![],
        )
        .await
        .unwrap();
    tv.call_sign_block(&original).await.unwrap();

    let (chain, pending) = tv
        .server
        .db
        .read("configuration status", |tx| {
            Ok::<_, miden_node_db::DatabaseError>((
                tx.select_chain_state()?.unwrap(),
                tx.select_pending_validator_quorum()?,
            ))
        })
        .await
        .unwrap();
    assert_eq!(chain.tip.validator_config(), &active);
    assert_eq!(chain.pending.unwrap().validator_config(), &active);
    assert_eq!(pending, Some(next.quorum()));

    tv.server
        .db
        .write("cancel test quorum", |tx| tx.delete_pending_validator_quorum())
        .await
        .unwrap();
    assert_eq!(
        tv.call_sign_block(&transition).await.unwrap_err().code(),
        tonic::Code::InvalidArgument
    );
    tv.apply_block(original).await;
    tv.apply_empty_block().await;
    assert_eq!(tv.load_chain_tip().await.validator_config(), &active);
}

#[tokio::test]
async fn changing_validator_keys_is_rejected_even_with_a_registered_quorum() {
    let tv = TestValidator::new().await;
    let config = ValidatorConfig::new(
        vec![tv.server.signer.public_key(), random_secret_key().public_key()],
        2,
    )
    .unwrap();
    tv.register_pending_quorum(config.quorum()).await;
    let block = tv.propose_empty_block().with_next_validator_config(config);
    let error = tv.call_sign_block(&block).await.unwrap_err();
    assert_eq!(error.code(), tonic::Code::InvalidArgument);
    assert!(error.message().contains("changing the validator key set is unsupported"));
}

async fn admit_dummy_transaction(tv: &TestValidator, tx: &ProvenTransaction) -> tonic::Result<()> {
    let record = block_checks::private_record_for(tv, tx.id());
    let outcome = tv.server.db.insert_validated_transaction(record, tx.into()).await.unwrap();
    super::store_validated_private_record::admission_status(outcome)
}

#[tokio::test]
async fn submit_rejects_unknown_reference_block() {
    let tv = TestValidator::new().await;
    let mut tx: proto::transaction::ProvenTransaction = (&dummy_proven_tx(1)).into();
    tx.reference_block_num = Some(BlockNumber::from(1).into());
    let tx = tx.decode_and_build_unchecked().unwrap();
    let error = admit_dummy_transaction(&tv, &tx).await.unwrap_err();
    assert_eq!(error.code(), tonic::Code::Unavailable);
    assert!(error.message().contains("Unknown reference block"));
    tv.assert_transaction_absent(tx.id(), 0).await;
}

#[tokio::test]
async fn missing_historical_reference_is_permanent() {
    let mut tv = TestValidator::new().await;
    for _ in 0..3 {
        tv.apply_empty_block().await;
    }
    assert_eq!(
        tv.server
            .db
            .execute_raw_sql("DELETE FROM blocks WHERE block_num = 1")
            .await
            .unwrap(),
        1
    );
    let mut tx: proto::transaction::ProvenTransaction = (&dummy_proven_tx(5)).into();
    tx.reference_block_num = Some(BlockNumber::from(1).into());
    let tx = tx.decode_and_build_unchecked().unwrap();
    let error = admit_dummy_transaction(&tv, &tx).await.unwrap_err();
    assert_eq!(error.code(), tonic::Code::InvalidArgument);
    assert_eq!(error.message(), "Unknown reference block");
    tv.assert_transaction_absent(tx.id(), 0).await;
}

#[tokio::test]
async fn submit_rejects_reference_block_commitment_mismatch() {
    let tv = TestValidator::new().await;
    let tx = dummy_proven_tx(1);
    let error = admit_dummy_transaction(&tv, &tx).await.unwrap_err();
    assert_eq!(error.code(), tonic::Code::InvalidArgument);
    assert!(error.message().contains("Reference block commitment mismatch"));
    tv.assert_transaction_absent(tx.id(), 0).await;
}

#[rstest::rstest]
#[case(2)]
#[case(3)]
#[tokio::test]
async fn submit_rejects_expiration_at_or_before_confirmed_tip(#[case] tip: u32) {
    let mut tv = TestValidator::new().await;
    let tx = dummy_proven_tx_at(1, tv.chain_tip.commitment());
    assert_eq!(tx.expiration_block_num(), BlockNumber::from(2));
    // Signing a child confirms its parent.
    for _ in 0..=tip {
        tv.apply_empty_block().await;
    }
    let error = admit_dummy_transaction(&tv, &tx).await.unwrap_err();
    assert_eq!(error.code(), tonic::Code::InvalidArgument);
    assert!(error.message().contains("expired"));
    tv.assert_transaction_absent(tx.id(), 0).await;
}

mod proven_fixture_tests {
    use super::*;

    /// A failed proof must not store the authenticated transaction inputs.
    #[tokio::test]
    async fn failed_proof_verification_does_not_store_inputs() {
        let tv = TestValidator::new().await;
        let fixture = proven_transaction_fixture().await;
        tv.seed_reference_header(&fixture.inputs).await;
        let tx = replace_transaction_proof(
            &fixture.transaction,
            miden_protocol::testing::dummy_execution_proof(),
        );
        let sealed = tv.seal(tx.id(), &miden_node_persistence::encode(&fixture.inputs));

        let status = tv.submit(&tx, sealed).await.unwrap_err();

        assert_eq!(status.code(), tonic::Code::InvalidArgument);
        assert!(status.message().contains("proof verification"), "got: {}", status.message());
        tv.assert_transaction_absent(tx.id(), 0).await;
    }

    /// An invalid deferred proof must not store the authenticated transaction inputs.
    #[tokio::test]
    async fn invalid_deferred_proof_does_not_store_inputs() {
        let tv = TestValidator::new().await;
        let fixture = proven_transaction_fixture().await;
        tv.seed_reference_header(&fixture.inputs).await;
        let transaction = replace_transaction_proof(
            &fixture.transaction,
            miden_protocol::testing::dummy_deferred_execution_proof(),
        );
        let sealed = tv.seal(transaction.id(), &miden_node_persistence::encode(&fixture.inputs));

        let status = tv.submit(&transaction, sealed).await.unwrap_err();

        assert_eq!(status.code(), tonic::Code::InvalidArgument);
        assert!(status.message().contains("proof verification"));
        tv.assert_transaction_absent(transaction.id(), 0).await;
    }

    /// A transaction that cannot be re-executed must not create a sealed record.
    #[tokio::test]
    async fn failed_reexecution_does_not_store_inputs() {
        let tv = TestValidator::new().await;
        let fixture = proven_transaction_fixture().await;
        tv.seed_reference_header(&fixture.inputs).await;
        let tx = &fixture.transaction;
        let sealed =
            tv.seal(tx.id(), &miden_node_persistence::encode(&fixture.execution_failure_inputs));

        let status = tv.submit(tx, sealed).await.unwrap_err();

        assert_eq!(status.code(), tonic::Code::InvalidArgument);
        assert_eq!(status.message(), "Invalid transaction: transaction could not be re-executed");
        tv.assert_transaction_absent(tx.id(), 0).await;
    }

    /// A successful re-execution with a different header must not create a sealed record.
    #[tokio::test]
    async fn header_mismatch_does_not_store_inputs() {
        let tv = TestValidator::new().await;
        let fixture = proven_transaction_fixture().await;
        tv.seed_reference_header(&fixture.inputs).await;
        let tx = &fixture.transaction;
        let sealed = tv.seal(tx.id(), &miden_node_persistence::encode(&fixture.mismatch_inputs));

        let status = tv.submit(tx, sealed).await.unwrap_err();

        assert_eq!(status.code(), tonic::Code::InvalidArgument);
        assert!(status.message().contains("did not match"), "got: {}", status.message());
        tv.assert_transaction_absent(tx.id(), 0).await;
    }

    #[tokio::test]
    async fn signed_result_is_authenticated_before_deduplication() {
        let mut tv = TestValidator::new().await;
        let fixture = proven_transaction_fixture().await;
        tv.seed_reference_header(&fixture.inputs).await;
        let tx = &fixture.transaction;
        let request = tv
            .process(tx, tv.seal(tx.id(), &miden_node_persistence::encode(&fixture.inputs)))
            .await
            .unwrap();
        tv.store(request.clone()).await.unwrap();

        let mut changed = request.clone();
        changed.result.as_mut().unwrap().signature =
            Some(processor_key().sign(Word::empty()).into());
        assert_eq!(tv.store(changed).await.unwrap_err().code(), tonic::Code::InvalidArgument);
        let mut changed = request.clone();
        changed.transaction.as_mut().unwrap().reference_block_num =
            Some(tx.ref_block_num().child().into());
        assert_eq!(tv.store(changed).await.unwrap_err().code(), tonic::Code::InvalidArgument);
        tv.server.private_records.processors = vec![SigningKey::new().public_key()];
        assert_eq!(
            tv.store(request.clone()).await.unwrap_err().code(),
            tonic::Code::InvalidArgument
        );
        tv.server.private_records = test_policy();
        let original = tv.server.db.load_private_record(tx.id()).await.unwrap().unwrap();
        let alternate = miden_node_private_record::test_operator_with_other_shares();
        let expected = alternate.sealing_bundle().output_commitment();
        let received = tv.server.private_records.sealer.output_commitment();
        tv.server.private_records = crate::PrivateRecordPolicy::new(
            vec![processor_key().public_key()],
            alternate.sealing_bundle(),
        );
        let error = tv.store(request.clone()).await.unwrap_err();
        assert_eq!(error.code(), tonic::Code::InvalidArgument);
        assert_eq!(
            error.message(),
            format!(
                "Invalid private processor result: expected DKG output commitment {expected}, received {received}"
            )
        );
        assert_eq!(tv.server.db.load_private_record(tx.id()).await.unwrap().unwrap(), original);
        tv.server.private_records = test_policy();
        let mut malformed = request.clone();
        malformed.result.as_mut().unwrap().dkg_output_commitment.clear();
        assert_eq!(tv.store(malformed).await.unwrap_err().code(), tonic::Code::InvalidArgument);
        let mut tampered = request.clone();
        tampered.result.as_mut().unwrap().dkg_output_commitment[0] ^= 1;
        assert_eq!(tv.store(tampered).await.unwrap_err().code(), tonic::Code::InvalidArgument);
        tv.server.private_record_chain_id = crate::PrivateRecordChainId::new([0; 32]);
        assert_eq!(tv.store(request).await.unwrap_err().code(), tonic::Code::InvalidArgument);
        assert_eq!(tv.validated_transaction_count().await, 1);
    }

    #[tokio::test]
    async fn validators_recover_the_same_processor_record() {
        let keys = [SigningKey::new(), SigningKey::new()];
        let config =
            ValidatorConfig::new(keys.iter().map(SigningKey::public_key).collect(), 2).unwrap();
        let [a, b] = keys;
        let first = TestValidator::with_validators(a, config.clone()).await;
        let second = TestValidator::with_validators(b, config).await;
        let fixture = proven_transaction_fixture().await;
        first.seed_reference_header(&fixture.inputs).await;
        second.seed_reference_header(&fixture.inputs).await;
        let tx = &fixture.transaction;
        let signed = first
            .process(tx, first.seal(tx.id(), &miden_node_persistence::encode(&fixture.inputs)))
            .await
            .unwrap();
        // The two nodes initially reach disjoint validators. Both attempts must still be
        // recoverable once connectivity returns, including a retry in the opposite order.
        let retry = second
            .process(tx, second.seal(tx.id(), &miden_node_persistence::encode(&fixture.inputs)))
            .await
            .unwrap();
        let a = &signed.result.as_ref().unwrap().record;
        let b = &retry.result.as_ref().unwrap().record;
        assert_ne!(a, b);
        first.store(signed.clone()).await.unwrap();
        second.store(retry.clone()).await.unwrap();
        first.store(retry.clone()).await.unwrap();
        second.store(signed.clone()).await.unwrap();
        for validator in [&first, &second] {
            use crate::db::PrivateRecordSelection;
            let db = &validator.server.db;
            let PrivateRecordSelection::Ambiguous(hashes) =
                db.select_private_record(tx.id(), None, None).await.unwrap()
            else {
                panic!("expected both ciphertexts");
            };
            assert_eq!(hashes.len(), 2);
            for bytes in [a, b] {
                let digest = miden_protocol::Hasher::hash(bytes);
                assert!(hashes.contains(&digest));
                let PrivateRecordSelection::Found { hash, record } =
                    db.select_private_record(tx.id(), Some(digest), None).await.unwrap()
                else {
                    panic!("missing variant");
                };
                assert_eq!(hash, digest);
                assert_eq!(&miden_node_persistence::encode(record.as_ref()), bytes);
                assert_eq!(open_transaction_effects(&record).transaction_id(), tx.id());
            }
            assert_eq!(
                db.load_validated_transactions(vec![tx.id()]).await.unwrap()[&tx.id()].len(),
                1
            );
            assert_eq!(validator.validated_transaction_count().await, 1);
        }
        assert_retry_integrity(&first, tx.id(), &signed).await;
        first.store(retry.clone()).await.unwrap();
        assert_eq!(first.validated_transaction_count().await, 1);
        assert_retry_integrity(&second, tx.id(), &retry).await;
        second.store(signed).await.unwrap();
        assert_eq!(second.validated_transaction_count().await, 1);
    }

    async fn assert_retry_integrity(
        validator: &TestValidator,
        id: TransactionId,
        request: &validator::StoreValidatedPrivateRecordRequest,
    ) {
        assert!(validator.transaction_exists(id).await);
        let hash = miden_protocol::Hasher::hash(&request.result.as_ref().unwrap().record);
        let conn =
            miden_node_db::Connection::open(validator.temp_dir.path().join("validator.sqlite3"))
                .unwrap();
        // Disable foreign keys only on the connection injecting the dangling metadata.
        conn.execute_batch("PRAGMA foreign_keys = OFF").unwrap();
        for sql in [
            "UPDATE validated_transactions SET cipher_nonce = zeroblob(24) WHERE record_hash = ?1",
            "DELETE FROM validated_transactions WHERE record_hash = ?1",
        ] {
            assert_eq!(conn.execute(sql, [hash.as_bytes().to_vec()]).unwrap(), 1);
            let remaining = validator.validated_transaction_count().await;
            let error = validator.store(request.clone()).await.unwrap_err();
            assert_eq!(error.code(), tonic::Code::DataLoss);
            assert_eq!(error.message(), "The validator could not read stored transaction data");
            assert_eq!(validator.validated_transaction_count().await, remaining);
            assert_eq!(validator.call_status().await.validated_transactions_count, 1);
        }
    }

    #[tokio::test]
    async fn signed_retry_reuses_one_intact_record() {
        let mut tv = TestValidator::new().await;
        tv.server.tx_validation_semaphore = Arc::new(tokio::sync::Semaphore::new(2));
        let fixture = proven_transaction_fixture().await;
        tv.seed_reference_header(&fixture.inputs).await;
        let tx = &fixture.transaction;
        let request = tv
            .process(tx, tv.seal(tx.id(), &miden_node_persistence::encode(&fixture.inputs)))
            .await
            .unwrap();
        let permits = &tv.server.tx_validation_semaphore;
        let held = permits
            .acquire_many(permits.available_permits().try_into().unwrap())
            .await
            .unwrap();
        // Even malformed requests must wait for admission before domain decoding.
        let busy = tv
            .store(validator::StoreValidatedPrivateRecordRequest::default())
            .await
            .unwrap_err();
        assert_eq!(busy.code(), tonic::Code::ResourceExhausted);
        assert_eq!(busy.message(), "Private record admission at capacity");
        drop(held);
        let (first, second) = tokio::join!(tv.store(request.clone()), tv.store(request.clone()));
        first.unwrap();
        second.unwrap();
        // Exhaust the SQLite AUTOINCREMENT sequence to return SQLITE_FULL on a fresh insert.
        tv.server.db.execute_raw_sql("UPDATE sqlite_sequence SET seq = 9223372036854775807 WHERE name = 'validated_transactions'").await.unwrap();
        let fresh = tv
            .process(tx, tv.seal(tx.id(), &miden_node_persistence::encode(&fixture.inputs)))
            .await
            .unwrap();
        let full = tv.store(fresh).await.unwrap_err();
        assert_eq!(full.code(), tonic::Code::ResourceExhausted);
        assert_eq!(full.message(), "Private record storage is full");
        tv.store(request.clone()).await.unwrap();
        let crate::db::PrivateRecordSelection::Found { hash, record } =
            tv.server.db.select_private_record(tx.id(), None, None).await.unwrap()
        else {
            panic!("expected a single stored record");
        };
        let expected = &request.result.as_ref().unwrap().record;
        assert_eq!(hash, miden_protocol::Hasher::hash(expected));
        assert_eq!(&miden_node_persistence::encode(record.as_ref()), expected);
        assert_eq!(tv.validated_transaction_count().await, 1);
        assert_eq!(tv.call_status().await.validated_transactions_count, 1);
        assert_retry_integrity(&tv, tx.id(), &request).await;
        assert_eq!(tv.validated_transaction_count().await, 0);
    }

    #[tokio::test]
    async fn replays_preserve_the_first_ciphertext_and_count_one_transaction() {
        let tv = TestValidator::new().await;
        let fixture = proven_transaction_fixture().await;
        tv.seed_reference_header(&fixture.inputs).await;
        let tx = &fixture.transaction;
        let first = tv.seal(tx.id(), &miden_node_persistence::encode(&fixture.inputs));
        let second = tv.seal(tx.id(), &miden_node_persistence::encode(&fixture.inputs));
        assert_ne!(first.ciphertext, second.ciphertext);

        tv.submit(tx, first.clone()).await.unwrap();
        let transaction_id = tx.id();
        let first_record = tv.server.db.load_private_record(transaction_id).await.unwrap().unwrap();
        tv.submit(tx, second).await.unwrap();

        assert!(tv.transaction_exists(tx.id()).await);
        let stored_record =
            tv.server.db.load_private_record(transaction_id).await.unwrap().unwrap();
        assert_eq!(stored_record, first_record);
        assert_eq!(tv.validated_transaction_count().await, 1);
        assert_eq!(tv.call_status().await.validated_transactions_count, 1);
    }

    #[tokio::test]
    async fn failed_batch_item_does_not_store_inputs() {
        let tv = TestValidator::new().await;
        let fixture = proven_transaction_fixture().await;
        tv.seed_reference_header(&fixture.inputs).await;
        let valid_tx = &fixture.transaction;
        let rejected_tx = dummy_proven_tx(12);

        tv.submit(
            valid_tx,
            tv.seal(valid_tx.id(), &miden_node_persistence::encode(&fixture.inputs)),
        )
        .await
        .unwrap();
        let status = tv
            .submit(
                &rejected_tx,
                tv.seal(rejected_tx.id(), &miden_node_persistence::encode(&fixture.inputs)),
            )
            .await
            .unwrap_err();

        assert_eq!(status.code(), tonic::Code::InvalidArgument);
        tv.assert_transaction_absent(rejected_tx.id(), 1).await;
        assert!(tv.transaction_exists(valid_tx.id()).await);
    }

    #[tokio::test]
    async fn pending_expiration_does_not_reject_a_transaction_and_retry_survives_expiration() {
        let fixture = proven_transaction_fixture().await;
        let tv = TestValidator::new().await;
        tv.seed_reference_header(&fixture.inputs).await;
        let tx = &fixture.transaction;
        let expiration = tx.expiration_block_num();
        // The pending child has reached expiration, but the confirmed tip is still the reference
        // block.
        tv.server
            .db
            .upsert_block_header_with_protocol_config(
                BlockHeader::mock(expiration.as_u32(), None, None, &[]),
                Some(test_protocol_config()),
            )
            .await
            .unwrap();
        let sealed = tv.seal(tx.id(), &miden_node_persistence::encode(&fixture.inputs));
        let signed = tv.process(tx, sealed).await.unwrap();
        tv.store(signed.clone()).await.unwrap();
        let record = tv.server.db.load_private_record(tx.id()).await.unwrap().unwrap();

        // Further children advance the confirmed tip past expiration.
        tv.server
            .db
            .upsert_block_header_with_protocol_config(
                BlockHeader::mock(expiration.child().as_u32(), None, None, &[]),
                Some(test_protocol_config()),
            )
            .await
            .unwrap();
        tv.server
            .db
            .upsert_block_header_with_protocol_config(
                BlockHeader::mock(expiration.child().child().as_u32(), None, None, &[]),
                Some(test_protocol_config()),
            )
            .await
            .unwrap();
        let chain = tv
            .server
            .db
            .read("test chain state", |db| db.select_chain_state())
            .await
            .unwrap()
            .unwrap();
        assert!(chain.tip.block_num() > expiration);
        tv.store(signed).await.unwrap();
        let fresh = tv
            .process(tx, tv.seal(tx.id(), &miden_node_persistence::encode(&fixture.inputs)))
            .await
            .unwrap();
        let error = tv.store(fresh).await.unwrap_err();
        assert_eq!(error.code(), tonic::Code::InvalidArgument);
        assert_eq!(error.message(), "Transaction has expired");
        assert_eq!(tv.server.db.load_private_record(tx.id()).await.unwrap().unwrap(), record);
        assert_eq!(tv.validated_transaction_count().await, 1);
        assert_eq!(tv.call_status().await.validated_transactions_count, 1);
    }
}

mod deferred_fixture_tests {
    use super::*;

    #[tokio::test]
    async fn transaction_submission_succeeds_during_backup() {
        let fixture = deferred_transaction_fixture().await;
        let tv = TestValidator::new().await;
        tv.seed_reference_header(&fixture.inputs).await;
        let stream = tv.call_block_subscription(0).await;

        let tx = &fixture.transaction;
        tv.submit(tx, tv.seal(tx.id(), &miden_node_persistence::encode(&fixture.inputs)))
            .await
            .unwrap();
        assert!(tv.transaction_exists(tx.id()).await);
        assert_eq!(tv.call_status().await.status, "BACKUP");
        drop(stream);
    }

    #[tokio::test]
    async fn valid_deferred_proof_stores_a_record() {
        let tv = TestValidator::new().await;
        let fixture = deferred_transaction_fixture().await;
        tv.seed_reference_header(&fixture.inputs).await;
        let tx = &fixture.transaction;
        tv.submit(tx, tv.seal(tx.id(), &miden_node_persistence::encode(&fixture.inputs)))
            .await
            .unwrap();
        assert!(tv.transaction_exists(tx.id()).await);
        assert!(tv.server.db.load_private_record(tx.id()).await.unwrap().is_some());
        assert_eq!(tv.validated_transaction_count().await, 1);
    }

    /// The stored record must hold the effects of the submitted transaction, so that operators who
    /// combine enough decryption shares can see what the transaction did.
    #[tokio::test]
    async fn stored_record_holds_the_transaction_effects() {
        let tv = TestValidator::new().await;
        let fixture = deferred_transaction_fixture().await;
        tv.seed_reference_header(&fixture.inputs).await;
        let tx = &fixture.transaction;
        tv.submit(tx, tv.seal(tx.id(), &miden_node_persistence::encode(&fixture.inputs)))
            .await
            .unwrap();

        let record = tv.server.db.load_private_record(tx.id()).await.unwrap().unwrap();
        assert_eq!(record.context().format_version(), PrivateRecordFormatVersion::V1);

        let record: StoredPrivateRecord =
            miden_node_persistence::decode(&miden_node_persistence::encode(&record)).unwrap();
        let effects = open_transaction_effects(&record);

        assert_eq!(effects.transaction_id(), tx.id());
        assert_eq!(
            effects.initial_state_commitment(),
            tx.account_update().initial_state_commitment()
        );
        assert_eq!(effects.final_state_commitment(), tx.account_update().final_state_commitment());
        assert_eq!(effects.output_notes().commitment(), tx.output_notes().commitment());
        // The transaction header omits both of these, so re-execution alone does not establish
        // them.
        assert_eq!(effects.ref_block_number(), tx.ref_block_num());
        assert_eq!(effects.expiration_block_num(), tx.expiration_block_num());
    }

    #[tokio::test]
    async fn missing_deferred_witness_does_not_store_inputs() {
        let tv = TestValidator::new().await;
        let fixture = deferred_transaction_fixture().await;
        tv.seed_reference_header(&fixture.inputs).await;
        let tx = replace_transaction_proof(
            &fixture.transaction,
            proof_with_missing_deferred_witness(&fixture.transaction),
        );
        let status = tv
            .submit(&tx, tv.seal(tx.id(), &miden_node_persistence::encode(&fixture.inputs)))
            .await
            .unwrap_err();
        assert_eq!(status.code(), tonic::Code::InvalidArgument);
        assert!(status.message().contains("proof verification"), "got: {status}");
        tv.assert_transaction_absent(tx.id(), 0).await;
    }

    #[tokio::test]
    async fn recovery_allows_transaction_submission_and_releases_signing_on_shutdown() {
        let fixture = deferred_transaction_fixture().await;
        let tv = &mut TestValidator::new().await;
        let stalled = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stop = miden_node_utils::shutdown::CancellationToken::new();
        let tasks = tokio_util::task::TaskTracker::new();
        tv.server
            .configure_recovery(
                format!("http://{}", stalled.local_addr().unwrap()).parse().unwrap(),
                miden_node_utils::clap::GrpcOptions::default(),
                stop.clone(),
                tasks.clone(),
            )
            .unwrap();

        let child = tv.propose_empty_block();
        let (parent, _) = child.clone().into_header_and_body().unwrap();
        let mut chain = tv.chain.clone();
        chain.add_block(&tv.chain_tip, false);
        let future = empty_block_at(&parent, &chain, u32::MAX);
        let error = tv.call_sign_block(&future).await.unwrap_err();
        assert_eq!(error.code(), tonic::Code::InvalidArgument);
        assert_eq!(tv.call_status().await.status, "OK");
        let skipped = empty_block(&parent, &chain);
        assert_eq!(
            tv.call_sign_block(&skipped).await.unwrap_err().code(),
            tonic::Code::Unavailable
        );
        assert_eq!(tv.call_status().await.status, "RECOVERING");
        // An active session rejects even an undecodable proposal before spending time on its
        // proofs.
        let error = miden_validator_v1_validator_service::SignBlock::full(
            &tv.server,
            tonic::Request::new(proto::miden::validator::v1::SignBlockRequest::default()),
        )
        .await
        .unwrap_err();
        assert_eq!(error.code(), tonic::Code::Unavailable);
        tv.assert_backup_rejected(0).await;
        tv.seed_reference_header(&fixture.inputs).await;
        let tx = &fixture.transaction;
        tv.submit(tx, tv.seal(tx.id(), &miden_node_persistence::encode(&fixture.inputs)))
            .await
            .unwrap();
        assert!(tv.transaction_exists(tx.id()).await);
        stop.cancel();
        tasks.close();
        tasks.wait().await;
        tv.server
            .db
            .upsert_block_header_with_protocol_config(
                tv.chain_tip.clone(),
                Some(tv.protocol_config.clone()),
            )
            .await
            .unwrap();
        tv.call_sign_block(&child).await.unwrap();
    }
}
