use miden_protocol::account::auth::AuthScheme;
use miden_protocol::asset::{Asset, FungibleAsset};
use miden_protocol::note::{Note, NoteType};
use miden_protocol::testing::account_id::{
    ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET,
    ACCOUNT_ID_REGULAR_PRIVATE_ACCOUNT_UPDATABLE_CODE,
    ACCOUNT_ID_REGULAR_PUBLIC_ACCOUNT_UPDATABLE_CODE,
    ACCOUNT_ID_SENDER,
};
use miden_protocol::transaction::{ExecutedTransaction, RawOutputNote, TransactionCodePatch};
use miden_testing::{Auth, MockChain, MockChainBuilder};

use super::*;

fn published_code(chain: &MockChain) -> Arc<CodeRegistry> {
    Arc::new(CodeRegistry::from_forest(chain.code_registry().mast().as_ref().clone(), 0).unwrap())
}

async fn captured_execution() -> (ExecutedTransaction, Arc<CodeRegistry>) {
    let mut builder = MockChainBuilder::new();
    let account = builder
        .add_existing_wallet(Auth::BasicAuth { auth_scheme: AuthScheme::Falcon512Eidos })
        .unwrap();
    let asset: Asset =
        FungibleAsset::new(ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET.try_into().unwrap(), 100)
            .unwrap()
            .into();
    let note = builder
        .add_p2id_note(
            ACCOUNT_ID_SENDER.try_into().unwrap(),
            account.id(),
            &[asset],
            NoteType::Private,
        )
        .unwrap();
    let chain = builder.build().unwrap();
    let executed = Box::pin(
        chain
            .build_transaction(account.id())
            .authenticated_input_note(note.clone())
            .build()
            .unwrap()
            .execute(),
    )
    .await
    .unwrap();
    (executed, published_code(&chain))
}

async fn replay(
    inputs: TransactionInputs,
    code: Arc<CodeRegistry>,
    pending: Option<Arc<MastForest>>,
) -> Result<ExecutedTransaction, TransactionExecutorError> {
    let args = replay_args(&inputs);
    let store = TransactionInputsDataStore::new(
        inputs.clone(),
        code,
        pending,
        TransactionCodePatch::default(),
    );
    Box::pin(TransactionExecutor::<_, UnreachableAuth>::new(&store).execute_transaction(
        inputs.account().id(),
        inputs.ref_block(),
        inputs.input_notes().clone(),
        args,
    ))
    .await
}

#[tokio::test]
async fn replay_uses_captured_signatures_without_an_authenticator() {
    let (executed, code) = captured_execution().await;
    assert_ne!(executed.tx_inputs().signatures(), []);
    let replayed = replay(executed.tx_inputs().clone(), code, None).await.unwrap();
    assert_eq!(replayed.id(), executed.id());
    assert_eq!(replayed.final_account(), executed.final_account());
    assert_eq!(replayed.expiration_block_num(), executed.expiration_block_num());
    assert_eq!(replayed.output_notes(), executed.output_notes());
}

#[tokio::test]
async fn replay_resolves_account_procedures_from_a_pending_block() {
    use miden_protocol::code::ProcedureRoot;

    let (executed, published) = captured_execution().await;
    let inputs = executed.tx_inputs();
    let auth = ProcedureRoot::from_raw(inputs.account().code().procedures()[0].as_word());
    let pending = published.resolve(&auth).unwrap();
    let empty = Arc::new(CodeRegistry::default());
    assert!(replay(inputs.clone(), Arc::clone(&empty), None).await.is_err());
    let replayed = replay(inputs.clone(), empty, Some(pending)).await.unwrap();
    assert_eq!(replayed.id(), executed.id());
}

#[tokio::test]
async fn replay_rejects_missing_signatures() {
    let (executed, code) = captured_execution().await;
    let inputs = executed.tx_inputs();
    let unsigned = TransactionInputs::builder()
        .account(inputs.account().clone())
        .block_header(inputs.block_header().clone())
        .protocol_config(inputs.protocol_config().clone())
        .blockchain(inputs.blockchain().clone())
        .input_notes(inputs.input_notes().clone())
        .tx_args(inputs.tx_args().clone())
        .build()
        .unwrap();
    assert!(replay(unsigned, code, None).await.is_err());
}

#[tokio::test]
async fn replay_store_serves_captured_code_witnesses() {
    use miden_protocol::Word;
    use miden_protocol::block::code_tree::CodeTreeRoot;
    use miden_protocol::code::ProcedureRoot;
    use miden_tx::DataStore;

    let mut builder = MockChainBuilder::new();
    let account = builder.add_existing_wallet(Auth::basic_ecdsa()).unwrap();
    let chain = builder.build().unwrap();
    let mut inputs = chain.get_transaction_inputs(&account, &[], &[]).unwrap();
    let tree = chain.code_tree();
    let procedure = tree.procedure_roots().next().unwrap();
    let absent = ProcedureRoot::from_raw(Word::from([1, 2, 3, 4u32]));
    let witnesses = vec![tree.open(&procedure), tree.open(&absent)];
    inputs.add_code_witnesses(witnesses.clone()).unwrap();
    let store = TransactionInputsDataStore::new(
        inputs,
        published_code(&chain),
        None,
        TransactionCodePatch::default(),
    );
    assert_eq!(
        store.get_code_witnesses(tree.root(), vec![procedure, absent]).await.unwrap(),
        witnesses
    );
    assert!(
        store
            .get_code_witnesses(CodeTreeRoot::from_raw(Word::empty()), vec![procedure])
            .await
            .is_err()
    );
}

#[tokio::test]
async fn replay_store_reports_missing_data_and_wrong_roots() {
    use std::collections::BTreeSet;

    use miden_protocol::Word;
    use miden_protocol::code::ProcedureRoot;
    use miden_tx::DataStore;
    let (executed, code) = captured_execution().await;
    let inputs = executed.tx_inputs();
    let store = TransactionInputsDataStore::new(
        inputs.clone(),
        code,
        None,
        TransactionCodePatch::default(),
    );
    assert!(
        store
            .get_mast_forest(ProcedureRoot::from_raw(Word::empty()))
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .get_vault_asset_witnesses(inputs.account().id(), Word::empty(), BTreeSet::new(),)
            .await
            .is_err()
    );
    assert!(
        store
            .get_foreign_account_inputs(ACCOUNT_ID_SENDER.try_into().unwrap(), inputs.ref_block(),)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn replay_store_serves_foreign_state_code_and_witnesses() {
    use std::collections::BTreeSet;

    use miden_protocol::Word;
    use miden_protocol::account::AccountStorage;
    use miden_protocol::transaction::AccountInputs;
    use miden_tx::DataStore;
    let mut builder = MockChainBuilder::new();
    let auth = Auth::BasicAuth { auth_scheme: AuthScheme::Falcon512Eidos };
    let native = builder.add_existing_wallet(auth.clone()).unwrap();
    let asset: Asset =
        FungibleAsset::new(ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET.try_into().unwrap(), 100)
            .unwrap()
            .into();
    let map = AccountStorage::mock_map();
    let (key, value) = map.entries().next().map(|(key, value)| (*key, *value)).unwrap();
    let foreign = builder
        .add_existing_mock_account_with_storage_and_assets(
            auth,
            [AccountStorage::mock_map_slot()],
            [asset],
        )
        .unwrap();
    let chain = builder.build().unwrap();
    let mut inputs = chain.get_transaction_inputs(&native, &[], &[]).unwrap();
    let (account, witness) = chain.get_foreign_account_inputs(foreign.id()).unwrap();
    inputs
        .add_foreign_account(AccountInputs::new((&account).into(), witness))
        .unwrap();
    inputs
        .add_asset_witnesses(foreign.id(), [account.vault().open(asset.id())])
        .unwrap();
    inputs.add_storage_map_witnesses(foreign.id(), [map.open(&key)]).unwrap();
    let reference = inputs.ref_block();
    let store = TransactionInputsDataStore::new(
        inputs,
        published_code(&chain),
        None,
        TransactionCodePatch::default(),
    );
    assert_eq!(
        store
            .get_foreign_account_inputs(foreign.id(), reference)
            .await
            .unwrap()
            .account()
            .to_commitment(),
        foreign.to_commitment()
    );
    assert!(store.get_foreign_account_inputs(foreign.id(), reference.child()).await.is_err());
    for root in foreign.code().procedure_roots() {
        assert!(
            store
                .get_mast_forest(miden_protocol::code::ProcedureRoot::from_raw(root))
                .await
                .unwrap()
                .is_some()
        );
    }
    let assets = store
        .get_vault_asset_witnesses(
            foreign.id(),
            foreign.vault().root(),
            BTreeSet::from([asset.id()]),
        )
        .await
        .unwrap();
    assert_eq!(assets[0].find(asset.id()), Some(asset));
    let storage = store.get_storage_map_witness(foreign.id(), map.root(), key).await.unwrap();
    assert_eq!(storage.get(key), Some(value));
    assert!(store.get_storage_map_witness(foreign.id(), Word::empty(), key).await.is_err());
}

async fn captured_foreign_execution() -> (
    miden_protocol::transaction::ProvableTransaction,
    Arc<CodeRegistry>,
    Note,
    RawOutputNote,
) {
    use miden_protocol::account::{AccountBuilder, AccountType};
    use miden_protocol::asset::AssetAmount;
    use miden_protocol::note::PartialNote;
    use miden_standards::account::access::Authority;
    use miden_standards::account::faucets::{FungibleFaucet, TokenName};
    use miden_standards::account::policies::{
        BurnPolicy,
        MintPolicy,
        ReceivePolicy,
        SendPolicy,
        TokenPolicyManager,
    };
    use miden_standards::note::P2idNote;
    use miden_standards::tx_script::SendNotesTransactionScript;
    use miden_testing::AccountState;

    let mut builder = MockChainBuilder::new();
    let faucet = builder
        .add_account_from_builder(
            Auth::IncrNonce,
            AccountBuilder::new([7; 32])
                .account_type(AccountType::Public)
                .with_component(
                    FungibleFaucet::builder()
                        .name(TokenName::new("SYM").unwrap())
                        .symbol("SYM".try_into().unwrap())
                        .decimals(8)
                        .max_supply(AssetAmount::new(1_000).unwrap())
                        .build()
                        .unwrap(),
                )
                .with_component(Authority::AuthControlled)
                .with_components(
                    TokenPolicyManager::builder()
                        .active_mint_policy(MintPolicy::allow_all())
                        .active_burn_policy(BurnPolicy::allow_all())
                        .active_send_policy(SendPolicy::empty_basic_blocklist())
                        .active_receive_policy(ReceivePolicy::empty_basic_blocklist())
                        .build(),
                ),
            AccountState::Exists,
        )
        .unwrap();
    let asset = FungibleAsset::new(faucet.id(), 100).unwrap();
    let native = builder
        .add_existing_wallet_with_assets(Auth::basic_ecdsa(), [asset.into()])
        .unwrap();
    let incoming = builder
        .add_p2id_note(
            ACCOUNT_ID_SENDER.try_into().unwrap(),
            native.id(),
            &[asset.into()],
            NoteType::Private,
        )
        .unwrap();
    let mut chain = builder.build().unwrap();
    chain.prove_next_block().unwrap();
    let note = Note::from(
        P2idNote::builder()
            .sender(native.id())
            .note_type(NoteType::Private)
            .target(ACCOUNT_ID_SENDER.try_into().unwrap())
            .serial_number(miden_protocol::Word::from([1_u32, 2, 3, 4]))
            .asset(asset)
            .build()
            .unwrap(),
    );
    let script = SendNotesTransactionScript::new(
        &native.code_interface(),
        &[PartialNote::from(note.clone())],
    )
    .unwrap();
    let outgoing = RawOutputNote::Full(note);
    let executed = Box::pin(
        chain
            .build_transaction(native.id())
            .authenticated_input_note(incoming.clone())
            .expected_output_note(outgoing.clone())
            .foreign_accounts([chain.get_foreign_account_inputs(faucet.id()).unwrap()])
            .send_notes_script(&script)
            .build()
            .unwrap()
            .execute_provable(),
    )
    .await
    .unwrap();
    (executed, published_code(&chain), incoming, outgoing)
}

#[tokio::test]
async fn replay_validates_captured_foreign_state_with_a_real_proof() {
    let (executed, code, ..) = captured_foreign_execution().await;
    let inputs = executed.executed_transaction().tx_inputs().clone();
    assert_eq!(inputs.foreign_accounts().len(), 1);
    let proven = miden_tx::LocalTransactionProver::default().prove(executed).unwrap();
    let validated = validate_transaction(proven.clone(), inputs, code, None).await.unwrap();
    let effects = validated.effects();
    assert_eq!(effects.transaction_id(), proven.id());
    assert_eq!(effects.logs_commitment(), proven.log_details().commitment());
    assert_eq!(effects.code_patch(), proven.code_patch());
}

#[tokio::test]
async fn replay_rejects_missing_foreign_account() {
    let (executed, code, ..) = captured_foreign_execution().await;
    let inputs = executed.executed_transaction().tx_inputs();
    let incomplete = TransactionInputs::builder()
        .account(inputs.account().clone())
        .block_header(inputs.block_header().clone())
        .protocol_config(inputs.protocol_config().clone())
        .blockchain(inputs.blockchain().clone())
        .input_notes(inputs.input_notes().clone())
        .tx_args(inputs.tx_args().clone())
        .signatures(inputs.signatures().to_vec())
        .build()
        .unwrap();
    assert!(replay(incomplete, code, None).await.is_err());
}

async fn expiration_fixture() -> &'static (ProvenTransaction, TransactionInputs, Arc<CodeRegistry>)
{
    static FIXTURE: tokio::sync::OnceCell<(
        ProvenTransaction,
        TransactionInputs,
        Arc<CodeRegistry>,
    )> = tokio::sync::OnceCell::const_new();
    FIXTURE
        .get_or_init(|| async {
            let mut builder = MockChainBuilder::new();
            let account = builder.add_existing_wallet(Auth::IncrNonce).unwrap();
            let chain = builder.build().unwrap();
            let executed = Box::pin(
                chain
                    .build_transaction(account.id())
                    .tx_script(expiration_script(5))
                    .build()
                    .unwrap()
                    .execute_provable(),
            )
            .await
            .unwrap();
            let inputs = executed.executed_transaction().tx_inputs().clone();
            let proven = miden_tx::LocalTransactionProver::default().prove(executed).unwrap();
            (proven, inputs, published_code(&chain))
        })
        .await
}

fn expiration_script(delta: u16) -> miden_protocol::transaction::TransactionScript {
    miden_standards::code_builder::CodeBuilder::default()
        .compile_tx_script(format!(
            "use miden::protocol::tx
             @transaction_script
             pub proc main
                 push.{delta}
                 exec.tx::update_expiration_block_delta
             end"
        ))
        .unwrap()
}

fn with_reference(
    tx: &ProvenTransaction,
    number: BlockNumber,
    commitment: Word,
) -> ProvenTransaction {
    ProvenTransaction::new(
        tx.account_update().clone(),
        tx.input_notes().iter().cloned(),
        tx.output_notes().iter().cloned(),
        number,
        commitment,
        tx.expiration_block_num(),
        tx.proof().clone(),
        tx.log_details().clone(),
        tx.code_patch().clone(),
    )
    .unwrap()
}

#[tokio::test]
async fn validation_span_records_only_the_transaction_id() {
    extern crate tracing as upstream_tracing;

    use std::sync::{Arc, OnceLock};

    use tracing_subscriber::layer::{Context, SubscriberExt};
    use tracing_subscriber::{Layer, Registry};
    use upstream_tracing::span::{Attributes, Id};

    struct Capture(Arc<OnceLock<String>>);

    impl Layer<Registry> for Capture {
        fn on_new_span(&self, attrs: &Attributes<'_>, _: &Id, _: Context<'_, Registry>) {
            if attrs.metadata().name() == "validate_transaction" {
                let fields = attrs.metadata().fields();
                assert_eq!(fields.len(), 1);
                assert!(fields.field("transaction.id").is_some());
                attrs.record(&mut |_: &upstream_tracing::field::Field,
                                   value: &dyn std::fmt::Debug| {
                    self.0.set(format!("{value:?}")).unwrap();
                });
            }
        }
    }

    let (tx, inputs, code) = expiration_fixture().await;
    let tx = with_reference(tx, tx.ref_block_num().child(), tx.ref_block_commitment());
    let expected = tx.id().to_string();
    let recorded = Arc::new(OnceLock::new());
    let subscriber = tracing_subscriber::registry().with(Capture(Arc::clone(&recorded)));
    let _guard = upstream_tracing::subscriber::set_default(subscriber);
    validate_transaction(tx, inputs.clone(), Arc::clone(code), None)
        .await
        .unwrap_err();
    assert_eq!(recorded.get(), Some(&expected));
}

#[tokio::test]
async fn validation_rejects_reference_block_number_mismatch() {
    let (tx, inputs, code) = expiration_fixture().await;
    let number = tx.ref_block_num().child();
    let tx = with_reference(tx, number, tx.ref_block_commitment());
    let error = validate_transaction(tx, inputs.clone(), Arc::clone(code), None)
        .await
        .unwrap_err();
    assert!(matches!(error, TransactionValidationError::ReferenceBlockNumberMismatch {
        proven, inputs: actual,
    } if proven == number && actual == inputs.block_header().block_num()));
}

#[tokio::test]
async fn validation_rejects_reference_block_commitment_mismatch() {
    let (tx, inputs, code) = expiration_fixture().await;
    let commitment = Word::empty();
    assert_ne!(commitment, tx.ref_block_commitment());
    let tx = with_reference(tx, tx.ref_block_num(), commitment);
    let error = validate_transaction(tx, inputs.clone(), Arc::clone(code), None)
        .await
        .unwrap_err();
    assert!(matches!(error, TransactionValidationError::ReferenceBlockCommitmentMismatch {
        proven, inputs: actual,
    } if proven == commitment && actual == inputs.block_header().commitment()));
}

#[tokio::test]
async fn validation_rejects_replayed_expiration_mismatch() {
    let (tx, inputs, code) = expiration_fixture().await;
    validate_transaction(tx.clone(), inputs.clone(), Arc::clone(code), None)
        .await
        .unwrap();
    let mut inputs = inputs.clone();
    inputs.set_tx_args(inputs.tx_args().clone().with_tx_script(expiration_script(6)));
    let executed = replay(inputs.clone(), Arc::clone(code), None).await.unwrap();
    assert_eq!(TransactionHeader::from(&executed), TransactionHeader::from(tx));
    assert_ne!(executed.expiration_block_num(), tx.expiration_block_num());

    let error = validate_transaction(tx.clone(), inputs, Arc::clone(code), None)
        .await
        .unwrap_err();
    assert!(matches!(error, TransactionValidationError::ExpirationBlockMismatch {
        proven, executed: actual,
    } if proven == tx.expiration_block_num() && actual == executed.expiration_block_num()));
}

#[rstest::rstest]
#[case::public(ACCOUNT_ID_REGULAR_PUBLIC_ACCOUNT_UPDATABLE_CODE)]
#[case::private(ACCOUNT_ID_REGULAR_PRIVATE_ACCOUNT_UPDATABLE_CODE)]
#[tokio::test]
async fn validation_rejects_account_code_upgrades(#[case] account_id: u128) -> anyhow::Result<()> {
    use miden_protocol::account::{Account, AccountCode, AccountCodeUpgrade};
    use miden_standards::code_builder::CodeBuilder;
    use miden_standards::testing::account_component::IncrNonceAuthComponent;
    use miden_standards::testing::mock_account::MockAccountExt;

    let account = Account::mock(account_id, [IncrNonceAuthComponent]);
    let mut builder = MockChainBuilder::new();
    builder.add_account(account.clone())?;
    let chain = builder.build()?;
    let upgrade = AccountCodeUpgrade::new(AccountCode::mock());
    let script = CodeBuilder::with_mock_packages().compile_tx_script(format!(
        "use mock::account as mock_account
         @transaction_script
         pub proc main
             padw push.{} call.mock_account::upgrade dropw dropw
         end",
        upgrade.commitment()
    ))?;
    let transaction = Box::pin(
        chain
            .build_transaction(account)
            .tx_script(script)
            .account_code_upgrade(upgrade)
            .build()?
            .execute_provable(),
    )
    .await?;
    let inputs = transaction.executed_transaction().tx_inputs().clone();
    let proven = miden_tx::LocalTransactionProver::default().prove(transaction)?;
    let error = validate_transaction(proven, inputs, published_code(&chain), None)
        .await
        .unwrap_err();
    assert!(matches!(error, TransactionValidationError::CodeUpgradeUnsupported), "{error:?}");
    Ok(())
}

#[tokio::test]
async fn two_operators_recover_the_signed_replay_effects() {
    use miden_node_proto::prost::Message;
    use miden_node_proto::{DecodeMessageExt, generated as proto};
    use miden_protocol::crypto::dsa::ecdsa_k256_keccak::SigningKey;

    use crate::{
        PrivateRecordChainId,
        PrivateRecordCombiner,
        PrivateRecordSealer,
        PrivateRecordShareRequest,
    };

    let (executed, code, incoming, outgoing) = captured_foreign_execution().await;
    let inputs = executed.executed_transaction().tx_inputs().clone();
    let tx = miden_tx::LocalTransactionProver::default().prove(executed).unwrap();
    let genesis = PrivateRecordChainId::new([7; 32]);
    let keys = crate::storage_key::tests::operator_keys();
    let processor = SigningKey::new();
    let sealer = PrivateRecordSealer::from_sealing_key(keys[0].sealing_bundle());
    let validated = validate_transaction(tx.clone(), inputs, code, None).await.unwrap();
    let expected = validated.effects().clone();
    let result = validated.seal_and_sign(genesis, &sealer, &processor).unwrap();
    let record = result
        .verify(
            &tx,
            &[processor.public_key()],
            genesis,
            keys[0].key_epoch(),
            keys[0].setup_context_id(),
            keys[0].sealing_bundle().output_commitment(),
        )
        .unwrap();
    let request = PrivateRecordShareRequest::for_record(&record);
    let shares = [0, 1].map(|i| {
        keys[i]
            .issue_private_record_share(&mut rand_core_06::OsRng, &request, &record)
            .unwrap()
    });
    let plaintext = PrivateRecordCombiner::from_operator_key(&keys[2])
        .unwrap()
        .open(&request, &record, &shares)
        .unwrap();
    let actual: TransactionEffects =
        proto::transaction::TransactionEffects::decode(plaintext.as_slice())
            .unwrap()
            .decode_and_verify()
            .unwrap();
    assert_eq!(actual.input_notes().get_note(0).note(), &incoming);
    assert!(matches!(actual.output_notes().get_note(0), RawOutputNote::Full(_)));
    assert_eq!(actual.output_notes().get_note(0), &outgoing);
    assert_eq!(actual.input_notes().num_notes(), 1);
    assert_eq!(actual.output_notes().num_notes(), 1);
    assert_eq!(
        actual.input_notes().get_note(0).note().metadata().note_type(),
        NoteType::Private
    );
    assert_eq!(actual.output_notes().get_note(0).metadata().note_type(), NoteType::Private);
    assert_eq!(actual.input_notes().get_note(0), expected.input_notes().get_note(0));
    assert_eq!(actual.output_notes().get_note(0), expected.output_notes().get_note(0));
    assert_eq!(actual, expected);
    assert_eq!(actual.ref_block_number(), tx.ref_block_num());
    assert_eq!(actual.ref_block_commitment(), tx.ref_block_commitment());
    assert_eq!(actual.expiration_block_num(), tx.expiration_block_num());
}

#[tokio::test]
async fn processor_signature_binds_the_full_submission_and_sealed_record() {
    use miden_protocol::crypto::dsa::ecdsa_k256_keccak::SigningKey;

    use crate::{
        PrivateRecordChainId,
        PrivateRecordSealer,
        RecordVerificationError,
        StorageKeyEpoch,
    };
    let (tx, inputs, code) = expiration_fixture().await;
    let genesis = PrivateRecordChainId::new([7; 32]);
    let key = crate::storage_key::tests::operator_keys().remove(0);
    let processor_key = SigningKey::new();
    let sealer = PrivateRecordSealer::from_operator_key(&key);
    let epoch = key.key_epoch();
    let setup = key.setup_context_id();
    let output = key.sealing_bundle().output_commitment();
    let validated = validate_transaction(tx.clone(), inputs.clone(), Arc::clone(code), None)
        .await
        .unwrap();
    let mut signed = validated.seal_and_sign(genesis, &sealer, &processor_key).unwrap();
    let trusted = [processor_key.public_key()];
    let record = signed.verify(tx, &trusted, genesis, epoch, setup, output).unwrap();
    assert_eq!(record.record_id().transaction_id(), tx.id());
    assert_eq!(
        signed.verify(tx, &[], genesis, epoch, setup, output).unwrap_err(),
        RecordVerificationError::UntrustedProcessor
    );
    assert_eq!(
        signed
            .verify(tx, &trusted, genesis, StorageKeyEpoch::new([42; 32]), setup, output)
            .unwrap_err(),
        RecordVerificationError::ContextMismatch
    );
    let change = |expiry, proof| {
        ProvenTransaction::new(
            tx.account_update().clone(),
            tx.input_notes().iter().cloned(),
            tx.output_notes().iter().cloned(),
            tx.ref_block_num(),
            tx.ref_block_commitment(),
            expiry,
            proof,
            tx.log_details().clone(),
            tx.code_patch().clone(),
        )
        .unwrap()
    };
    for other in [
        with_reference(tx, tx.ref_block_num().child(), tx.ref_block_commitment()),
        change(tx.expiration_block_num().child(), tx.proof().clone()),
        change(tx.expiration_block_num(), miden_protocol::testing::dummy_execution_proof()),
    ] {
        assert_eq!(other.id(), tx.id());
        assert_eq!(
            signed.verify(&other, &trusted, genesis, epoch, setup, output).unwrap_err(),
            RecordVerificationError::InvalidSignature
        );
        let reference = other.ref_block_num();
        let error = validate_transaction(other, inputs.clone(), Arc::clone(code), None)
            .await
            .unwrap_err();
        if reference == tx.ref_block_num() {
            assert!(
                matches!(error, TransactionValidationError::ProofVerificationFailed(_)),
                "{error:?}"
            );
        } else {
            let TransactionValidationError::ReferenceBlockNumberMismatch { proven, inputs } = error
            else {
                panic!("unexpected error {error:?}");
            };
            assert_eq!(proven, reference);
            assert_eq!(inputs, tx.ref_block_num());
        }
    }
    assert_eq!(
        signed
            .verify(tx, &trusted, PrivateRecordChainId::new([8; 32]), epoch, setup, output)
            .unwrap_err(),
        RecordVerificationError::InvalidSignature
    );
    assert_eq!(
        signed.verify(tx, &trusted, genesis, epoch, [0; 32], output).unwrap_err(),
        RecordVerificationError::ContextMismatch
    );
    signed.record[0] ^= 1;
    assert_eq!(
        signed.verify(tx, &trusted, genesis, epoch, setup, output).unwrap_err(),
        RecordVerificationError::InvalidSignature
    );
}
