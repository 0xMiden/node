use miden_node_utils::testing::captured_foreign_execution;
use miden_protocol::account::auth::AuthScheme;
use miden_protocol::asset::{Asset, FungibleAsset};
use miden_protocol::note::NoteType;
use miden_protocol::testing::account_id::{
    ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET,
    ACCOUNT_ID_REGULAR_PRIVATE_ACCOUNT_UPDATABLE_CODE,
    ACCOUNT_ID_REGULAR_PUBLIC_ACCOUNT_UPDATABLE_CODE,
    ACCOUNT_ID_SENDER,
};
use miden_protocol::transaction::{ExecutedTransaction, RawOutputNote, TransactionCodePatch};
use miden_testing::{Auth, MockChainBuilder};

use super::*;

async fn captured_execution() -> ExecutedTransaction {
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
    Box::pin(
        chain
            .build_transaction(account)
            .authenticated_input_note(note.clone())
            .build()
            .unwrap()
            .execute(),
    )
    .await
    .unwrap()
}

async fn replay(
    inputs: TransactionInputs,
) -> Result<ExecutedTransaction, TransactionExecutorError> {
    let args = replay_args(&inputs);
    let store = TransactionInputsDataStore::new(inputs.clone(), TransactionCodePatch::default());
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
    let executed = captured_execution().await;
    assert_ne!(executed.tx_inputs().signatures(), []);
    let replayed = replay(executed.tx_inputs().clone()).await.unwrap();
    assert_eq!(replayed.id(), executed.id());
    assert_eq!(replayed.final_account(), executed.final_account());
    assert_eq!(replayed.expiration_block_num(), executed.expiration_block_num());
    assert_eq!(replayed.output_notes(), executed.output_notes());
}

#[tokio::test]
async fn replay_rejects_missing_signatures() {
    let executed = captured_execution().await;
    let inputs = executed.tx_inputs();
    let unsigned = modify_inputs(inputs, |wire| wire.signatures.clear());
    assert!(matches!(
        replay(unsigned).await,
        Err(TransactionExecutorError::MissingAuthenticator)
    ));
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
    let store = TransactionInputsDataStore::new(inputs, TransactionCodePatch::default());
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
    let executed = captured_execution().await;
    let inputs = executed.tx_inputs();
    let store = TransactionInputsDataStore::new(inputs.clone(), TransactionCodePatch::default());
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
    let (foreign, witness) = chain.get_foreign_account_inputs(foreign).unwrap();
    inputs
        .add_foreign_account(AccountInputs::new((&foreign).into(), witness))
        .unwrap();
    inputs
        .add_asset_witnesses(foreign.id(), [foreign.vault().open(asset.id())])
        .unwrap();
    inputs.add_storage_map_witnesses(foreign.id(), [map.open(&key)]).unwrap();
    let reference = inputs.ref_block();
    let store = TransactionInputsDataStore::new(inputs, TransactionCodePatch::default());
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

#[tokio::test]
async fn replay_validates_captured_foreign_state_with_a_real_proof() {
    let (executed, ..) = captured_foreign_execution().await;
    let inputs = executed.executed_transaction().tx_inputs().clone();
    assert_eq!(inputs.foreign_accounts().len(), 1);
    let proven = miden_tx::LocalTransactionProver::default().prove(executed).unwrap();
    let validated = validate_transaction(proven.clone(), inputs).await.unwrap();
    let effects = validated.effects();
    assert_eq!(effects.transaction_id(), proven.id());
    assert_eq!(effects.logs_commitment(), proven.log_details().commitment());
    assert_eq!(effects.code_patch(), proven.code_patch());
}

#[tokio::test]
async fn replay_rejects_missing_foreign_account() {
    let (executed, ..) = captured_foreign_execution().await;
    let inputs = executed.executed_transaction().tx_inputs();
    let expected = *inputs.foreign_accounts().keys().next().unwrap();
    let incomplete = modify_inputs(inputs, |wire| wire.foreign_accounts.clear());
    let TransactionExecutorError::TransactionProgramExecutionFailed(vm) =
        replay(incomplete).await.unwrap_err()
    else {
        panic!("expected a foreign account lookup failure");
    };
    let miden_processor::ProcessorError::Event { source, .. } = vm.kind() else {
        panic!("expected a host event error, got {vm:?}");
    };
    assert!(
        matches!(source.downcast_ref::<miden_tx::TransactionKernelError>(),
        Some(miden_tx::TransactionKernelError::GetForeignAccountInputs {
            foreign_account_id, source: miden_tx::DataStoreError::AccountNotFound(id), ..
        }) if *foreign_account_id == expected && *id == expected),
        "{vm:?}"
    );
}

async fn expiration_fixture() -> &'static (ProvenTransaction, TransactionInputs) {
    static FIXTURE: tokio::sync::OnceCell<(ProvenTransaction, TransactionInputs)> =
        tokio::sync::OnceCell::const_new();
    FIXTURE
        .get_or_init(|| async {
            let mut builder = MockChainBuilder::new();
            let account = builder.add_existing_wallet(Auth::IncrNonce).unwrap();
            let chain = builder.build().unwrap();
            let executed = Box::pin(
                chain
                    .build_transaction(account)
                    .tx_script(expiration_script(5))
                    .build()
                    .unwrap()
                    .execute_provable(),
            )
            .await
            .unwrap();
            let inputs = executed.executed_transaction().tx_inputs().clone();
            let proven = miden_tx::LocalTransactionProver::default().prove(executed).unwrap();
            (proven, inputs)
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

    let (tx, inputs) = expiration_fixture().await;
    let tx = with_reference(tx, tx.ref_block_num().child(), tx.ref_block_commitment());
    let expected = tx.id().to_string();
    let recorded = Arc::new(OnceLock::new());
    let subscriber = tracing_subscriber::registry().with(Capture(Arc::clone(&recorded)));
    let _guard = upstream_tracing::subscriber::set_default(subscriber);
    validate_transaction(tx, inputs.clone()).await.unwrap_err();
    assert_eq!(recorded.get(), Some(&expected));
}

#[tokio::test]
async fn validation_rejects_reference_block_number_mismatch() {
    let (tx, inputs) = expiration_fixture().await;
    let number = tx.ref_block_num().child();
    let tx = with_reference(tx, number, tx.ref_block_commitment());
    let error = validate_transaction(tx, inputs.clone()).await.unwrap_err();
    assert!(matches!(error, TransactionValidationError::ReferenceBlockNumberMismatch {
        proven, inputs: actual,
    } if proven == number && actual == inputs.block_header().block_num()));
}

#[tokio::test]
async fn validation_rejects_reference_block_commitment_mismatch() {
    let (tx, inputs) = expiration_fixture().await;
    let commitment = Word::empty();
    assert_ne!(commitment, tx.ref_block_commitment());
    let tx = with_reference(tx, tx.ref_block_num(), commitment);
    let error = validate_transaction(tx, inputs.clone()).await.unwrap_err();
    assert!(matches!(error, TransactionValidationError::ReferenceBlockCommitmentMismatch {
        proven, inputs: actual,
    } if proven == commitment && actual == inputs.block_header().commitment()));
}

fn modify_inputs(
    inputs: &TransactionInputs,
    modify: impl FnOnce(&mut miden_node_proto::generated::transaction::TransactionInputsV1),
) -> TransactionInputs {
    use miden_node_proto::DecodeMessageExt;
    use miden_node_proto::generated::transaction;
    use miden_node_proto::generated::transaction::transaction_inputs::Version;

    let mut wire = transaction::TransactionInputs::from(inputs);
    let Version::V1(v1) = wire.version.as_mut().unwrap();
    modify(v1);
    wire.decode_and_build_unchecked().unwrap()
}

fn with_native_roots_only(inputs: &TransactionInputs) -> TransactionInputs {
    modify_inputs(inputs, |wire| {
        wire.account.as_mut().unwrap().code = Some(inputs.account().code().to_minimal().into());
    })
}

async fn round_trip_sealed(
    tx: &ProvenTransaction,
    inputs: &TransactionInputs,
    chain: &miden_testing::MockChain,
) -> anyhow::Result<TransactionInputs> {
    use miden_node_proto::VerifyWith;
    use miden_node_proto::domain::encryption::{
        TransactionInputsSealer,
        TrustedTransactionEncryptionState,
        transaction_inputs_associated_data,
    };
    use miden_node_proto::generated::submission::{
        ProvenTransactionSubmission,
        TransactionEncryptionKey,
        ValidatorKeyAttestation,
    };
    use miden_node_proto::prost::Message;
    use miden_protocol::crypto::dsa::ecdsa_k256_keccak::SigningKey;
    use miden_protocol::crypto::dsa::eddsa_25519_sha512::KeyExchangeKey;
    use miden_protocol::utils::serde::Deserializable;

    let genesis = chain.genesis_block_header().commitment();
    let decrypt = crate::LocalX25519TransactionInputDecrypter::new(
        KeyExchangeKey::read_from_bytes(&[7; 32])?,
    );
    let info = decrypt.encryption_key();
    let signer = SigningKey::new();
    let signature = signer.sign(info.attestation_commitment(genesis));
    let key = TransactionEncryptionKey {
        scheme: info.scheme.as_i32(),
        key_id: info.key_id,
        public_key: info.public_key,
        next_key: None,
        attestations: vec![ValidatorKeyAttestation {
            validator_public_key: Some(signer.public_key().into()),
            signature: Some(signature.into()),
        }],
    }
    .verify_with(TrustedTransactionEncryptionState::new(genesis, &[signer.public_key()]))?;
    let sealed = TransactionInputsSealer::new(key).seal(tx.id(), inputs)?;
    let ad =
        transaction_inputs_associated_data(info.scheme.as_u32(), &sealed.key_id, genesis, tx.id());
    let bytes = decrypt.decrypt_transaction_inputs(&sealed.ciphertext, &ad).await?;
    let submission = ProvenTransactionSubmission {
        transaction: Some(tx.into()),
        sealed_transaction_inputs: Some(sealed.clone()),
    };
    let proposal = chain.propose_transaction_batch([tx.clone()])?;
    let execution = miden_tx_batch::BatchExecutor::new().execute(proposal.clone())?;
    let proof = miden_tx_batch::LocalBatchProver::default().prove(execution)?;
    let batch = miden_node_proto::generated::submission::TransactionBatch {
        batch: Some((&proof).into()),
        proposed_batch: Some((&proposal).into()),
        sealed_transaction_inputs: vec![sealed],
    };
    let limit = miden_node_utils::grpc::DEFAULT_MAX_DECODING_MESSAGE_SIZE;
    assert!(
        submission.encoded_len() <= limit && batch.encoded_len() <= limit,
        "single {} bytes, batch {} bytes, limit {limit}",
        submission.encoded_len(),
        batch.encoded_len()
    );
    Ok(miden_node_persistence::decode(&bytes)?)
}

#[tokio::test]
async fn replay_requires_the_custom_script_in_the_sealed_notes() -> anyhow::Result<()> {
    use miden_node_proto::generated::transaction::input_note;
    use miden_protocol::note::NoteScript;
    use miden_standards::testing::note::NoteBuilder;

    let mut builder = MockChainBuilder::new();
    let wallet = builder.add_existing_wallet(Auth::IncrNonce)?;
    let first = NoteBuilder::new(ACCOUNT_ID_SENDER.try_into()?, rand::rng())
        .code("@note_script pub proc main push.123456 drop end")
        .build()?;
    let root = first.script().root();
    let second = NoteBuilder::new(ACCOUNT_ID_SENDER.try_into()?, rand::rng())
        .script(NoteScript::from_root(root))
        .build()?;
    builder.add_output_note(RawOutputNote::Full(first.clone()));
    builder.add_output_note(RawOutputNote::Full(second.clone()));
    let chain = builder.build()?;
    let execution = Box::pin(
        chain
            .build_transaction(wallet)
            .authenticated_input_note(first)
            .authenticated_input_note(second)
            .build()?
            .execute_provable(),
    )
    .await?;
    let expected = TransactionEffects::from(execution.executed_transaction().clone());
    let inputs = execution.executed_transaction().tx_inputs().clone();
    let tx = miden_tx::LocalTransactionProver::default().prove(execution)?;
    assert!(
        miden_node_proto::domain::transaction_code::builtin_procedure(&root.as_word()).is_none()
    );
    assert!(
        !tx.code_patch()
            .mast()
            .local_procedure_digests()
            .any(|digest| digest == root.as_word())
    );
    let inputs = round_trip_sealed(&tx, &inputs, &chain).await?;
    let notes = inputs.input_notes();
    assert_eq!(notes.num_notes(), 2);
    for index in 0..2 {
        let script = notes.get_note(index).note().script();
        assert_eq!(script.root(), root);
        assert_eq!(
            script.mast().local_procedure_digests().any(|digest| digest == root.as_word()),
            index == 0
        );
    }
    let incomplete = modify_inputs(&inputs, |wire| {
        let first = wire.input_notes.as_mut().unwrap().notes[0].note.as_mut().unwrap();
        let input_note::Note::Authenticated(input) = first else {
            panic!("expected authenticated input")
        };
        input
            .note
            .as_mut()
            .unwrap()
            .note_details
            .as_mut()
            .unwrap()
            .recipient
            .as_mut()
            .unwrap()
            .script = Some(NoteScript::from_root(root).into());
    });
    let validated = validate_transaction(tx.clone(), inputs).await?;
    assert_eq!(validated.effects(), &expected);
    assert_missing_procedure(
        validate_transaction(tx, incomplete).await.unwrap_err(),
        &root.as_word(),
    );
    Ok(())
}

#[tokio::test]
async fn validation_does_not_reuse_code_from_an_earlier_submission() {
    let (tx, inputs) = expiration_fixture().await;
    validate_transaction(tx.clone(), inputs.clone()).await.unwrap();

    let auth_root = inputs.account().code().procedures()[0].mast_root();
    let error = validate_transaction(tx.clone(), with_native_roots_only(inputs))
        .await
        .unwrap_err();
    assert_missing_procedure(error, auth_root);
}

fn assert_missing_procedure(error: TransactionValidationError, auth_root: &Word) {
    use miden_processor::ProcessorError;
    let TransactionValidationError::ExecutionError(
        TransactionExecutorError::TransactionProgramExecutionFailed(vm),
    ) = error
    else {
        panic!("expected a VM execution failure, got {error:?}");
    };
    let ProcessorError::ProcedureNotFound { root_digest } = vm.kind() else {
        panic!("expected a missing procedure, got {vm:?}");
    };
    assert_eq!(root_digest, auth_root);
}

#[tokio::test]
async fn replay_resolves_new_account_authentication_from_the_proven_patch() -> anyhow::Result<()> {
    use miden_protocol::code::ProcedureRoot;
    use miden_tx::DataStore;

    let mut builder = MockChainBuilder::new();
    let account = builder.create_new_wallet(Auth::IncrNonce)?;
    let chain = builder.build()?;
    let execution = Box::pin(
        chain
            .build_transaction(account)
            .tx_script(expiration_script(5))
            .build()?
            .execute_provable(),
    )
    .await?;
    let inputs = with_native_roots_only(execution.executed_transaction().tx_inputs());
    let expected = TransactionEffects::from(execution.executed_transaction().clone());
    let tx = miden_tx::LocalTransactionProver::default().prove(execution)?;

    let auth = *inputs.account().code().procedures()[0].mast_root();
    assert!(tx.code_patch().mast().local_procedure_digests().any(|root| root == auth));
    let without_patch =
        TransactionInputsDataStore::new(inputs.clone(), TransactionCodePatch::default());
    assert!(without_patch.get_mast_forest(ProcedureRoot::from_raw(auth)).await?.is_none());
    let validated = validate_transaction(tx, inputs).await?;
    assert_eq!(validated.effects(), &expected);
    Ok(())
}

#[tokio::test]
async fn validation_rejects_replayed_expiration_mismatch() {
    let (tx, inputs) = expiration_fixture().await;
    validate_transaction(tx.clone(), inputs.clone()).await.unwrap();
    let mut inputs = inputs.clone();
    inputs.set_tx_args(inputs.tx_args().clone().with_tx_script(expiration_script(6)));
    let executed = replay(inputs.clone()).await.unwrap();
    assert_eq!(TransactionHeader::from(&executed), TransactionHeader::from(tx));
    assert_ne!(executed.expiration_block_num(), tx.expiration_block_num());

    let error = validate_transaction(tx.clone(), inputs).await.unwrap_err();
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
    let error = validate_transaction(proven, inputs).await.unwrap_err();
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

    let (executed, incoming, outgoing) = captured_foreign_execution().await;
    let inputs = executed.executed_transaction().tx_inputs().clone();
    let tx = miden_tx::LocalTransactionProver::default().prove(executed).unwrap();
    let genesis = PrivateRecordChainId::new([7; 32]);
    let keys = crate::storage_key::tests::operator_keys();
    let processor = SigningKey::new();
    let sealer = PrivateRecordSealer::from_sealing_key(keys[0].sealing_bundle());
    let validated = validate_transaction(tx.clone(), inputs).await.unwrap();
    let expected = validated.effects().clone();
    let result = validated.seal_and_sign(genesis, &sealer, &processor).unwrap();
    let record = result.verify(&tx, &[processor.public_key()], genesis, &sealer).unwrap();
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
    let (tx, inputs) = expiration_fixture().await;
    let genesis = PrivateRecordChainId::new([7; 32]);
    let key = crate::storage_key::tests::operator_keys().remove(0);
    let processor_key = SigningKey::new();
    let sealer = PrivateRecordSealer::from_operator_key(&key);
    let epoch = key.key_epoch();
    let setup = key.setup_context_id();
    let validated = validate_transaction(tx.clone(), inputs.clone()).await.unwrap();
    let mut signed = validated.seal_and_sign(genesis, &sealer, &processor_key).unwrap();
    let trusted = [processor_key.public_key()];
    let record = signed.verify(tx, &trusted, genesis, &sealer).unwrap();
    assert_eq!(record.record_id().transaction_id(), tx.id());
    assert_eq!(
        signed.verify(tx, &[], genesis, &sealer).unwrap_err(),
        RecordVerificationError::UntrustedProcessor
    );
    for (epoch, setup) in [(StorageKeyEpoch::new([42; 32]), setup), (epoch, [0; 32])] {
        let wrong = crate::private_record::test_private_record_sealer(epoch, setup);
        assert_eq!(
            signed.verify(tx, &trusted, genesis, &wrong).unwrap_err(),
            RecordVerificationError::ContextMismatch
        );
    }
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
            signed.verify(&other, &trusted, genesis, &sealer).unwrap_err(),
            RecordVerificationError::InvalidSignature
        );
        let reference = other.ref_block_num();
        let error = validate_transaction(other, inputs.clone()).await.unwrap_err();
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
            .verify(tx, &trusted, PrivateRecordChainId::new([8; 32]), &sealer)
            .unwrap_err(),
        RecordVerificationError::InvalidSignature
    );
    signed.record[0] ^= 1;
    assert_eq!(
        signed.verify(tx, &trusted, genesis, &sealer).unwrap_err(),
        RecordVerificationError::InvalidSignature
    );
}
