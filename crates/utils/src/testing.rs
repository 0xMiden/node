//! Real transaction proofs for submission tests.

use miden_protocol::asset::FungibleAsset;
use miden_protocol::note::{Note, NoteType};
use miden_protocol::testing::account_id::ACCOUNT_ID_SENDER;
use miden_protocol::transaction::{
    ProvenTransaction,
    RawOutputNote,
    TransactionInputs,
    TransactionVerifier,
};
use miden_protocol::vm::{ExecutionProof, PrecompileStatus};
use miden_protocol::{MIN_PROOF_SECURITY_LEVEL, Word};
use miden_standards::account::auth::{FeeConversionInfo, commit_fee_conversion_info};
use miden_testing::{Auth, MockChain, MockChainBuilder};
use miden_tx::LocalTransactionProver;
use tokio::sync::OnceCell;

/// A valid deferred transaction and the data needed to submit it.
pub struct DeferredTransactionFixture {
    pub transaction: ProvenTransaction,
    pub inputs: TransactionInputs,
}

/// Builds one ECDSA transaction proof per test process.
pub async fn deferred_transaction_fixture() -> &'static DeferredTransactionFixture {
    static FIXTURE: OnceCell<DeferredTransactionFixture> = OnceCell::const_new();
    FIXTURE
        .get_or_init(|| async { build_deferred_transaction_fixture().await.0 })
        .await
}

/// Builds a deferred transaction and the chain that supplies its genesis code registry.
pub async fn build_deferred_transaction_fixture() -> (DeferredTransactionFixture, MockChain) {
    let mut builder = MockChainBuilder::new()
        .fee_faucet_id(FungibleAsset::mock_issuer())
        .verification_base_fee(1);
    let account = builder.add_existing_wallet(Auth::basic_ecdsa()).unwrap();
    let note = builder
        .add_p2any_note(account.id(), NoteType::Private, [FungibleAsset::mock(1_000_000)])
        .unwrap();
    let chain = builder.build().unwrap();
    let (auth_args, advice) = commit_fee_conversion_info(
        FeeConversionInfo::one_to_one(FungibleAsset::mock_issuer()),
        Word::from([9u32, 10, 11, 12]),
    );
    let executed = Box::pin(
        chain
            .build_transaction(account)
            .authenticated_input_note(note.clone())
            .auth_args(auth_args)
            .add_advice_map_entry(auth_args, advice)
            .build()
            .unwrap()
            .execute_provable(),
    )
    .await
    .unwrap();
    let inputs = executed.executed_transaction().tx_inputs().clone();
    let transaction = LocalTransactionProver::default().prove(executed).unwrap();

    let outcome = TransactionVerifier::new(MIN_PROOF_SECURITY_LEVEL).verify(&transaction).unwrap();
    assert!(!outcome.is_complete());

    (DeferredTransactionFixture { transaction, inputs }, chain)
}

/// Removes the deferred witness without changing the VM proof or its committed root.
pub fn proof_with_missing_deferred_witness(transaction: &ProvenTransaction) -> ExecutionProof {
    assert!(matches!(transaction.proof().precompile(), PrecompileStatus::Deferred(_)));
    ExecutionProof::from_parts(
        transaction.proof().compatibility().clone(),
        transaction.proof().vm().clone(),
        PrecompileStatus::Empty,
    )
}

/// Executes a private transfer that calls a foreign faucet to check its token policies.
pub async fn captured_foreign_execution()
-> (miden_protocol::transaction::ProvableTransaction, Note, RawOutputNote) {
    use miden_protocol::account::{AccountBuilder, AccountType};
    use miden_protocol::asset::AssetAmount;
    use miden_protocol::note::PartialNote;
    use miden_standards::account::access::Authority;
    use miden_standards::account::faucets::{FungibleFaucet, TokenName};
    use miden_standards::account::policies::{
        BurnPolicy,
        MintPolicy,
        ReceivePolicy,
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
                        .active_send_policy(custom_send_policy())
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
            .build_transaction(native)
            .authenticated_input_note(incoming.clone())
            .expected_output_note(outgoing.clone())
            .foreign_accounts([chain.get_foreign_account_inputs(faucet).unwrap()])
            .send_notes_script(&script)
            .build()
            .unwrap()
            .execute_provable(),
    )
    .await
    .unwrap();
    (executed, incoming, outgoing)
}

/// Only the first 17 output notes can carry this token. The processor must load this policy from
/// the foreign account because it isn't part of the standard libraries.
fn custom_send_policy() -> miden_standards::account::policies::SendPolicy {
    use miden_protocol::account::AccountComponent;
    use miden_protocol::account::component::AccountComponentMetadata;
    use miden_standards::account::policies::SendPolicy;

    let name = "tests::limit_transfers";
    let code = miden_standards::code_builder::CodeBuilder::default()
        .compile_component_code(
            name,
            "@account_procedure
            pub proc check_send_policy
                push.17 u32lt assert
            end",
        )
        .unwrap();
    let component =
        AccountComponent::new(code, vec![], AccountComponentMetadata::mock(name)).unwrap();
    let root = component
        .get_procedure_root_by_path("tests::limit_transfers::check_send_policy")
        .unwrap();
    SendPolicy::custom(root, [component]).unwrap()
}
