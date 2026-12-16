//! Real transaction proofs for submission tests.

use miden_protocol::asset::FungibleAsset;
use miden_protocol::note::NoteType;
use miden_protocol::transaction::{ProvenTransaction, TransactionInputs, TransactionVerifier};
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
            .build_transaction(account.id())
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
