use miden_node_proto::Verify;
use miden_node_proto::generated::miden::remote_prover::v1::prove_request::DecodedRequest;
use miden_node_proto::generated::miden::remote_prover::v1::prove_response::Proof;
use miden_node_utils::grpc::DEFAULT_MAX_DECODING_MESSAGE_SIZE;
use miden_protocol::account::AccountId;
use miden_protocol::testing::dummy_execution_proof;
use miden_testing::{Auth, MockChain};
use rstest::rstest;
use tokio::sync::OnceCell;
use tonic::Code;

use super::*;
use crate::test_utils::MockRemoteProver;

/// A deadline that a responsive prover never exceeds, even on a loaded machine.
const GENEROUS_TIMEOUT: Duration = Duration::from_mins(1);

/// A chain with two wallets and the proof of one transaction from each.
struct Fixture {
    chain: MockChain,
    wallet: AccountId,
    /// The proof of the transaction returned by [`Fixture::execute`].
    proven: ProvenTransaction,
    /// A valid proof of a different transaction.
    other: ProvenTransaction,
}

impl Fixture {
    /// Executes the transaction that the tests ask the prover to prove.
    async fn execute(&self) -> ProvableTransaction {
        execute(&self.chain, self.wallet).await
    }
}

async fn execute(chain: &MockChain, wallet: AccountId) -> ProvableTransaction {
    Box::pin(chain.build_transaction(wallet).build().unwrap().execute_provable())
        .await
        .unwrap()
}

async fn fixture() -> &'static Fixture {
    static FIXTURE: OnceCell<Fixture> = OnceCell::const_new();
    FIXTURE
        .get_or_init(|| async {
            let mut chain = MockChain::builder().verification_base_fee(0);
            let wallet = chain.add_existing_wallet(Auth::basic_ecdsa()).unwrap().id();
            let other = chain.add_existing_wallet(Auth::basic_ecdsa()).unwrap().id();
            let chain = chain.build().unwrap();
            let local = FeeCollectionProver::Local;
            let proven = local.prove(execute(&chain, wallet).await).await.unwrap();
            let other = local.prove(execute(&chain, other).await).await.unwrap();
            Fixture { chain, wallet, proven, other }
        })
        .await
}

fn remote(server: &MockRemoteProver, timeout: Duration) -> FeeCollectionProver {
    FeeCollectionProver::remote(server.url(), timeout, DEFAULT_MAX_DECODING_MESSAGE_SIZE).unwrap()
}

fn response(transaction: &ProvenTransaction) -> ProveResponse {
    ProveResponse {
        proof: Some(Proof::Transaction(transaction.into())),
    }
}

/// Replaces the proof of a correctly described transaction with one that cannot be verified.
fn response_with_invalid_proof(transaction: &ProvenTransaction) -> ProveResponse {
    let mut response = response(transaction);
    let Some(Proof::Transaction(transaction)) = response.proof.as_mut() else {
        unreachable!()
    };
    transaction.proof = Some(dummy_execution_proof().into());
    response
}

/// Requires a valid proof of the transaction that [`Fixture::execute`] returns.
fn assert_proves_the_requested_transaction(fixture: &Fixture, proven: &ProvenTransaction) {
    assert_eq!(proven.id(), fixture.proven.id());
    assert_eq!(proven.ref_block_num(), fixture.proven.ref_block_num());
    assert_eq!(proven.ref_block_commitment(), fixture.proven.ref_block_commitment());
    assert_eq!(proven.expiration_block_num(), fixture.proven.expiration_block_num());
    let _outcome = TransactionVerifier::new(MIN_PROOF_SECURITY_LEVEL).verify(proven).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn local_prover_returns_a_valid_proof() {
    let fixture = fixture().await;
    assert_proves_the_requested_transaction(fixture, &fixture.proven);
    assert_ne!(fixture.other.id(), fixture.proven.id());
    let _outcome = TransactionVerifier::new(MIN_PROOF_SECURITY_LEVEL)
        .verify(&fixture.other)
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn remote_prover_receives_the_witness_and_its_proof_is_returned() {
    let fixture = fixture().await;
    let server = MockRemoteProver::start(vec![Ok(response(&fixture.proven))]).await;

    let proven = remote(&server, GENEROUS_TIMEOUT).prove(fixture.execute().await).await.unwrap();

    assert_eq!(proven, fixture.proven);
    let [request] = server.requests().try_into().unwrap();
    let DecodedRequest::Transaction(witness) = request.decode_fields().unwrap().request else {
        panic!("the prover must receive a transaction request");
    };
    assert_eq!(witness.verify().unwrap().effects().transaction_id(), fixture.proven.id());
}

#[rstest]
#[case::prover_unavailable(|_: &Fixture| Err(Code::Unavailable))]
#[case::proof_queue_full(|_: &Fixture| Err(Code::ResourceExhausted))]
#[case::request_rejected(|_: &Fixture| Err(Code::InvalidArgument))]
#[case::empty_response(|_: &Fixture| Ok(ProveResponse { proof: None }))]
#[case::block_proof(|_: &Fixture| Ok(ProveResponse {
    proof: Some(Proof::Block(dummy_execution_proof().into())),
}))]
#[case::other_transaction(|fixture: &Fixture| Ok(response(&fixture.other)))]
#[case::invalid_proof(|fixture: &Fixture| Ok(response_with_invalid_proof(&fixture.proven)))]
#[tokio::test(flavor = "multi_thread")]
async fn proves_locally_when_the_remote_prover_fails(
    #[case] response: fn(&Fixture) -> Result<ProveResponse, Code>,
) {
    let fixture = fixture().await;
    let server = MockRemoteProver::start(vec![response(fixture)]).await;

    let proven = remote(&server, GENEROUS_TIMEOUT).prove(fixture.execute().await).await.unwrap();

    assert_proves_the_requested_transaction(fixture, &proven);
    assert_eq!(server.requests().len(), 1, "the remote prover must not be retried");
}

#[tokio::test(flavor = "multi_thread")]
async fn proves_locally_when_the_remote_prover_exceeds_the_timeout() {
    let fixture = fixture().await;
    let server = MockRemoteProver::start_delayed(
        Duration::from_hours(1),
        vec![Ok(response(&fixture.proven))],
    )
    .await;

    let proven = remote(&server, Duration::from_millis(100))
        .prove(fixture.execute().await)
        .await
        .unwrap();

    assert_proves_the_requested_transaction(fixture, &proven);
}
