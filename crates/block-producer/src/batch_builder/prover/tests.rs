use std::collections::BTreeMap;
use std::sync::Arc;

use miden_node_proto::generated::miden::remote_prover::v1::prove_response::Proof;
use miden_node_proto::generated::miden::remote_prover::v1::{ProveRequest, ProveResponse};
use miden_node_utils::grpc::DEFAULT_MAX_DECODING_MESSAGE_SIZE;
use miden_node_utils::testing::deferred_transaction_fixture;
use miden_protocol::testing::dummy_execution_proof;
use tokio::sync::OnceCell;
use tonic::Code;

use super::*;
use crate::test_utils::MockRemoteProver;

async fn fixture() -> &'static (ProposedBatch, ProvenBatch) {
    static FIXTURE: OnceCell<(ProposedBatch, ProvenBatch)> = OnceCell::const_new();
    FIXTURE
        .get_or_init(|| async {
            let fixture = deferred_transaction_fixture().await;
            assert!(fixture.transaction.proof().has_precompiles());
            let proposed = ProposedBatch::new(
                vec![Arc::new(fixture.transaction.clone())],
                fixture.inputs.block_header().clone(),
                fixture.inputs.blockchain().clone(),
                BTreeMap::new(),
                MIN_PROOF_SECURITY_LEVEL,
            )
            .unwrap();
            let proven = BatchProver::new().prove(proposed.clone()).await.unwrap();
            (proposed, proven)
        })
        .await
}

fn prover(server: &MockRemoteProver) -> BatchProver {
    BatchProver::remote(server.url(), DEFAULT_MAX_DECODING_MESSAGE_SIZE).unwrap()
}

fn response(batch: &ProvenBatch) -> ProveResponse {
    ProveResponse { proof: Some(Proof::Batch(batch.into())) }
}

#[tokio::test(flavor = "multi_thread")]
async fn proves_batches_with_deferred_precompiles() {
    let (proposed, proven) = fixture().await;
    assert_eq!(proven.id(), proposed.id());
    assert_eq!(proven.account_updates(), proposed.account_updates());
    assert_eq!(proven.input_notes(), proposed.input_notes());
    assert_eq!(proven.output_notes(), proposed.output_notes());
    BatchVerifier::new(MIN_PROOF_SECURITY_LEVEL).verify(proven).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn remote_prover_receives_the_proposal_and_returns_a_verified_batch() {
    let (proposed, proven) = fixture().await;
    let server = MockRemoteProver::start(vec![Ok(response(proven))]).await;
    let result = prover(&server).prove(proposed.clone()).await.unwrap();
    assert_eq!(result, *proven);
    assert_eq!(
        server.requests(),
        vec![ProveRequest {
            request: Some(Request::Batch(proposed.into())),
        }]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn transient_remote_failures_are_retried() {
    let (proposed, proven) = fixture().await;
    let server = MockRemoteProver::start(vec![Err(Code::Unavailable), Ok(response(proven))]).await;
    assert_eq!(prover(&server).prove(proposed.clone()).await.unwrap(), *proven);
    assert_eq!(server.requests().len(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn remote_application_errors_are_returned_without_local_fallback() {
    let (proposed, _) = fixture().await;
    let server = MockRemoteProver::start(vec![Err(Code::InvalidArgument)]).await;
    let error = prover(&server).prove(proposed.clone()).await.unwrap_err();
    assert!(matches!(error, BuildBatchError::RemoteProvingFailed(status)
        if status.code() == Code::InvalidArgument));
    assert_eq!(server.requests().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn remote_responses_must_contain_a_batch_matching_the_proposal() {
    let (proposed, proven) = fixture().await;
    let mut mismatched = response(proven);
    let Some(Proof::Batch(batch)) = mismatched.proof.as_mut() else {
        unreachable!()
    };
    batch.transactions.clear();
    for response in [
        ProveResponse { proof: None },
        ProveResponse {
            proof: Some(Proof::Block(dummy_execution_proof().into())),
        },
        mismatched,
    ] {
        let server = MockRemoteProver::start(vec![Ok(response)]).await;
        assert!(matches!(
            prover(&server).prove(proposed.clone()).await,
            Err(BuildBatchError::InvalidRemoteBatch(_))
        ));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn remote_batch_proofs_are_cryptographically_verified() {
    let (proposed, proven) = fixture().await;
    let mut response = response(proven);
    let Some(Proof::Batch(batch)) = response.proof.as_mut() else {
        unreachable!()
    };
    batch.proof = Some(dummy_execution_proof().into());
    let server = MockRemoteProver::start(vec![Ok(response)]).await;
    assert!(matches!(
        prover(&server).prove(proposed.clone()).await,
        Err(BuildBatchError::InvalidRemoteBatchProof(_))
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn remote_response_size_obeys_the_configured_limit() {
    let (proposed, proven) = fixture().await;
    let server = MockRemoteProver::start(vec![Ok(response(proven))]).await;
    let limited = BatchProver::remote(server.url(), 512).unwrap();
    let error = limited.prove(proposed.clone()).await.unwrap_err();
    assert!(matches!(error, BuildBatchError::RemoteProvingFailed(status)
        if status.code() == Code::OutOfRange));
}
