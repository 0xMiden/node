use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use miden_node_block_producer::store_records;
use miden_node_proto::DecodeMessageExt;
use miden_node_proto::clients::{Builder, GrpcClient, ValidatorClient};
use miden_node_proto::errors::{IntoV1Status, IntoV2Status};
use miden_node_proto::generated::miden::processor::v1 as wire;
use miden_node_proto::generated::miden::validator::v1::validator_service_server::ValidatorService;
use miden_node_proto::generated::miden::validator::v1::*;
use miden_node_proto::generated::submission::{
    ProvenTransactionSubmission,
    SealedTransactionInputs,
};
use miden_node_proto::prost::Message;
use miden_node_utils::shutdown::CancellationToken;
use miden_protocol::Word;
use miden_protocol::account::AccountUpdateDetails;
use miden_protocol::batch::ProposedBatch;
use miden_protocol::block::{BlockHeader, ValidatorConfig};
use miden_protocol::crypto::dsa::ecdsa_k256_keccak::SigningKey;
use miden_protocol::testing::account_id::ACCOUNT_ID_PRIVATE_SENDER;
use miden_protocol::testing::dummy_execution_proof;
use miden_protocol::transaction::{
    InputNoteCommitment,
    OutputNote,
    PartialBlockchain,
    ProvenTransaction,
    TransactionCodePatch,
    TxAccountUpdate,
};
use miden_protocol::utils::serde::Deserializable;
use tonic::{Code, Request, Response, Status};

use super::SubmissionApi;
use crate::server::ValidatorClients;

/// Deadline for one transaction-validation request unless a test overrides it.
const REQUEST_TIMEOUT: Duration = Duration::from_millis(500);

#[derive(Clone, Default)]
struct Service {
    identity: Arc<Mutex<Option<SigningKey>>>,
    override_ack: Arc<Mutex<VecDeque<StoreValidatedPrivateRecordResponse>>>,
    calls: Arc<Mutex<Vec<Vec<u8>>>>,
    responses: Arc<Mutex<VecDeque<Code>>>,
    stalled: Arc<AtomicBool>,
    /// Time the validator spends on each transaction before responding.
    processing_time: Arc<Mutex<Duration>>,
}

#[tonic::async_trait]
impl ValidatorService for Service {
    type BlockSubscriptionStream = tokio_stream::Empty<Result<BlockSubscriptionResponse, Status>>;

    async fn store_validated_private_record(
        &self,
        request: Request<StoreValidatedPrivateRecordRequest>,
    ) -> Result<Response<StoreValidatedPrivateRecordResponse>, Status> {
        self.calls.lock().unwrap().push(request.into_inner().encode_to_vec());
        if self.stalled.load(Ordering::SeqCst) {
            futures::future::pending::<()>().await;
        }
        let processing_time = *self.processing_time.lock().unwrap();
        tokio::time::sleep(processing_time).await;
        let code = self.responses.lock().unwrap().pop_front().unwrap_or(Code::Ok);
        if code != Code::Ok {
            let message = match code {
                Code::InvalidArgument => "invalid transaction inputs",
                Code::FailedPrecondition => "re-fetch the encryption key and seal the inputs again",
                _ => "connection closed",
            };
            return Err(Status::new(code, message));
        }
        if let Some(ack) = self.override_ack.lock().unwrap().pop_front() {
            return Ok(Response::new(ack));
        }
        let identity = self.identity.lock().unwrap();
        let signer = identity.as_ref().unwrap();
        Ok(Response::new(StoreValidatedPrivateRecordResponse {
            validator_public_key: Some(signer.public_key().into()),
        }))
    }

    async fn status(&self, _: Request<StatusRequest>) -> Result<Response<StatusResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }

    async fn endorse_transaction_encryption_key(
        &self,
        _: Request<EndorseTransactionEncryptionKeyRequest>,
    ) -> Result<Response<EndorseTransactionEncryptionKeyResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }

    async fn sign_block(
        &self,
        _: Request<SignBlockRequest>,
    ) -> Result<Response<SignBlockResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }

    async fn block_subscription(
        &self,
        _: Request<BlockSubscriptionRequest>,
    ) -> Result<Response<Self::BlockSubscriptionStream>, Status> {
        Err(Status::unimplemented("unused"))
    }
}

struct Server {
    client: ValidatorClient,
    service: Service,
    shutdown: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

impl Server {
    #[expect(deprecated, reason = "Transport tests use a raw tonic service.")]
    async fn new(responses: Vec<Code>, retirement: Option<h2::Reason>) -> Self {
        let service = Service::default();
        *service.responses.lock().unwrap() = responses.into();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap()).parse().unwrap();
        let shutdown = CancellationToken::new();
        let stop = shutdown.clone();
        let handler = service.clone();
        let task = tokio::spawn(async move {
            if let Some(reason) = retirement {
                let (socket, _) = listener.accept().await.unwrap();
                let mut connection = h2::server::handshake(socket).await.unwrap();
                let (_, mut response) = connection.accept().await.unwrap().unwrap();
                if reason == h2::Reason::CANCEL {
                    response.send_reset(reason);
                    connection.graceful_shutdown();
                } else {
                    connection.abrupt_shutdown(reason);
                }
                while connection.accept().await.is_some() {}
            }
            tonic::transport::Server::builder()
                .add_service(validator_service_server::ValidatorServiceServer::new(handler))
                .serve_with_incoming_shutdown(
                    miden_node_utils::grpc::tcp_incoming(listener),
                    stop.cancelled_owned(),
                )
                .await
                .unwrap();
        });
        let client = Builder::new(url)
            .without_tls()
            .with_timeout(Duration::from_secs(2))
            .without_metadata_version()
            .without_metadata_genesis()
            .without_auth_header()
            .without_otel_context_injection()
            .connect_lazy();
        *service.identity.lock().unwrap() = Some(test_key(&client));
        Self { client, service, shutdown, task }
    }

    fn calls(&self) -> Vec<Vec<u8>> {
        self.service.calls.lock().unwrap().clone()
    }

    async fn stop(self) {
        self.shutdown.cancel();
        self.task.await.unwrap();
    }
}

// Give each test endpoint a reproducible signer independent of its connection count.
fn test_key(client: &ValidatorClient) -> SigningKey {
    let port = client
        .endpoint()
        .trim_end_matches('/')
        .rsplit(':')
        .next()
        .unwrap()
        .parse::<u16>()
        .unwrap();
    let mut seed = [7; 32];
    seed[30..].copy_from_slice(&port.to_be_bytes());
    SigningKey::read_from_bytes(&seed).unwrap()
}

fn config(clients: &[ValidatorClient], quorum: u16) -> ValidatorConfig {
    ValidatorConfig::new(
        clients.iter().map(|client| test_key(client).public_key()).collect(),
        quorum,
    )
    .unwrap()
}

#[tokio::test]
async fn quorum_counts_one_validator_once_even_behind_two_endpoints() {
    let first = Server::new(vec![], None).await;
    let second = Server::new(vec![], None).await;
    *second.service.identity.lock().unwrap() = Some(test_key(&first.client));
    let clients = [first.client.clone(), second.client.clone()];
    let repeated = [first.client.clone(), first.client.clone()];
    assert!(miden_node_block_producer::check_validator_endpoints(&repeated).is_err());
    for endpoints in [&clients, &repeated] {
        let error =
            store_records(endpoints, &[Submission::new().record(0)], REQUEST_TIMEOUT, || {
                config(&clients, 2)
            })
            .await
            .unwrap_err();
        assert_eq!(error.code(), Code::Unavailable);
        assert!(error.message().ends_with("received 1"));
    }
    first.stop().await;
    second.stop().await;
}

#[tokio::test]
async fn quorum_ignores_inconsistent_missing_and_unknown_signers() {
    let server = Server::new(vec![], None).await;
    let clients = std::slice::from_ref(&server.client);
    let submission = Submission::new();
    let records = [submission.record(0), submission.record(1)];
    let foreign = SigningKey::new();
    let ack = |signer: &SigningKey| StoreValidatedPrivateRecordResponse {
        validator_public_key: Some(signer.public_key().into()),
    };
    let mut malformed = ack(&foreign);
    malformed.validator_public_key =
        Some(miden_node_proto::generated::primitives::PublicKey::default());
    server.service.override_ack.lock().unwrap().push_back(malformed.clone());
    let cause = malformed.validator_public_key.clone().unwrap().decode_and_verify().unwrap_err();
    let error = server
        .client
        .store_private_record(&records[0], REQUEST_TIMEOUT)
        .await
        .unwrap_err();
    assert_eq!(error.code(), Code::Internal);
    assert_eq!(error.message(), format!("invalid validator identity: {cause}"));
    for replies in [
        vec![StoreValidatedPrivateRecordResponse::default()],
        vec![malformed],
        vec![ack(&foreign), ack(&foreign)],
    ] {
        *server.service.override_ack.lock().unwrap() = replies.into();
        let error = store_records(clients, &records, REQUEST_TIMEOUT, || config(clients, 1))
            .await
            .unwrap_err();
        assert_eq!(error.code(), Code::Unavailable);
        assert_eq!(
            error.message(),
            "transaction validation requires 1 validator acknowledgements, received 0"
        );
    }
    // Both identities are trusted, but neither acknowledged the entire batch.
    let local = test_key(&server.client);
    *server.service.override_ack.lock().unwrap() = [ack(&local), ack(&foreign)].into();
    let error = store_records(clients, &records, REQUEST_TIMEOUT, || {
        ValidatorConfig::new(vec![local.public_key(), foreign.public_key()], 1).unwrap()
    })
    .await
    .unwrap_err();
    assert_eq!(error.code(), Code::Unavailable);
    assert_eq!(
        error.message(),
        "transaction validation requires 1 validator acknowledgements, received 0"
    );
    server.stop().await;
}

#[tokio::test]
async fn partial_duplicate_cannot_mask_a_permanent_conflict() {
    let first = Server::new(vec![], None).await;
    let other = Server::new(vec![Code::AlreadyExists], None).await;
    let duplicate = Server::new(vec![Code::Ok, Code::Internal], None).await;
    *duplicate.service.identity.lock().unwrap() = Some(test_key(&first.client));
    let submission = Submission::new();
    let records = [submission.record(0), submission.record(1)];
    let clients = [first.client.clone(), other.client.clone(), duplicate.client.clone()];
    let error = store_records(&clients, &records, REQUEST_TIMEOUT, || config(&clients[..2], 2))
        .await
        .unwrap_err();
    assert_eq!(error.code(), Code::AlreadyExists);
    first.stop().await;
    other.stop().await;
    duplicate.stop().await;
}

#[tokio::test]
async fn partial_responses_preserve_permanent_rejections_in_endpoint_order() {
    let submission = Submission::new();
    let records = [submission.record(0), submission.record(1)];
    let first = Server::new(vec![Code::Ok, Code::InvalidArgument], None).await;
    let unknown = Server::new(vec![Code::Internal], None).await;
    let later = Server::new(vec![Code::AlreadyExists], None).await;
    let clients = [first.client.clone(), unknown.client.clone(), later.client.clone()];
    let error = store_records(&clients, &records, REQUEST_TIMEOUT, || config(&clients[..2], 2))
        .await
        .unwrap_err();
    assert_eq!(error.code(), Code::InvalidArgument);
    assert_eq!(error.message(), "invalid transaction inputs");
    first.stop().await;
    unknown.stop().await;
    later.stop().await;
}

#[tokio::test]
async fn unknown_timeout_cannot_replace_a_known_rejecting_member() {
    let submission = Submission::new();
    let records = [submission.record(0), submission.record(1)];
    let first = Server::new(vec![Code::Ok, Code::InvalidArgument], None).await;
    let second = Server::new(vec![], None).await;
    let unknown = Server::new(vec![Code::Internal], None).await;
    let clients = [first.client.clone(), second.client.clone(), unknown.client.clone()];
    let error = store_records(&clients, &records, REQUEST_TIMEOUT, || config(&clients[..2], 2))
        .await
        .unwrap_err();
    assert_eq!(error.code(), Code::InvalidArgument);
    assert_eq!(error.message(), "invalid transaction inputs");
    first.stop().await;
    second.stop().await;
    unknown.stop().await;
}

#[rstest::rstest]
#[case(false)]
#[case(true)]
#[tokio::test]
async fn duplicate_endpoints_keep_the_strongest_response(#[case] reverse: bool) {
    let submission = Submission::new();
    let records = [submission.record(0), submission.record(1)];
    for (winner, other, expected) in [
        (Code::Ok, Code::Internal, Code::Ok),
        (Code::InvalidArgument, Code::Internal, Code::InvalidArgument),
        (
            Code::InvalidArgument,
            Code::FailedPrecondition,
            if reverse {
                Code::FailedPrecondition
            } else {
                Code::InvalidArgument
            },
        ),
    ] {
        let first = Server::new(vec![Code::Ok, winner], None).await;
        let partial = Server::new(vec![Code::Ok, other], None).await;
        *partial.service.identity.lock().unwrap() = Some(test_key(&first.client));
        let mut clients = [first.client.clone(), partial.client.clone()];
        if reverse {
            clients.reverse();
        }
        let result = store_records(&clients, &records, REQUEST_TIMEOUT, || {
            config(std::slice::from_ref(&first.client), 1)
        })
        .await;
        if expected == Code::Ok {
            result.unwrap();
        } else {
            let error = result.unwrap_err();
            assert_eq!(error.code(), expected);
            assert_eq!(
                error.message(),
                if expected == Code::FailedPrecondition {
                    "re-fetch the encryption key and seal the inputs again"
                } else {
                    "invalid transaction inputs"
                }
            );
        }
        first.stop().await;
        partial.stop().await;
    }
}

#[tokio::test]
async fn duplicate_ack_cannot_mask_a_permanent_conflict() {
    let first = Server::new(vec![], None).await;
    let other = Server::new(vec![Code::AlreadyExists], None).await;
    let clients = [first.client.clone(), other.client.clone(), first.client.clone()];
    let error = store_records(&clients, &[Submission::new().record(0)], REQUEST_TIMEOUT, || {
        config(&clients[..2], 2)
    })
    .await
    .unwrap_err();
    assert_eq!(error.code(), Code::AlreadyExists);
    first.stop().await;
    other.stop().await;
}

#[rstest::rstest]
#[case::v1(SubmissionApi::V1)]
#[case::v2(SubmissionApi::V2)]
fn submission_decoders_bound_each_key_id(#[case] api: SubmissionApi) {
    use miden_node_proto::domain::encryption::MAX_KEY_ID_LEN;
    use miden_node_proto::generated::miden::node::v1::{
        SubmitProvenTxBatchRequest,
        SubmitProvenTxRequest,
    };
    use miden_node_proto::generated::submission::TransactionBatch;

    use super::RpcService;

    let mut submission = Submission::new();
    submission.sealed[0].key_id = vec![1; MAX_KEY_ID_LEN];
    let single = |input: &Submission, index| SubmitProvenTxRequest {
        submission: Some(input.transaction(index)),
    };
    RpcService::decode_submit_proven_tx(single(&submission, 0), api).unwrap();
    let empty = "key ID is empty";
    let oversized = "key ID is 65 bytes, which exceeds the maximum of 64";
    let limit = MAX_KEY_ID_LEN;
    for (lengths, first_invalid, reason) in [
        ([limit, 0], 1, empty),
        ([limit, limit + 1], 1, oversized),
        ([0, limit], 0, empty),
        ([limit + 1, 0], 0, oversized),
    ] {
        for (input, len) in submission.sealed.iter_mut().zip(lengths) {
            input.key_id.resize(len, 1);
        }
        let batch = SubmitProvenTxBatchRequest {
            submission: Some(TransactionBatch {
                sealed_transaction_inputs: submission.sealed.clone(),
                ..Default::default()
            }),
        };
        let single_error =
            RpcService::decode_submit_proven_tx(single(&submission, first_invalid), api)
                .unwrap_err();
        let batch_error = RpcService::decode_submit_proven_tx_batch(batch, api).unwrap_err();
        for (index, error) in [(0, single_error), (first_invalid, batch_error)] {
            let status = match api {
                SubmissionApi::V1 => error.into_v1_status(),
                SubmissionApi::V2 => error.into_v2_status(),
            };
            assert_eq!(status.code(), Code::InvalidArgument);
            assert_eq!(status.message(), format!("sealed input {index} {reason}"));
            if matches!(api, SubmissionApi::V2) {
                let info = crate::tests::error_info(&status, "INVALID_SEALED_INPUTS");
                assert_eq!(info.metadata.len(), 1);
                assert_eq!(info.metadata["inputIndex"], index.to_string());
            } else {
                assert_eq!(status.details(), b"");
            }
        }
    }
}

#[test]
fn v2_only_reports_an_input_index_for_invalid_key_ids() {
    use miden_node_proto::generated::miden::node::v1::{
        SubmitProvenTxBatchRequest,
        SubmitProvenTxRequest,
    };
    use miden_node_proto::generated::submission::TransactionBatch;

    use super::{RpcService, SubmissionError};

    let check = |error: SubmissionError, index: Option<usize>| {
        let status = error.into_v2_status();
        assert_eq!(status.code(), Code::InvalidArgument);
        let info = crate::tests::error_info(&status, "INVALID_SEALED_INPUTS");
        if let Some(index) = index {
            assert_eq!(status.message(), format!("sealed input {index} key ID is empty"));
            assert_eq!(info.metadata.len(), 1);
            assert_eq!(info.metadata["inputIndex"], index.to_string());
        } else {
            assert_eq!(
                status.message(),
                "Include nonempty sealed transaction inputs with the submission."
            );
            assert_eq!(info.metadata.len(), 0);
        }
    };
    let fixture = Submission::new();
    let single = |inputs| {
        let mut submission = fixture.transaction(0);
        submission.sealed_transaction_inputs = inputs;
        let request = SubmitProvenTxRequest { submission: Some(submission) };
        RpcService::decode_submit_proven_tx(request, SubmissionApi::V2).unwrap_err()
    };
    let batch = |sealed_transaction_inputs| {
        let request = SubmitProvenTxBatchRequest {
            submission: Some(TransactionBatch {
                sealed_transaction_inputs,
                ..Default::default()
            }),
        };
        RpcService::decode_submit_proven_tx_batch(request, SubmissionApi::V2).unwrap_err()
    };
    let empty_ciphertext = SealedTransactionInputs { key_id: vec![1], ciphertext: vec![] };
    check(single(None), None);
    check(single(Some(empty_ciphertext.clone())), None);
    let empty_id = SealedTransactionInputs::default();
    check(single(Some(empty_id.clone())), Some(0));
    check(batch(vec![empty_ciphertext.clone(), fixture.sealed[1].clone()]), None);
    check(batch(vec![fixture.sealed[0].clone(), empty_ciphertext.clone()]), None);
    check(batch(vec![empty_id.clone(), empty_ciphertext.clone()]), Some(0));
    check(batch(vec![empty_ciphertext, empty_id]), Some(1));
}

/// Two consecutive private transactions with distinct sealed inputs.
struct Submission {
    batch: ProposedBatch,
    sealed: Vec<SealedTransactionInputs>,
}

impl Submission {
    fn new() -> Self {
        Self::expiring_at([100; 2])
    }

    fn expiring_at(expirations: [u32; 2]) -> Self {
        let chain = PartialBlockchain::default();
        let header = BlockHeader::mock(0_u32, Some(chain.peaks().hash_peaks()), None, &[]);
        let transactions = (1_u32..=2)
            .map(|i| {
                let update = TxAccountUpdate::new(
                    ACCOUNT_ID_PRIVATE_SENDER.try_into().unwrap(),
                    Word::from([i; 4]),
                    Word::from([i + 1; 4]),
                    Word::empty(),
                    AccountUpdateDetails::Private,
                )
                .unwrap();
                let logs = miden_protocol::transaction::TransactionLogs::default();
                let log_details = if update.account_id().is_public() {
                    miden_protocol::transaction::TransactionLogDetails::Public(logs)
                } else {
                    miden_protocol::transaction::TransactionLogDetails::Private(logs.commitment())
                };

                Arc::new(
                    ProvenTransaction::new(
                        update,
                        std::iter::empty::<InputNoteCommitment>(),
                        std::iter::empty::<OutputNote>(),
                        header.block_num(),
                        header.commitment(),
                        expirations[usize::from(i == 2)].into(),
                        dummy_execution_proof(),
                        log_details,
                        TransactionCodePatch::default(),
                    )
                    .unwrap(),
                )
            })
            .collect();
        let batch =
            ProposedBatch::new_unverified(transactions, header, chain, BTreeMap::new()).unwrap();
        let sealed = (1..=2)
            .map(|i| SealedTransactionInputs { key_id: vec![i], ciphertext: vec![i; 16] })
            .collect();
        Self { batch, sealed }
    }

    fn transaction(&self, index: usize) -> ProvenTransactionSubmission {
        ProvenTransactionSubmission {
            transaction: Some(self.batch.transactions()[index].as_ref().into()),
            sealed_transaction_inputs: Some(self.sealed[index].clone()),
        }
    }

    fn record(&self, index: usize) -> StoreValidatedPrivateRecordRequest {
        StoreValidatedPrivateRecordRequest {
            transaction: self.transaction(index).transaction,
            result: Some(miden_node_proto::generated::miden::processor::v1::SignedPrivateRecord {
                record: vec![u8::try_from(index).unwrap()],
                ..Default::default()
            }),
        }
    }

    fn encoded(&self, index: usize) -> Vec<u8> {
        self.record(index).encode_to_vec()
    }

    async fn submit(&self, clients: &[ValidatorClient], batch: bool) -> Result<(), Status> {
        self.submit_with_quorum(clients, batch, clients.len() as u16).await
    }

    async fn submit_with_quorum(
        &self,
        clients: &[ValidatorClient],
        batch: bool,
        quorum: u16,
    ) -> Result<(), Status> {
        self.submit_with_request_timeout(clients, batch, quorum, REQUEST_TIMEOUT).await
    }

    async fn submit_with_request_timeout(
        &self,
        clients: &[ValidatorClient],
        batch: bool,
        quorum: u16,
        request_timeout: Duration,
    ) -> Result<(), Status> {
        let records = if batch {
            vec![self.record(0), self.record(1)]
        } else {
            vec![self.record(0)]
        };
        store_records(clients, &records, request_timeout, || config(clients, quorum)).await
    }
}

#[tokio::test]
async fn validator_submission_recovers_after_connection_retirement() {
    let submission = Submission::new();
    for reason in [h2::Reason::NO_ERROR, h2::Reason::CANCEL] {
        for batch in [false, true] {
            let server = Server::new(vec![], Some(reason)).await;
            tokio::time::timeout(
                Duration::from_secs(5),
                submission.submit(std::slice::from_ref(&server.client), batch),
            )
            .await
            .unwrap()
            .unwrap();
            let expected: Vec<_> =
                (0..if batch { 2 } else { 1 }).map(|i| submission.encoded(i)).collect();
            assert_eq!(server.calls(), expected);
            server.stop().await;
        }
    }
}

#[tokio::test]
async fn validator_submission_retries_only_the_failed_transaction() {
    let submission = Submission::new();
    for batch in [false, true] {
        let healthy = Server::new(vec![], None).await;
        let responses = if batch {
            vec![Code::Ok, Code::Unavailable]
        } else {
            vec![Code::Unavailable]
        };
        let failing = Server::new(responses, None).await;
        submission
            .submit(&[healthy.client.clone(), failing.client.clone()], batch)
            .await
            .unwrap();
        let expected = (0..if batch { 2 } else { 1 })
            .map(|i| submission.encoded(i))
            .collect::<Vec<_>>();
        assert_eq!(healthy.calls(), expected);
        let mut retried = expected;
        retried.push(submission.encoded(usize::from(batch)));
        assert_eq!(failing.calls(), retried);
        healthy.stop().await;
        failing.stop().await;
    }
}

#[tokio::test]
async fn validator_application_errors_do_not_retry_and_report_missing_quorum() {
    let submission = Submission::new();
    for code in [Code::Cancelled, Code::Internal, Code::Unknown] {
        for batch in [false, true] {
            let server = Server::new(vec![code], None).await;
            let error = submission
                .submit(std::slice::from_ref(&server.client), batch)
                .await
                .unwrap_err();
            assert_eq!(error.code(), Code::Unavailable);
            assert_eq!(
                error.message(),
                "transaction validation requires 1 validator acknowledgements, received 0"
            );
            assert_eq!(server.calls(), vec![submission.encoded(0)]);
            server.stop().await;
        }
    }
}

#[tokio::test]
async fn validator_submission_stops_retrying_at_the_deadline() {
    let submission = Submission::new();
    let mut server = Server::new(vec![Code::Unavailable; 1000], None).await;
    server.client = server.client.clone().with_timeout(Duration::from_millis(100));
    let error = submission
        .submit(std::slice::from_ref(&server.client), false)
        .await
        .unwrap_err();
    assert_eq!(error.code(), Code::Unavailable);
    assert!(server.calls().len() > 1);
    assert!(server.calls().iter().all(|call| *call == submission.encoded(0)));
    server.stop().await;
}

#[tokio::test]
async fn transaction_request_timeout_must_cover_validator_processing_time() {
    let submission = Submission::new();
    for batch in [false, true] {
        let server = Server::new(vec![], None).await;
        *server.service.processing_time.lock().unwrap() = Duration::from_millis(300);
        let client = server.client.clone().with_timeout(Duration::from_secs(1));

        submission
            .submit_with_request_timeout(
                std::slice::from_ref(&client),
                batch,
                1,
                Duration::from_secs(1),
            )
            .await
            .unwrap();
        let expected: Vec<_> =
            (0..if batch { 2 } else { 1 }).map(|i| submission.encoded(i)).collect();
        assert_eq!(server.calls(), expected);

        let error = submission
            .submit_with_request_timeout(
                std::slice::from_ref(&client),
                batch,
                1,
                Duration::from_millis(100),
            )
            .await
            .unwrap_err();
        assert_eq!(error.code(), Code::Unavailable);
        server.stop().await;
    }
}

#[tokio::test]
async fn transaction_quorum_tolerates_an_unavailable_validator_and_still_submits_to_everyone() {
    let submission = Submission::new();
    for (batch, stalls) in [(false, true), (true, true), (false, false), (true, false)] {
        let first = Server::new(vec![], None).await;
        let second = Server::new(vec![], None).await;
        let stalled = Server::new(vec![Code::Unavailable], None).await;
        stalled.service.stalled.store(stalls, Ordering::SeqCst);
        // Use the normal request deadline so a cold connection can reach the stalled server.
        let clients = [first.client.clone(), stalled.client.clone(), second.client.clone()];

        tokio::time::timeout(
            Duration::from_secs(5),
            submission.submit_with_quorum(&clients, batch, 2),
        )
        .await
        .unwrap()
        .unwrap();

        let expected: Vec<_> =
            (0..if batch { 2 } else { 1 }).map(|i| submission.encoded(i)).collect();
        assert_eq!(first.calls(), expected);
        assert_eq!(second.calls(), expected);
        let calls = stalled.calls();
        assert_ne!(calls, Vec::<Vec<u8>>::new());
        if stalls {
            assert!(calls.iter().all(|call| *call == submission.encoded(0)));
        } else {
            let mut expected = vec![submission.encoded(0)];
            expected.extend((0..if batch { 2 } else { 1 }).map(|i| submission.encoded(i)));
            assert_eq!(calls, expected);
        }
        stalled.shutdown.cancel();
        stalled.task.abort();
        first.stop().await;
        second.stop().await;
    }
}

#[tokio::test]
async fn transaction_submission_fails_below_quorum() {
    let submission = Submission::new();
    for batch in [false, true] {
        let healthy = Server::new(vec![], None).await;
        let first = Server::new(vec![Code::InvalidArgument], None).await;
        let second = Server::new(vec![Code::InvalidArgument], None).await;
        let clients = [first.client.clone(), healthy.client.clone(), second.client.clone()];

        let error = submission.submit_with_quorum(&clients, batch, 2).await.unwrap_err();

        assert_eq!(error.code(), Code::InvalidArgument);
        assert_eq!(error.message(), "invalid transaction inputs");
        assert_eq!(healthy.calls().len(), if batch { 2 } else { 1 });
        assert_eq!(first.calls(), vec![submission.encoded(0)]);
        assert_eq!(second.calls(), vec![submission.encoded(0)]);
        healthy.stop().await;
        first.stop().await;
        second.stop().await;
    }
}

#[tokio::test]
async fn batch_quorum_requires_the_same_validators_to_validate_every_transaction() {
    let submission = Submission::new();
    let first = Server::new(vec![], None).await;
    let second = Server::new(vec![Code::Ok, Code::InvalidArgument], None).await;
    let third = Server::new(vec![Code::InvalidArgument], None).await;

    let error = submission
        .submit_with_quorum(
            &[first.client.clone(), second.client.clone(), third.client.clone()],
            true,
            2,
        )
        .await
        .unwrap_err();

    assert_eq!(error.code(), Code::InvalidArgument);
    assert_eq!(error.message(), "invalid transaction inputs");
    assert_eq!(first.calls(), vec![submission.encoded(0), submission.encoded(1)]);
    assert_eq!(second.calls(), vec![submission.encoded(0), submission.encoded(1)]);
    assert_eq!(third.calls(), vec![submission.encoded(0)]);
    first.stop().await;
    second.stop().await;
    third.stop().await;
}

#[tokio::test]
async fn submission_rejections_preserve_the_validator_status_and_message() {
    let submission = Submission::new();
    for batch in [false, true] {
        for codes in [
            [Code::InvalidArgument, Code::InvalidArgument],
            [Code::FailedPrecondition, Code::FailedPrecondition],
            [Code::FailedPrecondition, Code::InvalidArgument],
        ] {
            let first = Server::new(vec![codes[0]], None).await;
            let second = Server::new(vec![codes[1]], None).await;
            let error = submission
                .submit_with_quorum(&[first.client.clone(), second.client.clone()], batch, 2)
                .await
                .unwrap_err();
            assert_eq!(error.code(), codes[0]);
            assert_eq!(
                error.message(),
                match codes[0] {
                    Code::FailedPrecondition =>
                        "re-fetch the encryption key and seal the inputs again",
                    _ => "invalid transaction inputs",
                }
            );
            assert_eq!(first.calls(), vec![submission.encoded(0)]);
            assert_eq!(second.calls(), vec![submission.encoded(0)]);
            first.stop().await;
            second.stop().await;
        }
    }
}

#[tokio::test]
async fn a_rejection_does_not_override_a_possible_or_successful_quorum() {
    let submission = Submission::new();
    for (batch, code) in [
        (false, Code::InvalidArgument),
        (true, Code::InvalidArgument),
        (false, Code::FailedPrecondition),
        (true, Code::FailedPrecondition),
    ] {
        for available in [false, true] {
            let rejecting = Server::new(vec![code], None).await;
            let healthy = Server::new(vec![], None).await;
            let mut other = Server::new(vec![], None).await;
            other.service.stalled.store(!available, Ordering::SeqCst);
            other.client = other.client.clone().with_timeout(Duration::from_millis(100));
            let result = submission
                .submit_with_quorum(
                    &[rejecting.client.clone(), healthy.client.clone(), other.client.clone()],
                    batch,
                    2,
                )
                .await;
            if available {
                result.unwrap();
            } else {
                assert_eq!(result.unwrap_err().code(), Code::Unavailable);
            }
            rejecting.stop().await;
            healthy.stop().await;
            other.shutdown.cancel();
            other.task.abort();
        }
    }
}

#[rstest::rstest]
#[case::single(false)]
#[case::batch(true)]
#[tokio::test]
async fn quorum_tracks_changes_while_validators_are_processing(#[case] batch: bool) {
    use std::cell::Cell;

    let first = Server::new(vec![], None).await;
    let second = Server::new(vec![Code::InvalidArgument; 2], None).await;
    let clients = [first.client.clone(), second.client.clone()];
    let submission = Submission::new();
    let mut records = vec![submission.record(0)];
    if batch {
        records.push(submission.record(1));
    }
    for (before, after) in [(1, 2), (2, 1)] {
        let quorum = Cell::new(before);
        let mut submission = Box::pin(store_records(&clients, &records, REQUEST_TIMEOUT, || {
            config(&clients, quorum.get())
        }));
        assert!(futures::poll!(&mut submission).is_pending());
        quorum.set(after);
        assert_eq!(submission.await.is_ok(), after == 1);
    }
    first.task.abort();
    second.task.abort();
}

#[derive(Clone, Default)]
struct ReplayProbe {
    pause: Arc<Mutex<Option<Arc<tokio::sync::Barrier>>>>,
    genesis: Word,
    events: Arc<Mutex<Vec<&'static str>>>,
    fail: Arc<AtomicBool>,
}

#[tonic::async_trait]
impl wire::private_processor_service_server::PrivateProcessorService for ReplayProbe {
    async fn process_private_transaction(
        &self,
        request: Request<wire::ProcessPrivateTransactionRequest>,
    ) -> tonic::Result<Response<wire::ProcessPrivateTransactionResponse>> {
        let submission = request.into_inner().submission.unwrap();
        if submission.sealed_transaction_inputs.unwrap().key_id == [0] {
            return Err(Status::failed_precondition("Unknown encryption key"));
        }
        let pause = self.pause.lock().unwrap().take();
        if let Some(barrier) = pause {
            barrier.wait().await;
            barrier.wait().await;
        }
        let mut events = self.events.lock().unwrap();
        events.push("process");
        if self.fail.load(Ordering::SeqCst) {
            return Err(Status::unavailable("connection interrupted"));
        }
        let tx = submission.transaction.unwrap().decode_and_build_unchecked().unwrap();
        Ok(Response::new(wire::ProcessPrivateTransactionResponse {
            result: Some(miden_node_private_record::test_signed_record(&tx, self.genesis, 1, 1)),
        }))
    }

    async fn status(
        &self,
        _: Request<wire::StatusRequest>,
    ) -> tonic::Result<Response<wire::StatusResponse>> {
        Err(Status::unimplemented("unused"))
    }

    async fn get_transaction_encryption_key(
        &self,
        _: Request<wire::GetTransactionEncryptionKeyRequest>,
    ) -> tonic::Result<Response<wire::GetTransactionEncryptionKeyResponse>> {
        Err(Status::unimplemented("unused"))
    }
}

async fn check_expired_replays(
    store: &mut crate::tests::TestStore,
    clients: &ValidatorClients,
    probe: &ReplayProbe,
) {
    for (field, message) in [
        ("transaction", "missing transaction"),
        ("expiration_block_num", "missing transaction expiration"),
    ] {
        let mut missing = Submission::new().record(0);
        if field == "transaction" {
            missing.transaction = None;
        } else {
            missing.transaction.as_mut().unwrap().expiration_block_num = None;
        }
        let v1 = super::store_records(&store.state, clients, std::slice::from_ref(&missing))
            .await
            .unwrap_err()
            .into_v1_status();
        assert_eq!(v1.code(), Code::InvalidArgument);
        assert_eq!(v1.message(), message);
        let status = super::store_records(&store.state, clients, &[missing])
            .await
            .unwrap_err()
            .into_v2_status();
        assert_eq!(status.code(), Code::InvalidArgument);
        assert_eq!(crate::tests::error_info(&status, "INVALID_REQUEST").metadata["field"], field);
        let rich = tonic_types::pb::Status::decode(status.details()).unwrap();
        let violation = rich
            .details
            .iter()
            .find(|detail| detail.type_url == "type.googleapis.com/google.rpc.BadRequest")
            .unwrap();
        let details = tonic_types::pb::BadRequest::decode(violation.value.as_slice()).unwrap();
        let [violation] = details.field_violations.as_slice() else {
            panic!("expected one field violation")
        };
        assert_eq!(violation.field, field);
        assert_eq!(violation.description, "Provide a valid value for this field.");
    }
    for (batch, index) in [(false, 0), (true, 0), (true, 1)] {
        let expiration = store.state.committed_tip().as_u32() + 1;
        let mut expirations = [expiration + 10; 2];
        expirations[index] = expiration;
        let submission = Submission::expiring_at(expirations);
        let cache = super::EncryptionKeyCache::default();
        let state = Arc::clone(&store.state);
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        *probe.pause.lock().unwrap() = Some(Arc::clone(&barrier));
        let submit = async {
            if batch {
                super::submit_batch_to_validators(
                    &state,
                    clients,
                    &submission.batch,
                    &submission.sealed,
                    &cache,
                )
                .await
            } else {
                super::submit_tx_to_validators(&state, clients, &submission.transaction(0), &cache)
                    .await
            }
        };
        let advance = async {
            barrier.wait().await;
            store.commit_empty_block().await;
            store.commit_empty_block().await;
            barrier.wait().await;
        };
        let (result, ()) = Box::pin(tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(submit, advance)
        }))
        .await
        .unwrap();
        let error = result.unwrap_err().into_v2_status();
        assert_eq!(error.code(), Code::FailedPrecondition);
        let info = crate::tests::error_info(&error, "TRANSACTION_EXPIRED");
        assert_eq!(info.metadata["expirationBlock"], expiration.to_string());
        assert_eq!(info.metadata["expirationLimit"], (expiration + 1).to_string());
    }
}

async fn check_key_rotation(
    state: &super::State,
    clients: &ValidatorClients,
    submission: &Submission,
    cache: &super::EncryptionKeyCache,
) {
    let mut retired = submission.transaction(0);
    retired.sealed_transaction_inputs.as_mut().unwrap().key_id = vec![0];
    let get = |id| {
        cache.get_or_refresh(move || async move {
            Ok(super::proto::submission::TransactionEncryptionKey {
                key_id: vec![id],
                ..Default::default()
            })
        })
    };
    assert_eq!(get(0).await.unwrap().key_id, [0]);
    let err = super::submit_tx_to_validators(state, clients, &retired, cache)
        .await
        .unwrap_err();
    assert_eq!(err.into_v1_status().code(), Code::FailedPrecondition);
    assert_eq!(get(1).await.unwrap().key_id, [1]);
}

#[expect(deprecated, reason = "Transport tests use the raw processor service.")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn replay_runs_once_per_submission_before_fan_out() {
    let mut store = crate::tests::TestStore::start().await;
    let first = Server::new(vec![], None).await;
    let second = Server::new(vec![], None).await;
    *first.service.identity.lock().unwrap() = Some(SigningKey::read_from_bytes(&[7; 32]).unwrap());
    let probe = ReplayProbe {
        genesis: store.genesis_commitment(),
        ..ReplayProbe::default()
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap()).parse().unwrap();
    let stop = CancellationToken::new();
    let server = tokio::spawn(
        tonic::transport::Server::builder()
            .add_service(
                wire::private_processor_service_server::PrivateProcessorServiceServer::new(
                    probe.clone(),
                ),
            )
            .serve_with_incoming_shutdown(
                miden_node_utils::grpc::tcp_incoming(listener),
                stop.clone().cancelled_owned(),
            ),
    );
    let processor =
        miden_node_block_producer::Processor::new(url, Duration::from_secs(5), 1024).unwrap();
    let clients = ValidatorClients::new(
        processor,
        vec![first.client.clone(), second.client.clone()],
        REQUEST_TIMEOUT,
    )
    .unwrap();
    let submission = Submission::new();
    let cache = super::EncryptionKeyCache::default();
    check_key_rotation(&store.state, &clients, &submission, &cache).await;
    super::submit_tx_to_validators(&store.state, &clients, &submission.transaction(0), &cache)
        .await
        .unwrap();
    super::submit_batch_to_validators(
        &store.state,
        &clients,
        &submission.batch,
        &submission.sealed,
        &cache,
    )
    .await
    .unwrap();
    assert_eq!(*probe.events.lock().unwrap(), ["process"; 3]);
    assert_eq!(first.calls().len(), 3);
    assert_eq!(first.calls(), second.calls());
    probe.events.lock().unwrap().clear();
    assert_ne!(first.calls()[0], first.calls()[1]);
    let replica = &clients.processor;
    let mut fresh = submission.transaction(0);
    fresh
        .transaction
        .as_mut()
        .unwrap()
        .expiration_block_num
        .as_mut()
        .unwrap()
        .block_num += 1;
    let (a, b) = tokio::join!(replica.process(fresh.clone()), replica.process(fresh),);
    assert_ne!(a.unwrap(), b.unwrap());
    probe.events.lock().unwrap().clear();
    probe.fail.store(true, Ordering::SeqCst);
    let failure = replica.process(submission.transaction(0)).await.unwrap_err();
    assert_eq!(failure.code(), Code::Unavailable);
    assert_eq!(*probe.events.lock().unwrap(), ["process"]);
    probe.fail.store(false, Ordering::SeqCst);
    check_expired_replays(&mut store, &clients, &probe).await;
    assert_eq!(first.calls().len(), 3);
    assert_eq!(second.calls().len(), 3);
    stop.cancel();
    server.await.unwrap().unwrap();
    first.stop().await;
    second.stop().await;
}
