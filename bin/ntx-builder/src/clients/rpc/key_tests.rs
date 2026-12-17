use std::convert::Infallible;
use std::future::pending;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use futures::future::BoxFuture;
use miden_node_proto::domain::encryption::{
    TransactionEncryptionKeyInfo,
    TransactionEncryptionScheme,
};
use miden_node_proto::generated::miden::node::v2::{
    GetTransactionEncryptionKeyRequest,
    GetTransactionEncryptionKeyResponse,
};
use miden_node_proto::generated::submission::{TransactionEncryptionKey, ValidatorKeyAttestation};
use miden_protocol::Word;
use miden_protocol::crypto::dsa::ecdsa_k256_keccak::SigningKey;
use miden_protocol::crypto::dsa::eddsa_25519_sha512::KeyExchangeKey;
use miden_protocol::utils::serde::{Deserializable, Serializable};
use rstest::rstest;
use tokio::net::TcpListener;
use tokio::sync::Notify;
use tokio::time::{self, Instant};
use tokio_stream::wrappers::TcpListenerStream;
use tonic::body::Body;
use tonic::codegen::http;
use tonic::server::{Grpc, NamedService, UnaryService};
use tonic::{Request, Response, Status};
use tonic_prost::ProstCodec;
use tower::Service;

use super::{RpcClient, ValidatorPublicKey};

#[derive(Clone)]
struct KeyRpc {
    reply: Option<Result<GetTransactionEncryptionKeyResponse, Status>>,
    calls: Arc<AtomicUsize>,
    waiting: Arc<Notify>,
}

impl NamedService for KeyRpc {
    const NAME: &'static str = "miden.node.v2.NodeService";
}

impl Service<http::Request<Body>> for KeyRpc {
    type Response = http::Response<Body>;
    type Error = Infallible;
    type Future = BoxFuture<'static, Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: http::Request<Body>) -> Self::Future {
        assert_eq!(request.uri().path(), "/miden.node.v2.NodeService/GetTransactionEncryptionKey");
        let service = self.clone();
        Box::pin(async move { Ok(Grpc::new(ProstCodec::default()).unary(service, request).await) })
    }
}

impl UnaryService<GetTransactionEncryptionKeyRequest> for KeyRpc {
    type Response = GetTransactionEncryptionKeyResponse;
    type Future = BoxFuture<'static, Result<Response<Self::Response>, Status>>;

    fn call(&mut self, _: Request<GetTransactionEncryptionKeyRequest>) -> Self::Future {
        let attempt = self.calls.fetch_add(1, Ordering::Relaxed);
        let reply = self.reply.clone();
        let waiting = self.waiting.clone();
        Box::pin(async move {
            if attempt == 0 {
                return Err(Status::unavailable("validator starting"));
            }
            waiting.notify_one();
            match reply {
                Some(reply) => reply.map(Response::new),
                None => pending().await,
            }
        })
    }
}

async fn start_server(
    reply: Option<Result<GetTransactionEncryptionKeyResponse, Status>>,
    trusted: Vec<ValidatorPublicKey>,
) -> (RpcClient, KeyRpc, tokio::task::JoinHandle<()>) {
    let service = KeyRpc {
        reply,
        calls: Arc::default(),
        waiting: Arc::default(),
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let client = RpcClient::new(
        format!("http://{address}").parse().unwrap(),
        Word::default(),
        trusted,
        Duration::from_mins(11),
        Duration::from_millis(1),
        Duration::from_millis(1),
        miden_node_utils::grpc::DEFAULT_MAX_DECODING_MESSAGE_SIZE,
    )
    .unwrap();
    let rpc = service.clone();
    let server = tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(rpc)
            .serve_with_incoming(TcpListenerStream::new(listener))
            .await
            .unwrap();
    });
    (client, service, server)
}

#[rstest]
#[case::trusted(true)]
#[case::untrusted(false)]
#[tokio::test]
async fn startup_retries_unavailable_and_verifies_returned_key(#[case] trusted: bool) {
    let signer = SigningKey::read_from_bytes(&[7; 32]).unwrap();
    let info = TransactionEncryptionKeyInfo {
        scheme: TransactionEncryptionScheme::X25519XChaCha20Poly1305,
        key_id: vec![1],
        public_key: KeyExchangeKey::read_from_bytes(&[7; 32]).unwrap().public_key().to_bytes(),
        next_key: None,
    };
    let key = TransactionEncryptionKey {
        scheme: info.scheme.as_i32(),
        attestations: vec![ValidatorKeyAttestation {
            validator_public_key: Some(signer.public_key().into()),
            signature: Some(signer.sign(info.attestation_commitment(Word::default())).into()),
        }],
        key_id: info.key_id,
        public_key: info.public_key,
        next_key: None,
    };
    let trusted_signer = if trusted {
        signer
    } else {
        SigningKey::read_from_bytes(&[8; 32]).unwrap()
    };
    let response = GetTransactionEncryptionKeyResponse { key: Some(key) };
    let (client, rpc, server) =
        start_server(Some(Ok(response)), vec![trusted_signer.public_key()]).await;
    let result = time::timeout(Duration::from_secs(5), client.initialize_sealer()).await.unwrap();

    if trusted {
        result.unwrap();
        assert_eq!(client.sealer().await.unwrap().key_id(), &[1]);
    } else {
        let error = result.unwrap_err();
        assert_eq!(error.downcast_ref::<Status>().unwrap().code(), tonic::Code::FailedPrecondition);
    }
    assert_eq!(rpc.calls.load(Ordering::Relaxed), 2);
    server.abort();
}

#[rstest]
#[case::unavailable(Some(Err(Status::unavailable("validator starting"))))]
#[case::in_flight(None)]
#[tokio::test]
async fn startup_deadline_bounds_the_key_lookup(
    #[case] reply: Option<Result<GetTransactionEncryptionKeyResponse, Status>>,
) {
    let (client, rpc, server) = start_server(reply, vec![]).await;
    let start = Instant::now();
    let startup = tokio::spawn(async move { client.initialize_sealer().await });
    time::timeout(Duration::from_secs(5), rpc.waiting.notified()).await.unwrap();
    time::pause();
    let remaining = Duration::from_secs(599).checked_sub(start.elapsed()).unwrap();
    time::advance(remaining).await;
    assert!(!startup.is_finished());
    time::advance(Duration::from_secs(2)).await;

    let error = startup.await.unwrap().unwrap_err();
    assert!(error.to_string().contains("10 minutes"));
    assert!(start.elapsed() < Duration::from_secs(602));
    assert!(rpc.calls.load(Ordering::Relaxed) >= 2);
    server.abort();
}
