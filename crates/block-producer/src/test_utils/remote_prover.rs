use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use miden_node_proto::generated::miden::remote_prover::v1::{ProveRequest, ProveResponse};
use miden_node_proto::server::miden_remote_prover_v1_prover_service;
use tonic::Code;
use url::Url;

/// A remote prover that records its requests and answers them with scripted responses.
///
/// Responses are returned in order. A request beyond the script is rejected as an invalid
/// argument.
pub struct MockRemoteProver {
    url: Url,
    service: Service,
    task: tokio::task::JoinHandle<()>,
}

impl MockRemoteProver {
    pub async fn start(responses: Vec<Result<ProveResponse, Code>>) -> Self {
        Self::start_delayed(Duration::ZERO, responses).await
    }

    /// Starts a prover that waits for `delay` before answering each request.
    pub async fn start_delayed(
        delay: Duration,
        responses: Vec<Result<ProveResponse, Code>>,
    ) -> Self {
        let service = Service {
            delay,
            requests: Arc::default(),
            responses: Arc::new(Mutex::new(responses.into())),
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap()).parse().unwrap();
        let handler = service.clone();
        let task = tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(miden_remote_prover_v1_prover_service::service(handler))
                .serve_with_incoming(miden_node_utils::grpc::tcp_incoming(listener))
                .await
                .unwrap();
        });
        Self { url, service, task }
    }

    pub fn url(&self) -> Url {
        self.url.clone()
    }

    /// Returns the requests received so far, in arrival order.
    pub fn requests(&self) -> Vec<ProveRequest> {
        self.service.requests.lock().unwrap().clone()
    }
}

impl Drop for MockRemoteProver {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[derive(Clone)]
struct Service {
    delay: Duration,
    requests: Arc<Mutex<Vec<ProveRequest>>>,
    responses: Arc<Mutex<VecDeque<Result<ProveResponse, Code>>>>,
}

#[tonic::async_trait]
impl miden_remote_prover_v1_prover_service::Prove for Service {
    type Input = ProveRequest;
    type Output = ProveResponse;

    fn decode(request: ProveRequest) -> tonic::Result<Self::Input> {
        Ok(request)
    }

    fn encode(response: Self::Output) -> tonic::Result<ProveResponse> {
        Ok(response)
    }

    async fn handle(
        &self,
        request: Self::Input,
        _: &tonic::metadata::MetadataMap,
        _: &tonic::codegen::http::Extensions,
    ) -> tonic::Result<Self::Output> {
        self.requests.lock().unwrap().push(request);
        tokio::time::sleep(self.delay).await;
        self.responses
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(Err(Code::InvalidArgument))
            .map_err(|code| tonic::Status::new(code, "prover rejected request"))
    }
}
