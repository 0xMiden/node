//! The HTTP server.

use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use axum::Router;
use axum::http::StatusCode;
use axum::routing::{get, post};
use miden_node_tracing::http::{HttpMakeSpan, http_trace_layer};
use miden_node_tracing::info;
use miden_node_utils::shutdown::CancellationToken;
use tokio::net::TcpListener;
use tower_http::timeout::TimeoutLayer;

use crate::db::FundingDatabase;
use crate::status::StatusSnapshot;

mod request_funds;
mod status;

// FUNDING SERVICE HTTP SERVER
// ================================================================================================

/// Path of the status endpoint.
const STATUS_PATH: &str = "/status";

/// Path of the funding endpoint.
const REQUEST_FUNDS_PATH: &str = "/request-funds";

/// The state the handlers share.
#[derive(Clone)]
pub(crate) struct FundingState {
    /// Durable storage for accepted funding notes.
    pub(crate) database: Arc<FundingDatabase>,
    pub(crate) status: StatusSnapshot,
}

/// The HTTP service of the funding service.
pub struct FundingServer {
    state: FundingState,
    request_timeout: Duration,
    trust_trace_context: bool,
}

impl FundingServer {
    pub(crate) fn new(
        database: Arc<FundingDatabase>,
        status: StatusSnapshot,
        request_timeout: Duration,
        trust_trace_context: bool,
    ) -> Self {
        Self {
            state: FundingState { database, status },
            request_timeout,
            trust_trace_context,
        }
    }

    /// Starts the HTTP server on the given listener.
    pub async fn serve(
        self,
        listener: TcpListener,
        shutdown: CancellationToken,
    ) -> anyhow::Result<()> {
        let endpoint = listener
            .local_addr()
            .context("failed to read the funding service listen address")?;
        info!(
            "Funding service HTTP API listening",
            service.name = "miden-funding-service",
            service.version = env!("CARGO_PKG_VERSION"),
            funding_service.listen = endpoint.to_string()
        );

        axum::serve(listener, self.router())
            .with_graceful_shutdown(shutdown.cancelled_owned())
            .await
            .context("failed to serve the funding service HTTP API")
    }

    /// Builds the router of the API.
    fn router(self) -> Router {
        Router::new()
            .route(STATUS_PATH, get(status::status))
            .route(REQUEST_FUNDS_PATH, post(request_funds::request_funds))
            // The server cancels a handler which runs longer than the timeout. The client then
            // receives the status code 408.
            .layer(TimeoutLayer::with_status_code(
                StatusCode::REQUEST_TIMEOUT,
                self.request_timeout,
            ))
            .layer(http_trace_layer().make_span_with(HttpMakeSpan {
                trust_trace_context: self.trust_trace_context,
            }))
            .with_state(self.state)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use axum::body::Body;
    use axum::http::{HeaderMap, Request};
    use miden_node_utils::http::Client;
    use miden_protocol::Word;
    use miden_protocol::asset::{AssetId, FungibleAsset};
    use opentelemetry::trace::SpanKind;
    use tower::ServiceExt;

    use super::*;
    use crate::test_utils::telemetry::{Telemetry, attribute};

    const TRACEPARENT: &str = "00-11111111111111111111111111111111-2222222222222222-01";

    /// Builds handler state backed by a temporary database.
    pub(crate) async fn test_state(max_amount: u64) -> (tempfile::TempDir, FundingState) {
        let fee_faucet_id = FungibleAsset::mock_issuer();
        let status =
            StatusSnapshot::new(fee_faucet_id, crate::test_utils::test_native_asset(), max_amount);
        let directory = tempfile::tempdir().unwrap();
        let database = FundingDatabase::bootstrap(
            &directory.path().join(crate::lifecycle::DATABASE_FILENAME),
            crate::db::DatabaseIdentity {
                genesis_commitment: Word::from([1u32; 4]),
                funding_account_id: status.account_id(),
                fee_asset_id: AssetId::new_fungible(fee_faucet_id),
            },
        )
        .await
        .unwrap();

        (directory, FundingState { database: Arc::new(database), status })
    }

    pub(crate) fn test_router(state: FundingState) -> Router {
        test_server(state, false).router()
    }

    fn test_server(state: FundingState, trust_trace_context: bool) -> FundingServer {
        FundingServer::new(
            state.database,
            state.status,
            Duration::from_secs(1),
            trust_trace_context,
        )
    }

    #[rstest::rstest]
    #[case::untrusted(false, TRACEPARENT, false)]
    #[case::trusted(true, TRACEPARENT, true)]
    #[case::malformed(true, "invalid", false)]
    #[tokio::test]
    async fn status_is_served_as_json_on_its_route(
        #[case] trust_trace_context: bool,
        #[case] traceparent: &str,
        #[case] remote_parent: bool,
    ) {
        let (telemetry, _guard) = Telemetry::capture();
        let (_directory, state) = test_state(500).await;

        let response = test_server(state, trust_trace_context)
            .router()
            .oneshot(
                Request::get(STATUS_PATH)
                    .header("traceparent", traceparent)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers().get("content-type").unwrap(), "application/json");
        drop(response);
        let server = telemetry.span("GET /status");
        assert_eq!(server.span_kind, SpanKind::Server);
        assert_eq!(server.parent_span_is_remote, remote_parent);
        if remote_parent {
            assert_eq!(
                server.span_context.trace_id().to_string(),
                "11111111111111111111111111111111"
            );
            assert_eq!(server.parent_span_id.to_string(), "2222222222222222");
        }
        assert_eq!(attribute(&server, "http.response.status_code"), Some(200_i64.into()));
    }

    #[tokio::test]
    async fn http_client_records_a_local_span() {
        let (telemetry, _guard) = Telemetry::capture();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let shutdown = CancellationToken::new();
        let router = Router::new().route(
            "/",
            get(async |headers: HeaderMap| {
                assert!(!headers.contains_key("traceparent"));
                StatusCode::NO_CONTENT
            }),
        );
        let server = axum::serve(listener, router)
            .with_graceful_shutdown(shutdown.clone().cancelled_owned());
        let task = tokio::spawn(server.into_future());
        Client::new()
            .get(format!("http://{address}/"))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .bytes()
            .await
            .unwrap();
        shutdown.cancel();
        task.await.unwrap().unwrap();

        let client = telemetry.span("GET");
        assert_eq!(client.span_kind, SpanKind::Client);
        assert_eq!(attribute(&client, "http.response.status_code"), Some(204_i64.into()));
    }

    /// A malformed account ID must be rejected before persistence.
    #[tokio::test]
    async fn a_malformed_account_id_is_rejected() {
        let (_directory, state) = test_state(500).await;
        let database = Arc::clone(&state.database);

        let response = test_router(state)
            .oneshot(
                Request::post(REQUEST_FUNDS_PATH)
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"account_id":"not hex","amount":1}"#))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(database.pending_requests(1.try_into().unwrap()).await.unwrap(), []);
    }
}
