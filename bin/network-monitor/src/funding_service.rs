//! Polls the funding service's status endpoint for account and native asset information.

use std::time::Duration;

use miden_node_tracing::Span;
use miden_node_utils::clap::HumanDuration;
use miden_node_utils::http::Client;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::service::{Service, check_span, endpoint};
use crate::status::{FundingStatusDetails, ServiceDetails, ServiceStatus};

/// The account state reported by the funding service's `GET /status` endpoint.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct FundingStatusResponse {
    pub version: String,
    pub account_id: String,
    pub native_asset: NativeAsset,
    pub balance: u64,
    pub chain_tip: u32,
    pub max_amount: u64,
    pub verification_base_fee: u32,
    /// Absent when the funding service predates backlog reporting.
    #[serde(default)]
    pub backlog: Option<FundingBacklog>,
    /// Absent when no request has been delivered or the funding service predates delivery
    /// reporting.
    #[serde(default)]
    pub last_delivery: Option<LastDelivery>,
}

/// The requests the funding service has accepted but not yet delivered.
///
/// Waiting times are measured by the funding service's clock, so they do not depend on the
/// monitor's clock being synchronized with it.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct FundingBacklog {
    /// Undelivered requests, including those in the transaction awaiting confirmation.
    pub requests: u64,
    /// Undelivered requests in the transaction awaiting confirmation.
    pub in_flight: u64,
    /// Total amount of the undelivered requests, in base units.
    pub amount: u64,
    /// How long the oldest undelivered request has waited, in seconds.
    pub oldest_wait_secs: Option<u64>,
}

/// The funding service's most recent delivery.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct LastDelivery {
    pub committed_in_block: u32,
    /// How long ago the funding service recorded the commitment, in seconds.
    pub age_secs: u64,
}

/// Metadata for the native asset distributed by the funding service.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct NativeAsset {
    pub asset_id: String,
    pub symbol: String,
    pub decimals: u8,
    pub name: String,
}

/// Checks funding service availability and delivery progress without requesting funds.
///
/// The service is unhealthy when its status endpoint fails or when a request has waited for
/// delivery longer than `backlog_unhealthy_after`. An empty backlog is healthy however long ago the
/// last delivery was, because no transaction is expected then.
pub struct FundingService {
    url: Url,
    client: Client,
    interval: Duration,
    request_timeout: Duration,
    backlog_unhealthy_after: Duration,
}

impl FundingService {
    pub fn new(
        url: Url,
        interval: Duration,
        request_timeout: Duration,
        backlog_unhealthy_after: Duration,
    ) -> Self {
        Self {
            url,
            client: Client::new(),
            interval,
            request_timeout,
            backlog_unhealthy_after,
        }
    }

    /// Describes a backlog whose oldest request has waited past the threshold, if it has.
    fn stalled_backlog(&self, status: &FundingStatusResponse) -> Option<String> {
        let wait = Duration::from_secs(status.backlog.as_ref()?.oldest_wait_secs?);
        (wait > self.backlog_unhealthy_after).then(|| {
            format!(
                "the oldest funding request has waited {} for delivery, longer than the {} limit; \
                 funding transactions are not committing",
                HumanDuration::from(wait),
                HumanDuration::from(self.backlog_unhealthy_after),
            )
        })
    }

    async fn fetch_status(&self) -> anyhow::Result<FundingStatusResponse> {
        Ok(self
            .client
            .get(self.url.join("status")?)
            .timeout(self.request_timeout)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?)
    }
}

impl Service for FundingService {
    fn name(&self) -> &'static str {
        "Funding Service"
    }

    fn interval(&self) -> Duration {
        self.interval
    }

    fn initial_status(&self) -> ServiceStatus {
        ServiceStatus::unknown(
            self.name(),
            ServiceDetails::FundingStatus(FundingStatusDetails {
                url: self.url.to_string(),
                status: None,
            }),
        )
    }

    fn check_span(&self) -> Span {
        check_span!(self.name(), endpoint(&self.url))
    }

    async fn check(&mut self) -> ServiceStatus {
        let mut details = FundingStatusDetails { url: self.url.to_string(), status: None };
        match self.fetch_status().await {
            Ok(status) => {
                let stalled = self.stalled_backlog(&status);
                details.status = Some(status);
                let details = ServiceDetails::FundingStatus(details);
                match stalled {
                    Some(error) => ServiceStatus::unhealthy(self.name(), error, details),
                    None => ServiceStatus::healthy(self.name(), details),
                }
            },
            Err(error) => ServiceStatus::unhealthy(
                self.name(),
                format!("{error:#}"),
                ServiceDetails::FundingStatus(details),
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use axum::Router;
    use axum::http::StatusCode;
    use axum::routing::get;
    use tokio::sync::watch;

    use super::*;
    use crate::status::Status;

    const RESPONSE: &str = r#"{
        "version": "1.2.3",
        "account_id": "0x1234",
        "native_asset": {"asset_id": "0xabcd", "symbol": "MIDEN", "decimals": 6, "name": "Miden"},
        "balance": 0,
        "chain_tip": 42,
        "max_amount": 1000000000,
        "verification_base_fee": 7
    }"#;

    /// The backlog wait after which the funding service is reported unhealthy.
    const LIMIT: Duration = Duration::from_mins(5);

    /// A status response that reports a backlog whose oldest request has waited `oldest_wait`.
    fn response_with_backlog(oldest_wait: Option<Duration>) -> String {
        let mut response: serde_json::Value = serde_json::from_str(RESPONSE).unwrap();
        response["backlog"] = serde_json::json!({
            "requests": u64::from(oldest_wait.is_some()),
            "in_flight": 0,
            "amount": if oldest_wait.is_some() { 1_000 } else { 0 },
            "oldest_wait_secs": oldest_wait.map(|wait| wait.as_secs()),
        });
        response["last_delivery"] =
            serde_json::json!({ "committed_in_block": 40, "age_secs": 3_600 });
        response.to_string()
    }

    #[tokio::test]
    async fn funding_status_handles_failures_and_recovers() {
        let (tx, rx) = watch::channel((StatusCode::OK, RESPONSE));
        let app = Router::new().route(
            "/status",
            get(move || {
                let response = *rx.borrow();
                async move { response }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let mut service =
            FundingService::new(url.clone(), Duration::from_secs(1), Duration::from_secs(5), LIMIT);

        let initial = service.initial_status();
        assert_eq!(initial.status, Status::Unknown);
        let ServiceDetails::FundingStatus(details) = initial.details else {
            panic!("expected funding details")
        };
        assert_eq!(details.url, url.as_str());
        assert!(details.status.is_none());

        for (http_status, body, expected) in [
            (StatusCode::OK, RESPONSE, Status::Healthy),
            (StatusCode::SERVICE_UNAVAILABLE, RESPONSE, Status::Unhealthy),
            (StatusCode::OK, "not json", Status::Unhealthy),
            (StatusCode::OK, "{}", Status::Unhealthy),
            (StatusCode::OK, RESPONSE, Status::Healthy),
        ] {
            tx.send_replace((http_status, body));
            let status = service.check().await;
            assert_eq!(status.status, expected);
            assert_eq!(status.error.is_none(), expected == Status::Healthy);
            let ServiceDetails::FundingStatus(details) = status.details else {
                panic!("expected funding details")
            };
            assert_eq!(details.url, url.as_str());
            if expected == Status::Healthy {
                let status = details.status.unwrap();
                assert_eq!(status.version, "1.2.3");
                assert_eq!(status.account_id, "0x1234");
                assert_eq!(status.native_asset.asset_id, "0xabcd");
                assert_eq!(status.native_asset.symbol, "MIDEN");
                assert_eq!(status.native_asset.decimals, 6);
                assert_eq!(status.native_asset.name, "Miden");
                assert_eq!(status.balance, 0);
                assert_eq!(status.chain_tip, 42);
                assert_eq!(status.max_amount, 1_000_000_000);
                assert_eq!(status.verification_base_fee, 7);
            } else {
                assert!(details.status.is_none());
            }
        }
        server.abort();
    }

    #[tokio::test]
    async fn a_request_waiting_past_the_limit_makes_the_service_unhealthy() {
        let (tx, rx) = watch::channel(String::new());
        let app = Router::new().route(
            "/status",
            get(move || {
                let response = rx.borrow().clone();
                async move { response }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let mut service =
            FundingService::new(url, Duration::from_secs(1), Duration::from_secs(5), LIMIT);

        // An idle service stays healthy however long ago it last delivered.
        for (oldest_wait, expected) in [
            (None, Status::Healthy),
            (Some(LIMIT), Status::Healthy),
            (Some(LIMIT + Duration::from_secs(1)), Status::Unhealthy),
            (Some(Duration::from_secs(1)), Status::Healthy),
        ] {
            tx.send_replace(response_with_backlog(oldest_wait));
            let status = service.check().await;
            assert_eq!(status.status, expected, "oldest wait {oldest_wait:?}");
            if expected == Status::Unhealthy {
                let error = status.error.unwrap();
                assert!(error.contains("5m 1s"), "got: {error}");
            }
            // The card keeps the reported state while unhealthy.
            let ServiceDetails::FundingStatus(details) = status.details else {
                panic!("expected funding details")
            };
            let backlog = details.status.unwrap().backlog.unwrap();
            assert_eq!(backlog.oldest_wait_secs, oldest_wait.map(|wait| wait.as_secs()));
        }
        server.abort();
    }

    #[tokio::test]
    async fn slow_funding_endpoint_is_unhealthy() {
        let app = Router::new()
            .route("/status", get(|| async { std::future::pending::<&'static str>().await }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let mut service =
            FundingService::new(url, Duration::from_secs(1), Duration::from_millis(50), LIMIT);
        let status = tokio::time::timeout(Duration::from_secs(5), service.check()).await.unwrap();
        assert_eq!(status.status, Status::Unhealthy);
        assert!(status.error.is_some());
        server.abort();
    }
}
