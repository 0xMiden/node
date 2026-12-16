// NOTE TRANSPORT STATUS CHECKER
// ================================================================================================

use std::time::Duration;

use miden_node_proto::clients::RecoveringChannel;
use miden_node_tracing::Span;
use miden_node_tracing::grpc::client::trace_grpc_client;
use tonic::transport::{Channel, ClientTlsConfig};
use tonic_health::pb::health_check_response::ServingStatus;
use tonic_health::pb::health_client::HealthClient;
use tonic_health::pb::{HealthCheckRequest, HealthCheckResponse};
use url::Url;

use crate::service::{Service, check_span, endpoint};
use crate::status::{NoteTransportStatusDetails, ServiceDetails, ServiceStatus};

pub struct NoteTransportService {
    url: Url,
    channel: RecoveringChannel,
    timeout: Duration,
    max_decoding_message_size: usize,
    interval: Duration,
}

impl NoteTransportService {
    pub fn new(
        url: Url,
        interval: Duration,
        timeout: Duration,
        max_decoding_message_size: usize,
    ) -> Self {
        let channel = create_channel(&url, timeout).expect("failed to create channel");
        Self {
            url,
            channel,
            timeout,
            max_decoding_message_size,
            interval,
        }
    }
}

impl Service for NoteTransportService {
    fn name(&self) -> &'static str {
        "Note Transport"
    }

    fn interval(&self) -> Duration {
        self.interval
    }

    fn initial_status(&self) -> ServiceStatus {
        ServiceStatus::unknown(
            self.name(),
            ServiceDetails::NoteTransportStatus(NoteTransportStatusDetails {
                url: self.url.to_string(),
            }),
        )
    }

    fn check_span(&self) -> Span {
        check_span!(self.name(), endpoint(&self.url))
    }

    async fn check(&mut self) -> ServiceStatus {
        let details = NoteTransportStatusDetails { url: self.url.to_string() };
        let max_decoding_message_size = self.max_decoding_message_size;
        let health = self.channel.call(self.timeout, |channel| async move {
            HealthClient::new(trace_grpc_client(channel)).max_decoding_message_size(max_decoding_message_size)
                .check(HealthCheckRequest {
                    service: miden_node_proto::server::miden_note_transport_v1_note_transport_service::service_name().to_string(),
                }).await
        }).await.map(tonic::Response::into_inner);
        status_from_health(self.name(), details, health)
    }
}

/// Builds the service status from the health response.
fn status_from_health(
    service_name: &str,
    details: NoteTransportStatusDetails,
    health: Result<HealthCheckResponse, tonic::Status>,
) -> ServiceStatus {
    let error = match health {
        Ok(response) if response.status == ServingStatus::Serving as i32 => {
            return ServiceStatus::healthy(
                service_name,
                ServiceDetails::NoteTransportStatus(details),
            );
        },
        Ok(response) => format!("service is not serving: {}", response.status),
        Err(error) => format!("health check failed: {error}"),
    };
    ServiceStatus::unhealthy(service_name, error, ServiceDetails::NoteTransportStatus(details))
}

/// Creates a `tonic` channel for the given URL, enabling TLS for `https` schemes.
fn create_channel(
    url: &Url,
    timeout: Duration,
) -> Result<RecoveringChannel, tonic::transport::Error> {
    let mut endpoint = Channel::from_shared(url.to_string())
        .expect("valid URL")
        .connect_timeout(timeout);

    if url.scheme() == "https" {
        endpoint = endpoint.tls_config(ClientTlsConfig::new().with_native_roots())?;
    }

    let channel = endpoint.connect_lazy();
    Ok(RecoveringChannel::new(endpoint, channel))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::status::Status;

    #[tokio::test]
    async fn checks_note_transport_api_health() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (reporter, service) = tonic_health::server::health_reporter();
        reporter
            .set_service_status(
                "miden.note_transport.v1.NoteTransportService",
                tonic_health::ServingStatus::Serving,
            )
            .await;
        let incoming = futures::stream::unfold(listener, |listener| async {
            Some((listener.accept().await.map(|(stream, _)| stream), listener))
        });
        let server = tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(service)
                .serve_with_incoming(incoming)
                .await
                .unwrap();
        });
        let url = Url::parse(&format!("http://{address}")).unwrap();
        let mut monitor = NoteTransportService::new(
            url.clone(),
            Duration::from_secs(1),
            Duration::from_secs(5),
            miden_node_utils::grpc::DEFAULT_MAX_DECODING_MESSAGE_SIZE,
        );
        assert_eq!(monitor.check().await.status, Status::Healthy);
        reporter
            .set_service_status(
                "miden.note_transport.v1.NoteTransportService",
                tonic_health::ServingStatus::NotServing,
            )
            .await;
        let status = monitor.check().await;
        assert_eq!(status.status, Status::Unhealthy);
        let ServiceDetails::NoteTransportStatus(details) = status.details else {
            panic!("expected note transport details");
        };
        assert_eq!(details.url, url.to_string());
        server.abort();
    }

    #[test]
    fn only_serving_health_response_is_healthy() {
        for (response, expected) in [
            (ServingStatus::Serving as i32, Status::Healthy),
            (ServingStatus::NotServing as i32, Status::Unhealthy),
            (ServingStatus::Unknown as i32, Status::Unhealthy),
            (ServingStatus::ServiceUnknown as i32, Status::Unhealthy),
            (99, Status::Unhealthy),
        ] {
            let status = status_from_health(
                "Note Transport",
                NoteTransportStatusDetails { url: "https://nt.example".to_string() },
                Ok(HealthCheckResponse { status: response }),
            );
            assert_eq!(status.status, expected);
            assert_eq!(status.error.is_none(), expected == Status::Healthy);
            let ServiceDetails::NoteTransportStatus(details) = status.details else {
                panic!("expected note transport details");
            };
            assert_eq!(details.url, "https://nt.example");
        }
    }

    #[test]
    fn failed_health_response_is_unhealthy_and_preserves_url() {
        let status = status_from_health(
            "Note Transport",
            NoteTransportStatusDetails { url: "https://nt.example".to_string() },
            Err(tonic::Status::unavailable("service unavailable")),
        );
        assert_eq!(status.status, Status::Unhealthy);
        assert!(status.error.as_deref().is_some_and(|error| {
            error.contains("health check failed") && error.contains("service unavailable")
        }));
        let ServiceDetails::NoteTransportStatus(details) = status.details else {
            panic!("expected note transport details");
        };
        assert_eq!(details.url, "https://nt.example");
    }
}
