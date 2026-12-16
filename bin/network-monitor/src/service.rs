//! Service trait shared by all network monitor checker tasks.
//!
//! Every service (RPC, explorer, faucet, provers, etc.) implements [`Service`]. The default
//! [`Service::run`] gives a standard interval-based check loop with shutdown detection.
//!
//! The [`Tasks::spawn_service`](crate::monitor::tasks::Tasks::spawn_service) helper takes any
//! service, seeds its `watch::channel` with [`Service::initial_status`], spawns the task, and
//! returns the receiver.

use std::time::Duration;

use miden_node_proto::clients::{Builder as ClientBuilder, GrpcClient};
use miden_node_tracing::{ErrorSpanExt, Instrument, Span, debug};
use tokio::sync::watch;
use tokio::time::MissedTickBehavior;
use url::{Position, Url};

use crate::service_status::{ServiceStatus, Status};

/// Build a lazily-connected gRPC client using the network monitor's standard settings (TLS enabled,
/// no metadata, no OTEL propagation).
pub fn build_tls_client<C: GrpcClient>(
    url: Url,
    timeout: Duration,
    max_decoding_message_size: usize,
) -> C {
    ClientBuilder::new(url)
        .max_decoding_message_size(max_decoding_message_size)
        .with_tls()
        .expect("TLS is enabled")
        .with_timeout(timeout)
        .without_metadata_version()
        .without_metadata_genesis()
        .without_otel_context_injection()
        .connect_lazy::<C>()
}

/// Identifies a network endpoint without including credentials, paths or query parameters.
pub(crate) fn endpoint(url: &Url) -> &str {
    &url[Position::BeforeHost..Position::AfterPort]
}

/// Creates a `check_status` root span for one health check.
///
/// Tracing resolves the target from the module that creates the span. Expanding this macro in
/// each checker keeps filters such as `miden::monitor::validator` scoped to that service.
/// A shared function in this module would give every check the target `miden::monitor`.
macro_rules! check_span {
    ($target:expr, $endpoint:expr $(, $field:ident = $value:expr)*) => {
        miden_node_tracing::info_span!(
            parent: None,
            "check_status",
            check.target = $target,
            check.endpoint = %$endpoint,
            check.status = miden_node_tracing::field::Empty,
            $($field = $value,)*
        )
    };
}
pub(crate) use check_span;

/// A monitor checker that periodically produces [`ServiceStatus`] updates.
pub trait Service: Send + 'static {
    /// Human-readable service name.
    fn name(&self) -> &str;

    /// Interval between [`Self::check`] invocations.
    fn interval(&self) -> Duration;

    /// Value used to seed the `watch::channel` at spawn time.
    fn initial_status(&self) -> ServiceStatus;

    /// Identifies the target of a single check before any requests are made.
    fn check_span(&self) -> Span;

    /// Runs a single check iteration.
    fn check(&mut self) -> impl std::future::Future<Output = ServiceStatus> + Send;

    /// Full service lifecycle. The default implementation loops on [`Self::interval`] ticks, calls
    /// [`Self::check`], and publishes the result. Returns when the channel has no receivers (clean
    /// shutdown). Services with custom scheduling override this.
    fn run(
        mut self,
        tx: watch::Sender<ServiceStatus>,
    ) -> impl std::future::Future<Output = ()> + Send
    where
        Self: Sized,
    {
        async move {
            let mut interval = tokio::time::interval(self.interval());
            interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                let span = self.check_span();
                let status = self.check().instrument(span.clone()).await;
                record_status(&span, &status);
                if tx.send(status).is_err() {
                    debug!("No receivers; shutting down service", service.name = self.name());
                    return;
                }
            }
        }
    }
}

/// Records the same health decision that the monitor publishes to the dashboard.
fn record_status(span: &Span, status: &ServiceStatus) {
    let outcome = match status.status {
        Status::Healthy => "healthy",
        Status::Unknown => "unknown",
        Status::Unhealthy => {
            let message = status.error.as_deref().unwrap_or("unhealthy");
            span.set_error(anyhow::anyhow!("{message}").as_ref());
            "unhealthy"
        },
    };
    span.record("check.status", outcome);
}
