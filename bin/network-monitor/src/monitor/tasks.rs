//! Task management for the network monitor.

use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use backon::{ExponentialBuilder, Retryable};
use miden_node_proto::clients::RemoteProverClient;
use miden_node_tracing::{debug, error, warn};
use miden_node_utils::tasks::Tasks as SupervisedTasks;
use miden_tx::LocalTransactionProver;
use tokio::sync::watch::Receiver;
use tokio::sync::{Mutex, watch};

use crate::agglayer::AgglayerService;
use crate::agglayer_tokens::AgglayerTokensService;
use crate::config::MonitorConfig;
use crate::counter::{CounterTrackingService, IncrementService, LatencyState};
use crate::deploy::{
    DeploymentWait,
    TransactionSubmissionClient,
    UnsupportedChainError,
    create_and_deploy_accounts,
};
use crate::explorer::ExplorerService;
use crate::faucet::FaucetService;
use crate::frontend::{ServerState, serve};
use crate::funding::funding_client_from_config;
use crate::funding_service::FundingService;
use crate::note_transport::NoteTransportService;
use crate::registration::RegistrationPool;
use crate::remote_prover::ProverStatusService;
use crate::service::{Service, build_tls_client};
use crate::status::{
    CounterTrackingDetails,
    IncrementDetails,
    RpcService,
    ServiceDetails,
    ServiceStatus,
};
use crate::usdcx_bridge::UsdcxBridgeService;
use crate::validator::ValidatorService;

/// Task management structure that supervises named component tasks.
#[derive(Default)]
pub struct Tasks {
    handles: SupervisedTasks,
}

impl Tasks {
    /// Create a new Tasks instance.
    pub fn new() -> Self {
        Self { handles: SupervisedTasks::new() }
    }

    /// Spawn the RPC status checker task.
    pub fn spawn_rpc_checker(&mut self, config: &MonitorConfig) -> Receiver<ServiceStatus> {
        let svc = RpcService::new(
            config.rpc_url.clone(),
            config.status_check_interval.into(),
            config.request_timeout.into(),
            config.stale_chain_tip_threshold.into(),
            config.grpc.max_decoding_message_size.get(),
        );
        self.spawn_service(svc)
    }

    /// Spawn the explorer status checker task.
    pub fn spawn_explorer_checker(&mut self, config: &MonitorConfig) -> Receiver<ServiceStatus> {
        let explorer_url = config.explorer_url.clone().expect("Explorer URL exists");
        let svc = ExplorerService::new(
            explorer_url,
            config.status_check_interval.into(),
            config.request_timeout.into(),
        );
        self.spawn_service(svc)
    }

    /// Spawn the note transport status checker task.
    pub fn spawn_note_transport_checker(
        &mut self,
        config: &MonitorConfig,
    ) -> Receiver<ServiceStatus> {
        let note_transport_url =
            config.note_transport_url.clone().expect("Note transport URL exists");
        let svc = NoteTransportService::new(
            note_transport_url,
            config.status_check_interval.into(),
            config.request_timeout.into(),
            config.grpc.max_decoding_message_size.get(),
        );
        self.spawn_service(svc)
    }

    /// Spawns an independent status checker for each configured validator.
    pub fn spawn_validator_checkers(
        &mut self,
        config: &MonitorConfig,
    ) -> Vec<Receiver<ServiceStatus>> {
        let validators = config
            .validators
            .iter()
            .map(|validator| (format!("Validator ({})", validator.name), &validator.url))
            .chain(config.validator_url.iter().map(|url| ("Validator".to_string(), url)));
        validators
            .map(|(name, url)| {
                self.spawn_service(ValidatorService::new(
                    name,
                    url.clone(),
                    config.status_check_interval.into(),
                    config.request_timeout.into(),
                    config.grpc.max_decoding_message_size.get(),
                ))
            })
            .collect()
    }

    /// Spawns the funding service status checker independently of transaction checks.
    pub fn spawn_funding_checker(&mut self, config: &MonitorConfig) -> Receiver<ServiceStatus> {
        let svc = FundingService::new(
            config.funding_service_url.clone().expect("Funding service URL exists"),
            config.status_check_interval.into(),
            config.request_timeout.into(),
            config.funding_backlog_unhealthy_after.into(),
        );
        self.spawn_service(svc)
    }

    /// Spawn the Agglayer bridge status checker task.
    pub fn spawn_agglayer_checker(&mut self, config: &MonitorConfig) -> Receiver<ServiceStatus> {
        let agglayer_monitor_url =
            config.agglayer_monitor_url.clone().expect("Agglayer monitor URL exists");
        let svc = AgglayerService::new(
            agglayer_monitor_url,
            config.status_check_interval.into(),
            config.request_timeout.into(),
        );
        self.spawn_service(svc)
    }

    /// Spawn the `USDCx` bridge checker task.
    pub fn spawn_usdcx_bridge_checker(
        &mut self,
        config: &MonitorConfig,
    ) -> Receiver<ServiceStatus> {
        let xreserve_rpc_url = config.xreserve_rpc_url.clone().expect("xReserve RPC URL exists");
        let xreserve_address = config.xreserve_address.expect("xReserve address exists");
        let svc = UsdcxBridgeService::new(
            config.rpc_url.clone(),
            xreserve_rpc_url,
            xreserve_address,
            config.xreserve_local_token,
            config.usdcx_bridge_check_interval.into(),
            config.request_timeout.into(),
            config.grpc.max_decoding_message_size.get(),
        );
        self.spawn_service(svc)
    }

    /// Spawn the Agglayer tokens checker task.
    pub fn spawn_agglayer_tokens_checker(
        &mut self,
        config: &MonitorConfig,
    ) -> Receiver<ServiceStatus> {
        let bridge_account_id =
            config.agglayer_bridge_account_id.expect("Agglayer bridge account ID exists");
        let l1_rpc_url = config.agglayer_l1_rpc_url.clone().expect("L1 RPC URL exists");
        let l1_bridge_address =
            config.agglayer_l1_bridge_address.expect("L1 bridge address exists");
        let svc =
            AgglayerTokensService::new(config, bridge_account_id, l1_rpc_url, l1_bridge_address);
        self.spawn_service(svc)
    }

    /// Spawn prover status tasks for all configured provers.
    ///
    /// Each prover is monitored by a [`ProverStatusService`] that polls on the status cadence.
    /// Once it observes the prover reporting `ProofType::Transaction`, the status service spawns
    /// (and keeps alive) a probe task that acquires its test payload from the RPC and runs
    /// proof-test probes on the test cadence.
    pub fn spawn_prover_tasks(&mut self, config: &MonitorConfig) -> Vec<Receiver<ServiceStatus>> {
        // The probe payload's creation transaction pays its fee from the funding service.
        let funding = funding_client_from_config(config);
        let mut prover_rxs = Vec::new();
        for (i, prover_url) in config.remote_prover_urls.iter().enumerate() {
            let name = format!("Remote Prover ({})", i + 1);
            let test_client = build_tls_client::<RemoteProverClient>(
                prover_url.clone(),
                config.request_timeout.into(),
                config.grpc.max_decoding_message_size.get(),
            );

            let status_svc = ProverStatusService::new(
                name,
                prover_url.clone(),
                config.rpc_url.clone(),
                funding.clone(),
                config.status_check_interval.into(),
                config.request_timeout.into(),
                config.remote_prover_test_interval.into(),
                test_client,
                config.grpc.max_decoding_message_size.get(),
            );
            prover_rxs.push(self.spawn_service(status_svc));
        }
        prover_rxs
    }

    /// Spawn the faucet testing task.
    pub fn spawn_faucet(&mut self, config: &MonitorConfig) -> Receiver<ServiceStatus> {
        let faucet_url = config.faucet_url.clone().expect("faucet URL exists");
        let svc = FaucetService::new(
            faucet_url,
            config.faucet_test_interval.into(),
            config.request_timeout.into(),
            config.faucet_mint_amount,
        );
        self.spawn_service(svc)
    }

    /// Spawn the network transaction service checker task.
    ///
    /// Returns the two status receivers immediately, seeded with an unknown "deploying monitor
    /// accounts" status, and bootstraps the services in a supervised background task so that a
    /// slow or unreachable RPC neither delays the dashboard nor aborts the monitor (see
    /// [`run_ntx`]).
    pub fn spawn_ntx_service(
        &mut self,
        config: &MonitorConfig,
    ) -> (Receiver<ServiceStatus>, Receiver<ServiceStatus>) {
        let (increment_tx, increment_rx) = watch::channel(ntx_seed_status(
            IncrementService::NAME,
            ServiceDetails::NtxIncrement(IncrementDetails::default()),
        ));
        let (tracking_tx, tracking_rx) = watch::channel(ntx_seed_status(
            CounterTrackingService::NAME,
            ServiceDetails::NtxTracking(CounterTrackingDetails::default()),
        ));

        let config = config.clone();
        self.handles.spawn_infallible("ntx", run_ntx(config, increment_tx, tracking_tx));
        debug!("Spawned service", service.name = "ntx");

        (increment_rx, tracking_rx)
    }

    /// Spawns a [`Service`] and returns its `ServiceStatus` receiver.
    ///
    /// Seeds the `watch::channel` from [`Service::initial_status`] and hands the sender to
    /// [`Service::run`] in a new task. The returned receiver is what [`ServerState`] consumes.
    pub fn spawn_service<S: Service>(&mut self, svc: S) -> Receiver<ServiceStatus> {
        let (tx, rx) = watch::channel(svc.initial_status());
        let service_name = svc.name().to_string();
        self.handles
            .spawn_infallible(service_name.clone(), async move { svc.run(tx).await });
        debug!("Spawned service", service.name = service_name);
        rx
    }

    /// Spawn the HTTP frontend server.
    pub fn spawn_http_server(&mut self, server_state: ServerState, config: &MonitorConfig) {
        let config = config.clone();
        self.handles
            .spawn_infallible("frontend", async move { serve(server_state, config).await });
    }

    /// Handles the failure of a task.
    ///
    /// Waits for any task to complete or fail and returns an error. Since components are
    /// expected to run indefinitely, any task completion is treated as fatal.
    pub async fn handle_failure(mut self) -> Result<()> {
        self.handles.join_next_as_error().await
    }
}

// NTX BOOTSTRAP
// ================================================================================================

/// Seed status published on the NTX channels until the accounts are deployed.
fn ntx_seed_status(name: &str, details: ServiceDetails) -> ServiceStatus {
    let mut status = ServiceStatus::unknown(name, details);
    status.error = Some("deploying monitor accounts".to_string());
    status
}

/// Bootstraps the network transaction services and runs them.
///
/// Deployment is retried forever with exponential backoff, publishing an unhealthy status on both
/// channels after each failed attempt, so a network that is down at startup degrades the cards
/// instead of aborting the monitor. While the accounts' funding notes or their deployments have not
/// committed, both channels report the wait. The exception is an [`UnsupportedChainError`], which
/// cannot resolve by retrying and ends this supervised task; [`Tasks::handle_failure`] treats that
/// as fatal. An unreadable or invalid registration file leaves both channels unhealthy without
/// ending this task. Once bootstrapped, both services run on separate tasks with the same
/// semantics.
async fn run_ntx(
    config: MonitorConfig,
    increment_tx: watch::Sender<ServiceStatus>,
    tracking_tx: watch::Sender<ServiceStatus>,
) {
    let backoff = ExponentialBuilder::default()
        .with_min_delay(Duration::from_secs(1))
        .with_max_delay(Duration::from_secs(30))
        .with_factor(2.0)
        .with_jitter()
        .without_max_times();

    let publish_unhealthy = |err: &anyhow::Error| {
        let msg = format!("deploying monitor accounts failed: {err:#}");
        increment_tx.send_replace(ServiceStatus::unhealthy(
            IncrementService::NAME,
            &msg,
            ServiceDetails::NtxIncrement(IncrementDetails::default()),
        ));
        tracking_tx.send_replace(ServiceStatus::unhealthy(
            CounterTrackingService::NAME,
            &msg,
            ServiceDetails::NtxTracking(CounterTrackingDetails::default()),
        ));
    };

    let registration = match config
        .registration_codes_file
        .as_deref()
        .map(RegistrationPool::load)
        .transpose()
    {
        Ok(pool) => pool,
        Err(err) => {
            publish_unhealthy(&err);
            std::future::pending::<()>().await;
            return;
        },
    };

    let publish_waiting = |wait: DeploymentWait| {
        increment_tx.send_replace(wait.status(
            IncrementService::NAME,
            ServiceDetails::NtxIncrement(IncrementDetails::default()),
        ));
        tracking_tx.send_replace(wait.status(
            CounterTrackingService::NAME,
            ServiceDetails::NtxTracking(CounterTrackingDetails::default()),
        ));
    };

    let registration = Mutex::new(registration);
    let result = (|| async {
        let mut pool = registration.lock().await;
        Box::pin(bootstrap_ntx(&config, &mut pool, &publish_waiting)).await
    })
    .retry(backoff)
    .when(|err: &anyhow::Error| err.downcast_ref::<UnsupportedChainError>().is_none())
    .notify(|err: &anyhow::Error, sleep: Duration| {
        warn!(err, "NTX bootstrap failed; retrying after backoff", retry.delay_ms = sleep);
        publish_unhealthy(err);
    })
    .await;

    let (increment_svc, tracking_svc) = match result {
        Ok(services) => services,
        Err(err) => {
            error!(&err, "NTX bootstrap hit a permanent configuration error; aborting the monitor");
            publish_unhealthy(&err);
            return;
        },
    };

    // Run the services on their own tasks (a shared task would serialize the increment service's
    // local proving with the tracking polls). The first one to finish ends this supervised task;
    // the JoinSet aborts the other on drop.
    let mut services = tokio::task::JoinSet::new();
    services.spawn(increment_svc.run(increment_tx));
    services.spawn(tracking_svc.run(tracking_tx));
    services.join_next().await;
}

/// One bootstrap attempt: prepare and deploy accounts, then build both services.
///
/// Prepares an in-memory wallet/counter pair and deploys both accounts to the network. The
/// increment service drives the pair and the tracking service observes it; both keep it for the
/// monitor's lifetime.
async fn bootstrap_ntx(
    config: &MonitorConfig,
    registration: &mut Option<RegistrationPool>,
    on_wait: &(impl Fn(DeploymentWait) + Sync),
) -> Result<(IncrementService, CounterTrackingService)> {
    let prover = LocalTransactionProver::default();
    let trusted_validator_signing_keys = config.trusted_validator_signing_keys()?;
    let submission_client = TransactionSubmissionClient::connect(
        &config.rpc_url,
        config.request_timeout.into(),
        trusted_validator_signing_keys,
        config.grpc.max_decoding_message_size.get(),
    )
    .await?;
    // The funding service pays fees; whether it is needed is decided during deployment.
    let funding = funding_client_from_config(config);
    let accounts = Box::pin(create_and_deploy_accounts(
        &submission_client,
        &prover,
        funding.as_ref(),
        config.wallet_funding_amount,
        registration.as_mut(),
        on_wait,
    ))
    .await?;

    let (wallet, counter) = (accounts.wallet.clone(), accounts.counter.clone());
    let latency_state = Arc::new(Mutex::new(LatencyState::default()));

    let increment_svc = IncrementService::new(
        config.clone(),
        accounts,
        prover,
        submission_client,
        latency_state.clone(),
        funding,
    )?;
    let tracking_svc =
        CounterTrackingService::new(config.clone(), wallet, counter, latency_state).await?;

    Ok((increment_svc, tracking_svc))
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;
    use crate::status::Status;

    /// A missing code file degrades transaction checks while their supervised task remains alive.
    #[tokio::test]
    async fn unreadable_registration_pool_keeps_transaction_checks_unhealthy() {
        let config = MonitorConfig::parse_from([
            "monitor",
            "--registration-codes-file",
            "/nonexistent/monitor-registration-codes.json",
        ]);
        let (increment_tx, increment_rx) = watch::channel(ntx_seed_status(
            IncrementService::NAME,
            ServiceDetails::NtxIncrement(IncrementDetails::default()),
        ));
        let (tracking_tx, tracking_rx) = watch::channel(ntx_seed_status(
            CounterTrackingService::NAME,
            ServiceDetails::NtxTracking(CounterTrackingDetails::default()),
        ));
        let task = tokio::spawn(run_ntx(config, increment_tx, tracking_tx));
        for mut receiver in [increment_rx, tracking_rx] {
            tokio::time::timeout(Duration::from_secs(5), receiver.changed())
                .await
                .unwrap()
                .unwrap();
            let status = receiver.borrow();
            assert_eq!(status.status, Status::Unhealthy);
            assert!(status.error.as_ref().unwrap().contains("registration codes file"));
        }
        assert!(!task.is_finished());
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
    }

    #[tokio::test]
    async fn named_validators_are_polled_independently() {
        let slow = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let unavailable = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let validators = format!(
            "Miden=http://{},Gateway=http://{}",
            slow.local_addr().unwrap(),
            unavailable.local_addr().unwrap(),
        );
        drop(unavailable);
        let config = MonitorConfig::parse_from([
            "monitor",
            "--validators",
            &validators,
            "--request-timeout",
            "30s",
        ]);
        let mut tasks = Tasks::new();
        let mut receivers = tasks.spawn_validator_checkers(&config);
        assert_eq!(receivers.len(), 2);
        assert_eq!(receivers[0].borrow().name, "Validator (Miden)");
        assert_eq!(receivers[1].borrow().name, "Validator (Gateway)");

        tokio::time::timeout(Duration::from_secs(5), receivers[1].changed())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(receivers[0].borrow().status, Status::Unknown);
        let failed = receivers[1].borrow();
        assert_eq!(failed.name, "Validator (Gateway)");
        assert_eq!(failed.status, Status::Unhealthy);
        assert!(failed.error.is_some());
        assert!(matches!(failed.details, ServiceDetails::ValidatorStatus(_)));
    }

    #[tokio::test]
    async fn validators_are_optional() {
        let config = MonitorConfig::parse_from(["monitor"]);
        assert!(Tasks::new().spawn_validator_checkers(&config).is_empty());
    }
}
