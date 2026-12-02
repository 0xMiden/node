//! Start command implementation.
//!
//! This module contains the implementation for starting the network monitoring service.

use anyhow::Result;
use miden_node_tracing::{OpenTelemetry, info, instrument};

use crate::config::MonitorConfig;
use crate::frontend::ServerState;
use crate::monitor::tasks::Tasks;

/// Start the network monitoring service.
///
/// This function initializes all monitoring tasks including RPC status checking,
/// remote prover testing, faucet testing, and the web frontend.
#[instrument(
    parent = None,
    name = "start_monitor",
    level = "info",
    fields(
        port = config.port,
    ),
    err,
)]
pub async fn start_monitor(config: MonitorConfig) -> Result<()> {
    info!("Loaded configuration", port = config.port);

    let _otel_guard =
        miden_node_tracing::setup_tracing(OpenTelemetry::from_env().with_name("monitor"))?;

    miden_node_utils::shutdown::run_with_shutdown("miden-network-monitor", |shutdown| {
        config.admin.run(shutdown.clone(), async move {
            tokio::select! {
                () = shutdown.cancelled() => Ok(()),
                result = monitor(config) => result,
            }
        })
    })
    .await
}

async fn monitor(config: MonitorConfig) -> Result<()> {
    let mut tasks = Tasks::new();

    let rpc_rx = tasks.spawn_rpc_checker(&config);

    let prover_rxs = tasks.spawn_prover_tasks(&config);

    let faucet_rx = config.faucet_url.is_some().then(|| tasks.spawn_faucet(&config));

    let funding_rx = config
        .funding_service_url
        .is_some()
        .then(|| tasks.spawn_funding_checker(&config));

    let explorer_rx = config.explorer_url.is_some().then(|| tasks.spawn_explorer_checker(&config));

    let (ntx_increment_rx, ntx_tracking_rx) = if config.disable_ntx_service {
        (None, None)
    } else {
        let (increment_rx, tracking_rx) = tasks.spawn_ntx_service(&config);
        (Some(increment_rx), Some(tracking_rx))
    };

    let note_transport_rx = config
        .note_transport_url
        .is_some()
        .then(|| tasks.spawn_note_transport_checker(&config));

    let validator_rxs = tasks.spawn_validator_checkers(&config);

    let agglayer_rx = config
        .agglayer_monitor_url
        .is_some()
        .then(|| tasks.spawn_agglayer_checker(&config));

    let usdcx_bridge_rx = config
        .xreserve_rpc_url
        .is_some()
        .then(|| tasks.spawn_usdcx_bridge_checker(&config));

    let agglayer_tokens_rx = config
        .agglayer_bridge_account_id
        .is_some()
        .then(|| tasks.spawn_agglayer_tokens_checker(&config));

    // Build the flat services Vec in the order the dashboard expects to render cards.
    let services = std::iter::once(rpc_rx)
        .chain(prover_rxs)
        .chain(faucet_rx)
        .chain(funding_rx)
        .chain(explorer_rx)
        .chain(ntx_increment_rx)
        .chain(ntx_tracking_rx)
        .chain(note_transport_rx)
        .chain(validator_rxs)
        .chain(agglayer_rx)
        .chain(usdcx_bridge_rx)
        .chain(agglayer_tokens_rx)
        .collect();

    let server_state = ServerState {
        services,
        monitor_version: env!("CARGO_PKG_VERSION").to_string(),
        network_name: config.network_name.clone(),
    };
    tasks.spawn_http_server(server_state, &config);

    tasks.handle_failure().await
}
