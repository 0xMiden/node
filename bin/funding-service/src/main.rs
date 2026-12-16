miden_node_tracing::declare_targets! {
    default: "miden::process",
}

use clap::Parser;
mod commands;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    miden_node_utils::install_tls_provider()?;
    let command = commands::FundingServiceCommand::parse();

    let _otel_guard = miden_node_tracing::setup_tracing(command.open_telemetry())?;

    miden_node_utils::shutdown::run_with_shutdown("miden-funding-service", |shutdown| {
        command.handle(shutdown)
    })
    .await
}
