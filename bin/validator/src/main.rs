miden_node_tracing::declare_targets! {
    default: "miden::process",
    "miden_validator::commands::bootstrap" => "miden::storage",
    "miden_validator::commands::dkg" => "miden::privacy::dkg",
}

use clap::Parser;
mod commands;

// MAIN
// ================================================================================================

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    miden_node_utils::install_tls_provider()?;
    let command = commands::ValidatorCommand::parse();

    let _otel_guard = miden_node_tracing::setup_tracing(command.open_telemetry())?;

    miden_node_utils::shutdown::run_with_shutdown("miden-validator", |shutdown| {
        command.handle(shutdown)
    })
    .await
}
