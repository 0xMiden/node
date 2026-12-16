use std::net::SocketAddr;
use std::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};
use miden_node_tracing::OpenTelemetry;
use miden_node_utils::clap::GrpcOptions;
use miden_node_utils::fs::ensure_empty_directory;
use miden_node_utils::shutdown::run_with_shutdown;
use miden_note_transport::server::{Config, Server, parse_rpc_url};
use miden_note_transport::{COMPONENT, db};

#[derive(Parser)]
#[command(version, about = "Miden note transport service")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Creates a new database and applies the schema.
    Bootstrap(DataDirectoryArgs),
    /// Applies pending migrations to an existing database.
    Migrate(DataDirectoryArgs),
    /// Serves gRPC and gRPC-Web requests.
    Start(Box<StartArgs>),
}

#[derive(Args)]
struct DataDirectoryArgs {
    /// Directory that contains the service data.
    #[arg(long, env = "MIDEN_NOTE_TRANSPORT_DATA_DIRECTORY", value_name = "DIR")]
    data_directory: PathBuf,
}

#[derive(Args)]
struct StartArgs {
    #[command(flatten)]
    admin: miden_node_utils::admin::AdminOptions,
    #[command(flatten)]
    storage: DataDirectoryArgs,
    /// Trusted node RPC endpoint for note inclusion verification.
    #[arg(long, env = "MIDEN_NOTE_TRANSPORT_RPC_URL", value_parser = parse_rpc_url)]
    rpc_url: url::Url,
    #[command(flatten)]
    grpc: GrpcOptions,
    /// Address for gRPC and gRPC-Web requests.
    #[arg(long, env = "MIDEN_NOTE_TRANSPORT_LISTEN", default_value = "127.0.0.1:57292")]
    listen: SocketAddr,
    /// Maximum canonical header and detail bytes in one note.
    #[arg(long, env = "MIDEN_NOTE_TRANSPORT_MAX_NOTE_SIZE", default_value = "512000")]
    max_note_size: NonZeroUsize,
    /// Maximum number of concurrent requests.
    #[arg(long, env = "MIDEN_NOTE_TRANSPORT_MAX_CONNECTIONS", default_value = "4096")]
    max_connections: NonZeroUsize,
    /// Maximum retained canonical header and detail bytes.
    #[arg(long, env = "MIDEN_NOTE_TRANSPORT_MAX_STORAGE_BYTES")]
    max_storage_bytes: NonZeroU64,
    /// Number of days to retain notes.
    #[arg(long, env = "MIDEN_NOTE_TRANSPORT_RETENTION_DAYS", default_value = "30")]
    retention_days: NonZeroU32,
    /// Enables OpenTelemetry trace export.
    #[arg(long)]
    enable_otel: bool,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    miden_node_utils::install_tls_provider()?;
    let cli = Cli::parse();
    let otel = if matches!(&cli.command, Command::Start(args) if args.enable_otel) {
        OpenTelemetry::enabled()
    } else {
        OpenTelemetry::from_env()
    };
    let _otel_guard = miden_node_tracing::setup_tracing(otel.with_name(COMPONENT))?;
    run_with_shutdown(COMPONENT, |shutdown| async move {
        match cli.command {
            Command::Bootstrap(args) => {
                ensure_empty_directory(&args.data_directory)?;
                db::bootstrap(&args.data_directory.join("notes.sqlite3"))?;
            },
            Command::Migrate(args) => db::migrate(&args.data_directory.join("notes.sqlite3"))?,
            Command::Start(args) => {
                args.admin
                    .run(shutdown.clone(), async move {
                        let (writer, reader) =
                            db::load(&args.storage.data_directory.join("notes.sqlite3"))?;
                        let server = Server::new(
                            Config {
                                rpc_url: args.rpc_url,
                                max_note_size: args.max_note_size,
                                max_connections: args.max_connections,
                                max_storage_bytes: args.max_storage_bytes,
                                retention_days: args.retention_days,
                                grpc: args.grpc,
                            },
                            writer,
                            reader,
                        )?;
                        let listener = tokio::net::TcpListener::bind(args.listen).await?;
                        server.serve_on(listener, shutdown).await
                    })
                    .await?;
            },
        }
        Ok(())
    })
    .await
}
