use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::Context;
use miden_node_code_registry::spawn_checkpoint_task;
use miden_node_proto::server::miden_validator_v1_validator_service;
use miden_node_proto_build::validator_api_descriptor;
use miden_node_tracing::grpc::grpc_trace_layer;
use miden_node_tracing::info;
use miden_node_tracing::panic::catch_panic_layer_fn;
use miden_node_utils::clap::GrpcOptions;
use miden_node_utils::grpc;
use miden_node_utils::shutdown::CancellationToken;
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tower_http::catch_panic::CatchPanicLayer;

use crate::db::ValidatorDbWriter;
use crate::{PrivateRecordSealer, TransactionInputDecrypter, ValidatorSigner};

mod admin_service;
pub use admin_service::ValidatorAdminServer;
mod validator_service;

use validator_service::ValidatorService;

// VALIDATOR SERVER
// ================================================================================

/// The handle into running the gRPC validator server.
///
/// Facilitates the running of the gRPC server which implements the validator API.
pub struct ValidatorServer {
    /// The address of the validator component.
    pub address: SocketAddr,
    /// Public full-node RPC endpoint serving committed blocks for catch-up.
    pub recovery_url: Option<url::Url>,
    /// gRPC server options for internal services (timeouts, connection caps).
    ///
    /// If the handler takes longer than this duration, the server cancels the call.
    pub grpc_options: GrpcOptions,

    /// The signer used to sign blocks.
    pub signer: ValidatorSigner,

    /// The decrypter for the shared transaction encryption key, used to unseal encrypted
    /// transaction inputs.
    pub decrypter: Arc<dyn TransactionInputDecrypter>,

    /// The public Golden key used to seal private records.
    pub private_record_sealer: PrivateRecordSealer,

    /// Database handle for persisting signed blocks and validated transactions.
    pub db: ValidatorDbWriter,

    /// Serializes signing, catch-up, backup streams, and pending validator configuration updates.
    pub signing_lock: Arc<Mutex<()>>,
}

impl ValidatorServer {
    /// Serves the validator RPC API.
    ///
    /// Executes in place (i.e. not spawned) and will run indefinitely until a fatal error is
    /// encountered.
    pub async fn serve(self, shutdown: CancellationToken) -> anyhow::Result<()> {
        let listener = TcpListener::bind(self.address)
            .await
            .context("failed to bind to block producer address")?;
        self.serve_on(listener, shutdown).await
    }

    /// Serves the validator RPC API on an already-bound listener.
    pub async fn serve_on(
        self,
        listener: TcpListener,
        shutdown: CancellationToken,
    ) -> anyhow::Result<()> {
        // The database pool is opened once by the caller and shared with the admin server, so this
        // takes the handle rather than opening its own connection.
        let db = self.db;

        // Load initial metrics from the database for the in-memory counters.
        let metrics = db.load_initial_metrics().await.context("failed to load initial metrics")?;

        let reflection_service = tonic_reflection::server::Builder::configure()
            .register_file_descriptor_set(validator_api_descriptor())
            .build_v1()
            .context("failed to build reflection service")?;

        let checkpoint_path = db.code_checkpoint_path.clone();
        let mut service = ValidatorService::new(
            self.signer,
            db,
            self.decrypter,
            self.private_record_sealer,
            self.signing_lock,
            metrics,
        )
        .await
        .context("failed to initialize validator server")?;
        let recovery_stop = shutdown.child_token();
        let recovery_tasks = tokio_util::task::TaskTracker::new();
        if let Some(url) = self.recovery_url {
            service.configure_recovery(
                url,
                self.grpc_options,
                recovery_stop.clone(),
                recovery_tasks.clone(),
            )?;
        }
        let endpoint = listener.local_addr().context("failed to read validator listen address")?;
        info!(
            "Validator ready",
            service.name = "miden-validator",
            service.version = env!("CARGO_PKG_VERSION"),
            validator.listen = endpoint.to_string(),
            block.number = metrics.chain_tip
        );

        let registry = service.confirmed_code();
        let checkpoint_stop = shutdown.child_token();
        let checkpoint = spawn_checkpoint_task(
            checkpoint_path,
            move || Arc::clone(&registry.borrow()),
            checkpoint_stop.clone().cancelled_owned(),
        );

        // Build the gRPC server with the API service and trace layer.
        let result = grpc::server_builder()
            .layer(CatchPanicLayer::custom(catch_panic_layer_fn))
            .layer(grpc_trace_layer())
            .timeout(self.grpc_options.request_timeout.into())
            .add_service(
                miden_validator_v1_validator_service::service(service).max_decoding_message_size(
                    self.grpc_options.message_size.max_decoding_message_size.get(),
                ),
            )
            .add_service(reflection_service.max_decoding_message_size(
                self.grpc_options.message_size.max_decoding_message_size.get(),
            ))
            .serve_with_incoming_shutdown(grpc::tcp_incoming(listener), shutdown.cancelled_owned())
            .await
            .context("failed to serve validator API");
        checkpoint_stop.cancel();
        recovery_stop.cancel();
        recovery_tasks.close();
        recovery_tasks.wait().await;
        checkpoint.await.context("validator code checkpoint task failed")?;
        result
    }
}
