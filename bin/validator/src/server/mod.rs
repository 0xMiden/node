use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::Context;
use miden_node_proto::server::miden_validator_v1_validator_service;
use miden_node_proto_build::validator_api_descriptor;
use miden_node_tracing::grpc::grpc_trace_layer;
use miden_node_tracing::info;
use miden_node_tracing::panic::catch_panic_layer_fn;
use miden_node_utils::clap::GrpcOptions;
use miden_node_utils::grpc;
use miden_node_utils::shutdown::CancellationToken;
use miden_protocol::crypto::dsa::ecdsa_k256_keccak::PublicKey;
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tower_http::catch_panic::CatchPanicLayer;

use crate::db::ValidatorDbWriter;
use crate::{GoldenSealingBundle, StorageKeyEpoch, ValidatorSigner};

/// Processor identities and Golden setup accepted by a validator.
#[derive(Clone, Debug)]
pub struct PrivateRecordPolicy {
    processors: Vec<PublicKey>,
    epoch: StorageKeyEpoch,
    setup_context_id: [u8; 32],
    output_commitment: crate::DkgOutputCommitment,
}

impl PrivateRecordPolicy {
    pub fn key_epoch(&self) -> StorageKeyEpoch {
        self.epoch
    }
    pub fn new(processors: Vec<PublicKey>, bundle: &GoldenSealingBundle) -> Self {
        Self {
            processors,
            epoch: bundle.key_epoch(),
            setup_context_id: bundle.setup_context_id(),
            output_commitment: bundle.output_commitment(),
        }
    }
}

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

    /// Trusted processors and expected Golden setup.
    pub private_records: PrivateRecordPolicy,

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

        let mut service = ValidatorService::new(
            self.signer,
            db,
            self.private_records,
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
        recovery_stop.cancel();
        recovery_tasks.close();
        recovery_tasks.wait().await;
        result
    }
}
