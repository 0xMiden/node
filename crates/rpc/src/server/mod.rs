use std::fmt::Display;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Duration;

use accept::AcceptHeaderLayer;
use anyhow::Context;
use miden_node_block_producer::{BlockProducerApi, RpcReadiness, RpcSync};
use miden_node_proto::clients::{
    NtxBuilderClient,
    RpcClient as SourceRpcClient,
    SequencerClient,
    ValidatorClient,
};
use miden_node_proto::server::{
    miden_node_v1_node_service,
    miden_node_v2_node_service,
    miden_sequencer_v1_sequencer_service,
    miden_sequencer_v2_sequencer_service,
};
use miden_node_proto_build::{rpc_api_descriptor, rpc_v2_api_descriptor};
use miden_node_store::state::{BlockWriter, ProofWriter, State};
use miden_node_tracing::grpc::grpc_trace_layer;
use miden_node_tracing::info;
use miden_node_tracing::panic::{CatchPanicLayer, catch_panic_layer_fn};
use miden_node_utils::clap::GrpcOptions;
use miden_node_utils::cors::cors_for_grpc_web_layer;
use miden_node_utils::grpc;
use miden_node_utils::shutdown::CancellationToken;
use miden_node_utils::tasks::Tasks;
use miden_protocol::block::BlockNumber;
use tokio::net::TcpListener;
use tonic::metadata::AsciiMetadataValue;
use tonic_reflection::server;
use tonic_web::GrpcWebLayer;

use crate::server::api::SequencerInternalService;
use crate::server::health::HealthCheckLayer;

mod accept;
mod admission;
pub(crate) mod api;
mod health;

pub use admission::AccountAdmission;

/// The RPC server component.
///
/// On startup, binds to the provided listener and starts serving the RPC API.
/// It uses the supplied store state and mode-specific submission handling.
pub struct Rpc {
    pub listener: TcpListener,
    pub state: Arc<State>,
    pub mode: RpcMode,
    pub ntx_builder: Option<NtxBuilderClient>,
    pub grpc_options: GrpcOptions,
    pub transaction_encryption_key_refresh_interval: std::time::Duration,
    pub network_tx_auth: Option<AsciiMetadataValue>,
    pub sync_account: crate::SyncAccountConfig,
}

#[derive(Clone, Debug)]
/// Shared secret value expected in the fixed `x-miden-network-tx-auth` metadata header.
pub(crate) struct NetworkTxAuth(pub(crate) AsciiMetadataValue);

/// How the RPC is wired at startup: which submission path it runs and, in full-node mode, the
/// store write capabilities its sync loop consumes.
///
/// Deliberately not `Clone`: the full-node variant owns the store's single-writer capabilities,
/// which must not be duplicated. Per-request handlers never need those, so they read through
/// [`RpcBackend`] instead — the `Clone`-able subset [`Self::backend`] derives from this.
pub enum RpcMode {
    /// Sequencer RPC validates submissions locally, sends processor results to validators, then
    /// forwards them to the block producer.
    ///
    /// Every validator must observe every transaction: a validator only signs blocks whose
    /// transactions it has previously validated, so a submission that misses a validator would
    /// later prevent that validator from signing the block containing it.
    Sequencer {
        block_producer: Box<BlockProducerApi>,
        validators: ValidatorClients,
        account_admission: AccountAdmission,
    },
    /// Full-node RPC.
    ///
    /// By default it forwards checked submissions to the source RPC (the caller is responsible for
    /// configuring this client with any request metadata the source RPC requires).
    ///
    /// When the pre-authenticated submission clients are set, the full-node will, instead of
    /// forwarding, send processor results to validators and authenticate them against its
    /// store, then submit the authenticated result directly to the sequencer's internal API.
    FullNode {
        source_rpc: Box<SourceRpcClient>,
        readiness_threshold: u32,
        pre_auth: Option<PreAuthSubmission>,
        /// The store's block-write capability, handed to the sync loop.
        block_writer: BlockWriter,
        /// The store's proof-write capability, handed to the sync loop.
        proof_writer: ProofWriter,
    },
}

/// The clients handlers forward requests to — the per-request subset of [`RpcMode`], held by
/// [`RpcService`](api::RpcService) for the server's lifetime and read by every handler.
///
/// `Clone` because it is cloned once into `RpcService` and then read on every request; it never
/// carries the full-node's store write capabilities ([`RpcMode`] does), since no handler needs
/// them — those are consumed once by the sync loop at startup.
#[derive(Clone)]
pub(crate) enum RpcBackend {
    Sequencer {
        block_producer: Box<BlockProducerApi>,
        validators: ValidatorClients,
        account_admission: AccountAdmission,
    },
    FullNode {
        source_rpc: Box<SourceRpcClient>,
        pre_auth: Option<PreAuthSubmission>,
    },
}

#[cfg(test)]
impl RpcBackend {
    /// Test-only: production code only ever builds a backend from an [`RpcMode`] via
    /// [`RpcMode::backend`]; these let handler-level tests construct one directly, without a store
    /// or write capabilities.
    pub(crate) fn sequencer(
        block_producer: BlockProducerApi,
        validators: ValidatorClients,
        account_admission: AccountAdmission,
    ) -> Self {
        Self::Sequencer {
            block_producer: Box::new(block_producer),
            validators,
            account_admission,
        }
    }

    pub(crate) fn full_node(
        source_rpc: SourceRpcClient,
        pre_auth: Option<PreAuthSubmission>,
    ) -> Self {
        Self::FullNode {
            source_rpc: Box::new(source_rpc),
            pre_auth,
        }
    }
}

/// A non-empty set of validator clients.
///
/// Submissions are sent to every validator and require a quorum of acknowledgements. Any member
/// may endorse the processor’s public encryption key.
#[derive(Clone, Debug)]
pub struct ValidatorClients {
    pub(crate) processor: miden_node_block_producer::Processor,
    clients: Vec<ValidatorClient>,
    transaction_request_timeout: Duration,
}

impl ValidatorClients {
    /// Creates a validator set whose transaction submissions bound each request to a validator by
    /// `transaction_request_timeout`.
    ///
    /// # Errors
    ///
    /// Fails if the validator list is empty or repeats an endpoint.
    pub fn new(
        processor: miden_node_block_producer::Processor,
        validators: Vec<ValidatorClient>,
        transaction_request_timeout: Duration,
    ) -> anyhow::Result<Self> {
        anyhow::ensure!(!validators.is_empty(), "at least one validator is required");
        miden_node_block_producer::check_validator_endpoints(&validators)?;
        Ok(Self {
            processor,
            clients: validators,
            transaction_request_timeout,
        })
    }

    pub fn processor(&self) -> &miden_node_block_producer::Processor {
        &self.processor
    }

    pub(crate) fn as_slice(&self) -> &[ValidatorClient] {
        &self.clients
    }

    /// Returns the deadline for one transaction-validation request to a validator.
    pub(crate) fn transaction_request_timeout(&self) -> Duration {
        self.transaction_request_timeout
    }
}

/// Validator and sequencer clients for the full-node pre-authenticated submission path.
///
/// The two are only meaningful together: a validator quorum accepts the processor result and
/// the authenticated result is submitted to the sequencer's internal API, so a full node is
/// configured with both or neither.
#[derive(Clone, Debug)]
pub struct PreAuthSubmission {
    validators: ValidatorClients,
    sequencer: Box<SequencerClient>,
}

impl PreAuthSubmission {
    /// Creates the submission path from its validator and sequencer clients. Each transaction
    /// request to a validator is bounded by `transaction_request_timeout`.
    ///
    /// # Errors
    ///
    /// Fails if `validators` is empty; every submission requires a validator quorum.
    pub fn new(
        processor: miden_node_block_producer::Processor,
        validators: Vec<ValidatorClient>,
        transaction_request_timeout: Duration,
        sequencer: SequencerClient,
    ) -> anyhow::Result<Self> {
        let validators = ValidatorClients::new(
            processor.confirmed_only(),
            validators,
            transaction_request_timeout,
        )
        .context("pre-authenticated submission requires at least one validator")?;
        Ok(Self {
            validators,
            sequencer: Box::new(sequencer),
        })
    }

    pub(crate) fn validators(&self) -> &ValidatorClients {
        &self.validators
    }

    pub(crate) fn sequencer(&self) -> &SequencerClient {
        &self.sequencer
    }
}

impl RpcMode {
    fn validators(&self) -> Option<&ValidatorClients> {
        match self {
            Self::Sequencer { validators, .. } => Some(validators),
            Self::FullNode { pre_auth, .. } => pre_auth.as_ref().map(PreAuthSubmission::validators),
        }
    }

    pub fn sequencer(
        block_producer: BlockProducerApi,
        validators: ValidatorClients,
        account_admission: AccountAdmission,
    ) -> Self {
        Self::Sequencer {
            block_producer: Box::new(block_producer),
            validators,
            account_admission,
        }
    }

    pub fn full_node(
        source_rpc: SourceRpcClient,
        readiness_threshold: u32,
        pre_auth: Option<PreAuthSubmission>,
        block_writer: BlockWriter,
        proof_writer: ProofWriter,
    ) -> Self {
        Self::FullNode {
            source_rpc: Box::new(source_rpc),
            readiness_threshold,
            pre_auth,
            block_writer,
            proof_writer,
        }
    }

    const fn as_str(&self) -> &'static str {
        match self {
            Self::Sequencer { .. } => "sequencer",
            Self::FullNode { .. } => "full",
        }
    }

    /// Returns the `Clone`-able per-request backend subset handed to
    /// [`RpcService`](api::RpcService).
    fn backend(&self) -> RpcBackend {
        match self {
            Self::Sequencer {
                block_producer,
                validators,
                account_admission,
            } => RpcBackend::Sequencer {
                block_producer: block_producer.clone(),
                validators: validators.clone(),
                account_admission: account_admission.clone(),
            },
            Self::FullNode { source_rpc, pre_auth, .. } => RpcBackend::FullNode {
                source_rpc: source_rpc.clone(),
                pre_auth: pre_auth.clone(),
            },
        }
    }
}

impl Rpc {
    pub const DEFAULT_KEY_REFRESH_INTERVAL: std::time::Duration =
        std::time::Duration::from_secs(60);

    /// Serves the RPC API.
    ///
    /// In full-node mode, also runs the block/proof sync loop concurrently. Either component
    /// failing causes both to stop.
    ///
    /// Note: Executes in place (i.e. not spawned) and will run indefinitely until
    ///       a fatal error is encountered.
    pub async fn serve(self, shutdown: CancellationToken) -> anyhow::Result<()> {
        let endpoint = self.listener.local_addr().context("failed to read RPC listen address")?;
        let mode = self.mode.as_str();
        let mut api = api::RpcService::new(
            self.state.clone(),
            self.mode.backend(),
            self.ntx_builder.clone(),
            NonZeroUsize::new(1_000_000).unwrap(),
            self.network_tx_auth.map(NetworkTxAuth),
            self.sync_account,
        );

        api.configure_encryption_key_cache(
            self.transaction_encryption_key_refresh_interval,
            self.grpc_options.request_timeout.into(),
        );

        let genesis =
            api.get_genesis_header().await.context("Fetching genesis header from store")?;

        api.set_genesis_commitment(genesis.commitment())?;

        let max_decoding_message_size =
            self.grpc_options.message_size.max_decoding_message_size.get();
        let api = Arc::new(api);
        let v1_service = miden_node_v1_node_service::service_from_arc(Arc::clone(&api))
            .max_decoding_message_size(max_decoding_message_size);
        let v2_service = miden_node_v2_node_service::service_from_arc(api)
            .max_decoding_message_size(max_decoding_message_size);

        let mut tasks = Tasks::new();

        if let Some(validators) = self.mode.validators() {
            tasks.spawn(
                "private processor code sync",
                validators.processor.clone().run(Arc::clone(&self.state), shutdown.clone()),
            );
        }

        // Initialize health reporter and sync service based on the RPC mode.
        let (health_reporter, health_service) = tonic_health::server::health_reporter();
        match self.mode {
            RpcMode::Sequencer { .. } => {
                RpcReadiness::set_service_status(
                    &health_reporter,
                    tonic_health::ServingStatus::Serving,
                )
                .await;
                let chain_tip = self.state.committed_tip();
                log_node_ready(mode, endpoint, chain_tip);
            },
            RpcMode::FullNode {
                source_rpc,
                readiness_threshold,
                block_writer,
                proof_writer,
                ..
            } => {
                Self::spawn_full_node_sync(
                    &self.state,
                    &mut tasks,
                    health_reporter,
                    mode,
                    endpoint,
                    shutdown.clone(),
                    *source_rpc,
                    readiness_threshold,
                    block_writer,
                    proof_writer,
                )
                .await;
            },
        }

        let reflection_service = server::Builder::configure()
            .register_file_descriptor_set(rpc_api_descriptor())
            .register_file_descriptor_set(rpc_v2_api_descriptor())
            .register_encoded_file_descriptor_set(tonic_health::pb::FILE_DESCRIPTOR_SET)
            .build_v1()
            .context("failed to build reflection service")?;

        let rpc = grpc::server_builder()
            .accept_http1(true)
            .timeout(self.grpc_options.request_timeout.into())
            .layer(CatchPanicLayer::custom(catch_panic_layer_fn))
            .layer(HealthCheckLayer)
            .layer(cors_for_grpc_web_layer())
            // Trace the gRPC status before gRPC-web encodes trailers into the response body.
            .layer(GrpcWebLayer::new())
            .layer(grpc_trace_layer())
            // Accept rejections also need gRPC-web encoding and CORS headers.
            .layer(
                AcceptHeaderLayer::new(genesis.commitment())
                    .with_genesis_enforced_method("RegisterAccount")
                    .with_genesis_enforced_method("SubmitProvenTx")
                    .with_genesis_enforced_method("SubmitProvenTxBatch"),
            )
            .add_service(v1_service)
            .add_service(v2_service)
            .add_service(health_service.max_decoding_message_size(max_decoding_message_size))
            // Enables gRPC reflection service.
            .add_service(reflection_service.max_decoding_message_size(max_decoding_message_size))
            .serve_with_incoming_shutdown(
                grpc::tcp_incoming(self.listener),
                shutdown.clone().cancelled_owned(),
            );
        tasks.spawn("RPC server", async move { rpc.await.map_err(|e| anyhow::anyhow!(e)) });

        tasks.join_next_or_cancelled(shutdown).await
    }

    /// Marks the RPC `NotServing` until synchronized, then spawns the full-node sync loop.
    #[expect(
        clippy::too_many_arguments,
        reason = "assembles the full-node sync task from Rpc::serve's local state"
    )]
    async fn spawn_full_node_sync(
        state: &Arc<State>,
        tasks: &mut Tasks,
        health_reporter: tonic_health::server::HealthReporter,
        mode: &str,
        endpoint: impl Display,
        shutdown: CancellationToken,
        source_rpc: SourceRpcClient,
        readiness_threshold: u32,
        block_writer: BlockWriter,
        proof_writer: ProofWriter,
    ) {
        RpcReadiness::set_service_status(&health_reporter, tonic_health::ServingStatus::NotServing)
            .await;
        let readiness = RpcReadiness::new(health_reporter, readiness_threshold);
        tasks.spawn(
            "RPC sync",
            RpcSync {
                state: Arc::clone(state),
                block_writer,
                proof_writer,
                source_rpc,
                readiness,
            }
            .run(shutdown),
        );
        log_node_synchronizing(mode, endpoint, readiness_threshold);
    }
}

fn log_node_ready(mode: &str, endpoint: impl Display, chain_tip: BlockNumber) {
    info!(
        "Node ready",
        service.name = "miden-node",
        service.version = env!("CARGO_PKG_VERSION"),
        node.role = mode,
        rpc.listen = endpoint.to_string(),
        block.number = chain_tip
    );
}

fn log_node_synchronizing(mode: &str, endpoint: impl Display, readiness_threshold: u32) {
    info!(
        "Node started; synchronizing",
        service.name = "miden-node",
        service.version = env!("CARGO_PKG_VERSION"),
        node.role = mode,
        rpc.listen = endpoint.to_string(),
        sync.ready_threshold = readiness_threshold
    );
}

// INTERNAL SEQUENCER
// ================================================================================================

/// The internal Sequencer server.
///
/// Serves both versions of the private sequencer gRPC API. It accepts transactions already
/// authenticated by full nodes and submits them directly to the mempool without re-verification.
///
/// This must only ever be exposed on a private, network-isolated listener: callers can inject
/// transactions that the sequencer will not independently verify.
pub struct SequencerInternal {
    /// The listener the service binds to.
    pub listener: TcpListener,
    /// The read-only store state used to validate transaction reference blocks.
    pub state: Arc<State>,
    /// The in-process block producer API submissions are forwarded to.
    pub block_producer: BlockProducerApi,
    /// Account creation policy shared with the public RPC API.
    pub account_admission: AccountAdmission,
    /// gRPC server options for internal services (timeouts).
    pub grpc_options: GrpcOptions,
}

impl SequencerInternal {
    /// Serves the internal sequencer API.
    ///
    /// Executes in place (i.e. not spawned) and will run indefinitely until a fatal error is
    /// encountered.
    pub async fn serve(self, shutdown: CancellationToken) -> anyhow::Result<()> {
        let endpoint = self
            .listener
            .local_addr()
            .context("failed to read internal sequencer listen address")?;
        info!("Internal sequencer server ready", internal.listen = endpoint.to_string());

        let service = SequencerInternalService {
            state: self.state,
            block_producer: self.block_producer,
            account_admission: self.account_admission,
        };

        // Note: deliberately no accept-header / auth layers; this is a private, trusted interface
        // and is expected to be network-isolated.
        grpc::server_builder()
            .layer(CatchPanicLayer::custom(catch_panic_layer_fn))
            .layer(grpc_trace_layer())
            .timeout(self.grpc_options.request_timeout.into())
            .add_service(
                miden_sequencer_v1_sequencer_service::service(service.clone())
                    .max_decoding_message_size(
                        self.grpc_options.message_size.max_decoding_message_size.get(),
                    ),
            )
            .add_service(
                miden_sequencer_v2_sequencer_service::service(service).max_decoding_message_size(
                    self.grpc_options.message_size.max_decoding_message_size.get(),
                ),
            )
            .serve_with_incoming_shutdown(
                grpc::tcp_incoming(self.listener),
                shutdown.cancelled_owned(),
            )
            .await
            .context("failed to serve internal sequencer API")
    }
}
