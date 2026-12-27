use std::net::SocketAddr;
use std::num::NonZeroU64;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use miden_node_block_producer::Sequencer;
use miden_node_proto::clients::{
    Builder,
    NtxBuilderClient,
    RemoteProverClient,
    RpcClient,
    SequencerClient,
    ValidatorClient,
    WantsConnection,
};
use miden_node_rpc::{
    AccountAdmission,
    FundingClient,
    PreAuthSubmission,
    Rpc,
    RpcMode,
    SequencerInternal,
    ValidatorClients,
};
use miden_node_store::allowlist::AccountAllowlist;
use miden_node_store::{BlockWriter, DataDirectory, ProofWriter, State, WriterTask};
use miden_node_tracing::{info, warn};
use miden_node_utils::formatting::format_endpoint;
use miden_node_utils::shutdown::CancellationToken;
use miden_node_utils::tasks::Tasks;
use tokio::net::TcpListener;
use url::Url;

use super::block_producer::BlockProducerOptions;
use super::fee_collector::FeeCollectorAccountOptions;
use super::rpc::SyncOptions;
use super::runtime::{RuntimeConfig, RuntimeOptions};
use super::store::StoreOptions;
use super::validator::{ValidatorSubmissionTimeoutOptions, ValidatorTimeoutOptions};
use crate::admin::AdminServer;

// RUNTIME MODES
// ================================================================================================

#[derive(clap::Args, Clone, Debug)]
pub struct SequencerCommand {
    #[command(flatten)]
    pub runtime: RuntimeOptions,

    #[command(flatten)]
    pub fee_collector: FeeCollectorAccountOptions,

    #[command(flatten)]
    pub external_services: SequencerExternalServiceOptions,

    #[command(flatten)]
    pub block_producer: BlockProducerOptions,

    #[command(flatten)]
    pub store: StoreOptions,

    /// Socket address at which to serve the internal sequencer API.
    #[arg(
        long = "internal.listen",
        env = "MIDEN_NODE_SEQUENCER_INTERNAL_LISTEN",
        value_name = "IP:PORT"
    )]
    pub internal: Option<SocketAddr>,

    #[command(flatten)]
    pub admin: miden_node_utils::admin::AdminOptions,

    /// Allow unrestricted account creation. Use only on development networks.
    #[arg(long, env = "MIDEN_NODE_DISABLE_ACCOUNT_ALLOWLIST")]
    pub disable_account_allowlist: bool,
}

impl SequencerCommand {
    pub async fn handle(self, shutdown: CancellationToken) -> anyhow::Result<()> {
        self.log_starting();
        let admin_server = AdminServer::bind(self.admin.listen).await?;
        let runtime = self.runtime.runtime_config(&self.store);
        let max_decoding_message_size =
            runtime.grpc_options.message_size.max_decoding_message_size.get();
        self.validate()?;
        let fee_collector_account = self.fee_collector.read(&runtime.data_directory)?;
        let network_tx_auth = self.runtime.rpc.network_tx_auth()?;
        let (validator_clients, validator_monitors) = self
            .external_services
            .validator_clients_and_monitors(max_decoding_message_size)?;
        let (ntx_builder_client, ntx_builder_monitor) = self
            .external_services
            .ntx_builder_client_and_monitor(max_decoding_message_size)?;
        let prover_monitors =
            remote_prover_monitors(&self.block_producer, max_decoding_message_size)?;
        let allowlist = Arc::new(self.load_allowlist()?);
        let funding = self.external_services.funding_client()?;
        let account_admission = self.account_admission(Arc::clone(&allowlist), funding.clone());
        let (state, block_writer, proof_writer, writer_task) =
            load_state(&runtime, shutdown.clone()).await?;
        let _disk_monitor = state.spawn_disk_monitor(shutdown.clone());

        let sequencer = Sequencer {
            processor: validator_clients.processor().clone(),
            state: Arc::clone(&state),
            block_writer,
            proof_writer,
            validator_urls: self.external_services.validator_urls.clone(),
            validator_timeouts: self.external_services.validator_timeouts.timeouts(),
            max_decoding_message_size,
            block_prover_url: self.block_producer.block_prover.url,
            batch_prover_url: self.block_producer.batch_prover.url,
            batch_interval: self.block_producer.batch.interval.into(),
            block_interval: self.block_producer.block.interval.into(),
            signature_collection_window: self
                .block_producer
                .block
                .signature_collection_window
                .into(),
            max_txs_per_batch: self.block_producer.batch.max_txs,
            max_batches_per_block: self.block_producer.block.max_batches,
            max_concurrent_proofs: self.block_producer.block.max_concurrent_proofs,
            mempool_tx_capacity: self.block_producer.mempool.tx_capacity,
            batch_workers: self.block_producer.batch.workers,
            builder_account_id: self.block_producer.builder.wallet_account_id,
            fee_collector_account,
        }
        .start(shutdown.clone())
        .await
        .context("failed to start sequencer")?;
        let block_producer = sequencer.api();
        let validator_config = sequencer.validator_config();

        let rpc = Rpc {
            listener: bind_rpc(runtime.rpc_listen).await?,
            state: Arc::clone(&state),
            mode: RpcMode::sequencer(
                block_producer.clone(),
                validator_clients,
                account_admission.clone(),
            ),
            ntx_builder: Some(ntx_builder_client),
            transaction_encryption_key_refresh_interval: self
                .runtime
                .rpc
                .transaction_encryption_key_refresh_interval
                .into(),
            grpc_options: runtime.grpc_options,
            network_tx_auth,
            sync_account: self.runtime.rpc.sync_account.into(),
        };
        let mut tasks = Tasks::new();
        tasks.spawn("sequencer", sequencer.wait());
        tasks.spawn("RPC server", rpc.serve(shutdown.clone()));
        tasks.spawn("store block writer", join_store_writer(writer_task));
        if let Some(server) = admin_server {
            let admin_api = server.serve(allowlist, funding, validator_config, shutdown.clone());
            tasks.spawn("sequencer admin API", admin_api);
        }
        spawn_validator_monitors(&mut tasks, validator_monitors, &shutdown);
        tasks.spawn_infallible(
            "ntx-builder connection monitor",
            ntx_builder_monitor.monitor::<NtxBuilderClient>("ntx-builder", shutdown.clone()),
        );
        spawn_prover_monitors(&mut tasks, prover_monitors, &shutdown);
        if let Some(internal_listen) = self.internal {
            let sequencer_internal = SequencerInternal {
                listener: bind_rpc(internal_listen).await?,
                state,
                block_producer,
                account_admission,
                grpc_options: runtime.grpc_options,
            };
            tasks.spawn("sequencer internal server", sequencer_internal.serve(shutdown.clone()));
        }

        tasks.join_next_or_cancelled(shutdown).await
    }

    fn account_admission(
        &self,
        allowlist: Arc<AccountAllowlist>,
        funding: Option<FundingClient>,
    ) -> AccountAdmission {
        if self.disable_account_allowlist {
            warn!("Account allowlist enforcement is disabled");
            AccountAdmission::disabled(allowlist)
        } else {
            AccountAdmission::enabled(allowlist)
        }
        .with_funding_client(funding)
    }

    fn load_allowlist(&self) -> anyhow::Result<AccountAllowlist> {
        let data_directory = DataDirectory::load(self.runtime.data_directory.clone())?;
        // Chain bootstrap does not create the allowlist database. A promoted full node can reach
        // sequencer startup without it.
        let allowlist_path = data_directory.allowlist_database_path();
        if !fs_err::exists(&allowlist_path).context("failed to check account allowlist database")? {
            AccountAllowlist::bootstrap(&allowlist_path)
                .context("failed to bootstrap account allowlist database")?;
        }
        AccountAllowlist::load(allowlist_path).context("failed to load account allowlist database")
    }

    /// Checks the block production options and the validator deadlines.
    fn validate(&self) -> anyhow::Result<()> {
        self.block_producer.validate()?;
        self.external_services.validator_timeouts.validate()
    }

    fn log_starting(&self) {
        info!(
            "Starting node",
            service.name = "miden-node",
            service.version = env!("CARGO_PKG_VERSION"),
            node.role = "sequencer",
            rpc.listen = self.runtime.rpc.listen.to_string(),
            internal.listen = self
                .internal
                .map_or_else(|| "disabled".to_owned(), |address| address.to_string(),),
            data.directory = self.runtime.data_directory.as_path(),
            validator.endpoints = self
                .external_services
                .validator_urls
                .iter()
                .map(format_endpoint)
                .collect::<Vec<_>>()
                .join(","),
            ntx_builder.endpoint = format_endpoint(&self.external_services.ntx_builder_url),
            block.interval = self.block_producer.block.interval.to_string(),
            block.signature_collection_window =
                self.block_producer.block.signature_collection_window.to_string(),
            batch.interval = self.block_producer.batch.interval.to_string(),
            db.sqlite.connection_pool_size = self.store.sqlite.connection_pool_size.get()
        );
    }
}

#[derive(clap::Args, Clone, Debug)]
pub struct SequencerExternalServiceOptions {
    /// Internal private transaction processor.
    #[arg(long, env = "MIDEN_NODE_PRIVATE_PROCESSOR_URL")]
    pub private_processor_url: Url,

    /// The validator service gRPC URLs.
    ///
    /// Repeat the flag once per validator (`--validator.url <URL> --validator.url <URL>`); the
    /// environment variable takes a comma-separated list. Transactions are submitted to, and
    /// blocks are signed by, every validator.
    #[arg(
        long = "validator.url",
        env = "MIDEN_NODE_VALIDATOR_URL",
        value_name = "URL",
        value_delimiter = ',',
        required = true
    )]
    pub validator_urls: Vec<Url>,

    #[command(flatten)]
    pub validator_timeouts: ValidatorTimeoutOptions,

    /// The network transaction builder service gRPC URL.
    #[arg(long = "ntx-builder.url", env = "MIDEN_NODE_NTX_BUILDER_URL", value_name = "URL")]
    pub ntx_builder_url: Url,

    /// Base URL of the funding service for new account registrations.
    #[arg(
        long = "funding-service.url",
        env = "MIDEN_NODE_FUNDING_SERVICE_URL",
        value_name = "URL",
        requires = "funding_service_amount"
    )]
    pub funding_service_url: Option<Url>,

    /// Amount of the native asset to request per new registration, in base units.
    #[arg(
        long = "funding-service.amount",
        env = "MIDEN_NODE_FUNDING_SERVICE_AMOUNT",
        value_name = "AMOUNT",
        requires = "funding_service_url"
    )]
    pub funding_service_amount: Option<NonZeroU64>,
}

impl SequencerExternalServiceOptions {
    fn funding_client(&self) -> anyhow::Result<Option<FundingClient>> {
        match (&self.funding_service_url, self.funding_service_amount) {
            (Some(url), Some(amount)) => FundingClient::new(url.clone(), amount).map(Some),
            (None, None) => Ok(None),
            _ => anyhow::bail!("funding service URL and amount must be configured together"),
        }
    }

    fn validator_clients_and_monitors(
        &self,
        max_decoding_message_size: usize,
    ) -> anyhow::Result<(ValidatorClients, Vec<Builder<WantsConnection>>)> {
        let timeouts = self.validator_timeouts.timeouts();
        let builders = self
            .validator_urls
            .iter()
            .map(|url| {
                Ok(Builder::new(url.clone())
                    .max_decoding_message_size(max_decoding_message_size)
                    .with_tls()?
                    .with_timeout(timeouts.total)
                    .without_metadata_version()
                    .without_metadata_genesis()
                    .with_otel_context_injection())
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        let clients =
            builders.iter().cloned().map(Builder::connect_lazy::<ValidatorClient>).collect();
        let clients = ValidatorClients::new(
            miden_node_block_producer::Processor::new(
                self.private_processor_url.clone(),
                timeouts.total,
                max_decoding_message_size,
            )?,
            clients,
            timeouts.transaction_request,
        )?;
        Ok((clients, builders))
    }

    fn ntx_builder_client_and_monitor(
        &self,
        max_decoding_message_size: usize,
    ) -> anyhow::Result<(NtxBuilderClient, Builder<WantsConnection>)> {
        let builder = Builder::new(self.ntx_builder_url.clone())
            .max_decoding_message_size(max_decoding_message_size)
            .with_tls()?
            .without_metadata_version()
            .without_metadata_genesis()
            .with_otel_context_injection();
        let client = builder.clone().connect_lazy::<NtxBuilderClient>();
        Ok((client, builder))
    }
}

#[derive(clap::Args, Clone, Debug)]
pub struct FullNodeCommand {
    #[command(flatten)]
    pub admin: miden_node_utils::admin::AdminOptions,

    #[command(flatten)]
    pub runtime: RuntimeOptions,

    #[command(flatten)]
    pub sync: SyncOptions,

    #[command(flatten)]
    pub store: StoreOptions,

    /// The validator service gRPC URLs.
    ///
    /// Repeat the flag once per validator (`--validator.url <URL> --validator.url <URL>`); the
    /// environment variable takes a comma-separated list. Transactions are submitted to every
    /// validator.
    #[arg(
        long = "validator.url",
        env = "MIDEN_NODE_VALIDATOR_URL",
        value_name = "URL",
        value_delimiter = ',',
        requires_all = ["sequencer_url", "private_processor_url"]
    )]
    pub validator_urls: Vec<Url>,

    #[command(flatten)]
    pub validator_timeouts: ValidatorSubmissionTimeoutOptions,

    /// Internal private transaction processor for pre-authenticated submission.
    #[arg(long, env = "MIDEN_NODE_PRIVATE_PROCESSOR_URL", requires = "validator_urls")]
    pub private_processor_url: Option<Url>,

    /// The sequencer's internal service gRPC URL.
    #[arg(
        long = "sequencer.internal.url",
        env = "MIDEN_NODE_SEQUENCER_INTERNAL_URL",
        value_name = "URL",
        requires = "validator_urls"
    )]
    pub sequencer_url: Option<Url>,
}

struct PreAuthComponents {
    submission: Option<PreAuthSubmission>,
    validator_monitors: Vec<Builder<WantsConnection>>,
    sequencer_monitor: Option<Builder<WantsConnection>>,
}

impl FullNodeCommand {
    pub async fn handle(self, shutdown: CancellationToken) -> anyhow::Result<()> {
        self.admin.run(shutdown.clone(), self.run(shutdown)).await
    }

    async fn run(self, shutdown: CancellationToken) -> anyhow::Result<()> {
        self.log_starting();
        let runtime = self.runtime.runtime_config(&self.store);
        let source_rpc = self
            .sync
            .source_rpc_client(runtime.grpc_options.message_size.max_decoding_message_size.get())?;
        let PreAuthComponents {
            submission: pre_auth,
            validator_monitors,
            sequencer_monitor,
        } = self.pre_auth_components()?;
        let network_tx_auth = self.runtime.rpc.network_tx_auth()?;
        let (state, block_writer, proof_writer, writer_task) =
            load_state(&runtime, shutdown.clone()).await?;
        let _disk_monitor = state.spawn_disk_monitor(shutdown.clone());

        let rpc = Rpc {
            listener: bind_rpc(runtime.rpc_listen).await?,
            state,
            mode: RpcMode::full_node(
                source_rpc,
                self.sync.readiness_threshold,
                pre_auth,
                block_writer,
                proof_writer,
            ),
            ntx_builder: None,
            transaction_encryption_key_refresh_interval: self
                .runtime
                .rpc
                .transaction_encryption_key_refresh_interval
                .into(),
            grpc_options: runtime.grpc_options,
            network_tx_auth,
            sync_account: self.runtime.rpc.sync_account.into(),
        };
        let mut tasks = Tasks::new();
        tasks.spawn("RPC server", rpc.serve(shutdown.clone()));
        tasks.spawn("store block writer", join_store_writer(writer_task));
        spawn_validator_monitors(&mut tasks, validator_monitors, &shutdown);
        if let Some(sequencer_monitor) = sequencer_monitor {
            tasks.spawn_infallible(
                "sequencer connection monitor",
                sequencer_monitor.monitor::<SequencerClient>("sequencer", shutdown.clone()),
            );
        }

        tasks.join_next_or_cancelled(shutdown).await
    }

    fn pre_auth_components(&self) -> anyhow::Result<PreAuthComponents> {
        let max_decoding_message_size =
            self.runtime.rpc.grpc.message_size.max_decoding_message_size.get();
        // Clap enforces that the sequencer URL and at least one validator URL come together.
        let Some(sequencer_url) = self.sequencer_url.as_ref() else {
            return Ok(PreAuthComponents {
                submission: None,
                validator_monitors: Vec::new(),
                sequencer_monitor: None,
            });
        };
        self.validator_timeouts.validate()?;
        let sequencer_builder = Builder::new(sequencer_url.clone())
            .max_decoding_message_size(max_decoding_message_size)
            .with_tls()
            .expect("TLS is enabled")
            .with_timeout(Duration::from_secs(5))
            .without_metadata_version()
            .without_metadata_genesis()
            .with_otel_context_injection();
        let sequencer = sequencer_builder.clone().connect_lazy::<SequencerClient>();
        let validator_builders = self
            .validator_urls
            .iter()
            .map(|url| {
                Builder::new(url.clone())
                    .max_decoding_message_size(max_decoding_message_size)
                    .with_tls()
                    .expect("TLS is enabled")
                    .with_timeout(self.validator_timeouts.timeout.into())
                    .without_metadata_version()
                    .without_metadata_genesis()
                    .with_otel_context_injection()
            })
            .collect::<Vec<_>>();
        let validators = validator_builders
            .iter()
            .cloned()
            .map(Builder::connect_lazy::<ValidatorClient>)
            .collect();
        let pre_auth = PreAuthSubmission::new(
            miden_node_block_producer::Processor::new(
                self.private_processor_url.clone().context("missing processor URL")?,
                self.validator_timeouts.timeout.into(),
                max_decoding_message_size,
            )?,
            validators,
            self.validator_timeouts.transaction_request_timeout.into(),
            sequencer,
        )?;
        Ok(PreAuthComponents {
            submission: Some(pre_auth),
            validator_monitors: validator_builders,
            sequencer_monitor: Some(sequencer_builder),
        })
    }

    fn log_starting(&self) {
        info!(
            "Starting node",
            service.name = "miden-node",
            service.version = env!("CARGO_PKG_VERSION"),
            node.role = "full",
            rpc.listen = self.runtime.rpc.listen.to_string(),
            data.directory = self.runtime.data_directory.as_path(),
            sync.block_source.endpoint = format_endpoint(&self.sync.block_source_url()),
            sync.ready_threshold = self.sync.readiness_threshold,
            validator.endpoints = if self.validator_urls.is_empty() {
                "disabled".to_owned()
            } else {
                self.validator_urls.iter().map(format_endpoint).collect::<Vec<_>>().join(",")
            },
            sequencer.endpoint = self
                .sequencer_url
                .as_ref()
                .map_or_else(|| "disabled".to_owned(), format_endpoint,),
            db.sqlite.connection_pool_size = self.store.sqlite.connection_pool_size.get()
        );
    }
}

impl SyncOptions {
    fn source_rpc_client(&self, max_decoding_message_size: usize) -> anyhow::Result<RpcClient> {
        Ok(Builder::new(self.block_source_url())
            .max_decoding_message_size(max_decoding_message_size)
            .with_tls()?
            .without_metadata_version()
            .without_metadata_genesis()
            .with_otel_context_injection()
            .connect_lazy::<RpcClient>())
    }
}

async fn load_state(
    runtime: &RuntimeConfig,
    shutdown: CancellationToken,
) -> anyhow::Result<(Arc<State>, BlockWriter, ProofWriter, WriterTask)> {
    let loaded = State::load_with_database_options(
        &runtime.data_directory,
        runtime.storage_options.clone(),
        runtime.database_options,
    )
    .await
    .context("failed to load state")?;

    Ok(loaded.start(shutdown))
}

/// Supervises the store's write worker task.
///
/// On shutdown the task-drain loop waits for the writer to finish any in-flight block write and
/// close its storage; an early exit or panic surfaces through the task set like any other task
/// failure.
async fn join_store_writer(writer_task: WriterTask) -> anyhow::Result<()> {
    writer_task.await.map_err(anyhow::Error::from)
}

async fn bind_rpc(listen: SocketAddr) -> anyhow::Result<TcpListener> {
    TcpListener::bind(listen)
        .await
        .with_context(|| format!("failed to bind RPC listener to {listen}"))
}

fn remote_prover_monitors(
    options: &BlockProducerOptions,
    max_decoding_message_size: usize,
) -> anyhow::Result<Vec<(&'static str, Builder<WantsConnection>)>> {
    let mut monitors = Vec::new();
    for (name, endpoint) in [
        ("block-prover", &options.block_prover.url),
        ("batch-prover", &options.batch_prover.url),
    ] {
        if let Some(endpoint) = endpoint {
            let monitor = Builder::new(endpoint.clone())
                .max_decoding_message_size(max_decoding_message_size)
                .with_tls()?
                .without_metadata_version()
                .without_metadata_genesis()
                .without_auth_header()
                .with_otel_context_injection();
            monitors.push((name, monitor));
        }
    }
    Ok(monitors)
}

fn spawn_prover_monitors(
    tasks: &mut Tasks,
    prover_monitors: Vec<(&'static str, Builder<WantsConnection>)>,
    shutdown: &CancellationToken,
) {
    for (name, monitor) in prover_monitors {
        tasks.spawn_infallible(
            format!("{name} connection monitor"),
            monitor.monitor::<RemoteProverClient>(name, shutdown.clone()),
        );
    }
}

fn spawn_validator_monitors(
    tasks: &mut Tasks,
    validator_monitors: Vec<Builder<WantsConnection>>,
    shutdown: &CancellationToken,
) {
    for (index, validator_monitor) in validator_monitors.into_iter().enumerate() {
        tasks.spawn_infallible(
            format!("validator {index} connection monitor"),
            validator_monitor.monitor::<ValidatorClient>("validator", shutdown.clone()),
        );
    }
}
