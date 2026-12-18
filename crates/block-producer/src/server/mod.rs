use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use miden_node_proto::clients::ValidatorClient;
use miden_node_proto::domain::sequencer::{TransactionCandidate, TransactionInputs};
use miden_node_store::state::{BlockWriter, ProofWriter, State};
use miden_node_tracing::{debug, error, info, instrument};
use miden_node_utils::formatting::{format_input_notes, format_output_notes};
use miden_node_utils::shutdown::CancellationToken;
use miden_node_utils::tasks::Tasks;
use miden_objects::account_file::AccountFile;
use miden_protocol::account::AccountId;
use miden_protocol::batch::{ProposedBatch, ProvenBatch};
use miden_protocol::block::BlockNumber;
use miden_protocol::transaction::ProvenTransaction;
use tokio::sync::{Mutex, RwLock};
use tokio::task::JoinHandle;
use url::Url;

use crate::batch_builder::{BatchBuilder, BatchProver};
use crate::block_builder::BlockBuilder;
use crate::block_prover::BlockProver;
use crate::domain::batch::BatchParameters;
use crate::domain::transaction::validate_transaction_code;
use crate::errors::{MempoolSubmissionError, StateConflict};
use crate::fee_collector::FeeCollectionProver;
use crate::mempool::{BatchBudget, BlockBudget, Mempool, MempoolConfig, SharedMempool};
use crate::store::get_tx_inputs;
use crate::{CACHED_MEMPOOL_STATS_UPDATE_INTERVAL, proof_scheduler};

#[cfg(test)]
mod tests;

/// Configuration for the in-process block producer API.
#[derive(Clone, Copy, Debug)]
pub struct BlockProducerApiConfig {
    /// The maximum number of transactions per batch.
    pub max_txs_per_batch: NonZeroUsize,
    /// The maximum number of batches per block.
    pub max_batches_per_block: NonZeroUsize,
    /// The maximum number of inflight transactions allowed in the mempool at once.
    pub mempool_tx_capacity: NonZeroUsize,
}

impl Default for BlockProducerApiConfig {
    fn default() -> Self {
        Self {
            max_txs_per_batch: crate::DEFAULT_MAX_TXS_PER_BATCH,
            max_batches_per_block: crate::DEFAULT_MAX_BATCHES_PER_BLOCK,
            mempool_tx_capacity: crate::DEFAULT_MEMPOOL_TX_CAPACITY,
        }
    }
}

impl BlockProducerApiConfig {
    fn mempool_config(self) -> MempoolConfig {
        MempoolConfig {
            batch_budget: BatchBudget::new(self.max_txs_per_batch.get()),
            max_txs_per_batch: self.max_txs_per_batch.get(),
            block_budget: BlockBudget {
                batches: self.max_batches_per_block.get(),
                ..BlockBudget::default()
            },
            tx_capacity: self.mempool_tx_capacity,
            ..Default::default()
        }
    }
}

/// Deadlines for requests to the validator components.
///
/// Each validator operation retries transient failures until `total` expires. Every attempt is
/// bounded by the request deadline for its operation, which must cover the validator's processing
/// time: an attempt that expires is abandoned and its connection replaced before the retry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ValidatorTimeouts {
    /// Total time for one validator operation, including retries and backoff.
    pub total: Duration,
    /// Deadline for one block-signing request.
    pub block_request: Duration,
    /// Deadline for one transaction-validation request.
    pub transaction_request: Duration,
}

impl Default for ValidatorTimeouts {
    fn default() -> Self {
        Self {
            total: crate::DEFAULT_VALIDATOR_TIMEOUT,
            block_request: crate::DEFAULT_VALIDATOR_BLOCK_REQUEST_TIMEOUT,
            transaction_request: crate::DEFAULT_VALIDATOR_TRANSACTION_REQUEST_TIMEOUT,
        }
    }
}

/// The sequencer runtime configuration.
///
/// Specifies how to connect to the validator and prover components.
pub struct Sequencer {
    /// Maximum encoded size accepted by every outgoing gRPC client.
    pub max_decoding_message_size: usize,
    /// The read-only store state shared with the block producer.
    pub state: Arc<State>,
    /// The store's block-write capability, handed to the block builder.
    pub block_writer: BlockWriter,
    /// The store's proof-write capability, handed to the proof scheduler.
    pub proof_writer: ProofWriter,
    /// The addresses of the validator components.
    pub validator_urls: Vec<Url>,
    /// The deadlines for calls to the validator components.
    pub validator_timeouts: ValidatorTimeouts,
    /// The address of the block prover component.
    pub block_prover_url: Option<Url>,
    /// The address of the batch prover component. Batches are proved locally when absent.
    pub batch_prover_url: Option<Url>,
    /// The address of the fee prover component. Fee collection transactions are proved locally when
    /// absent.
    pub fee_prover_url: Option<Url>,
    /// Deadline for one remote fee collection proof, after which it is proved locally.
    pub fee_prover_timeout: Duration,
    /// Maximum delay before pending transactions are selected for a partial batch.
    pub batch_interval: Duration,
    /// The interval at which to produce blocks.
    pub block_interval: Duration,
    /// Time from the start of signing to collect signatures beyond quorum.
    pub signature_collection_window: Duration,
    /// The maximum number of transactions per batch.
    pub max_txs_per_batch: NonZeroUsize,
    /// The maximum number of batches per block.
    pub max_batches_per_block: NonZeroUsize,
    /// The maximum number of concurrent block proofs to schedule.
    pub max_concurrent_proofs: NonZeroUsize,

    /// The maximum number of inflight transactions allowed in the mempool at once.
    pub mempool_tx_capacity: NonZeroUsize,

    /// The number of concurrent batch-builder workers.
    pub batch_workers: NonZeroUsize,

    /// The batch builder account that receives collected fees.
    pub builder_account_id: AccountId,

    /// The deployed fee collector account and its signing key.
    pub fee_collector_account: AccountFile,
}

// BLOCK PRODUCER
// ================================================================================================

impl Sequencer {
    /// Checks the deployed collector, then starts the sequencer tasks and returns its API.
    pub async fn start(self, shutdown: CancellationToken) -> Result<SequencerHandle> {
        info!("Initializing sequencer");
        let state = self.state;
        let fee_collector_account =
            crate::fee_collector::load_deployed_collector(&state, self.fee_collector_account)
                .await?;
        let validators = self
            .validator_urls
            .into_iter()
            .map(|url| {
                ValidatorClient::new(
                    url,
                    self.validator_timeouts.total,
                    self.max_decoding_message_size,
                )
            })
            .collect::<Result<Vec<_>>>()?;
        let block_builder = BlockBuilder::new(
            Arc::clone(&state),
            self.block_writer,
            validators.clone(),
            self.block_interval,
            self.signature_collection_window,
            self.validator_timeouts.block_request,
        );
        let validator_config = block_builder.validator_config.clone();
        let batch_prover = match self.batch_prover_url {
            Some(url) => BatchProver::remote(url, self.max_decoding_message_size)?,
            None => BatchProver::new(),
        };
        let fee_prover = match self.fee_prover_url {
            Some(url) => FeeCollectionProver::remote(
                url,
                self.fee_prover_timeout,
                self.max_decoding_message_size,
            )?,
            None => FeeCollectionProver::Local,
        };
        let batch_builder = BatchBuilder::new(
            Arc::clone(&state),
            self.batch_workers,
            self.batch_interval,
            batch_prover,
            fee_prover,
            self.builder_account_id,
            fee_collector_account,
            validators,
            self.validator_timeouts.transaction_request,
        )?;
        let api_config = BlockProducerApiConfig {
            max_txs_per_batch: self.max_txs_per_batch,
            max_batches_per_block: self.max_batches_per_block,
            mempool_tx_capacity: self.mempool_tx_capacity,
        };
        let mempool = Mempool::shared(state.committed_tip(), api_config.mempool_config());
        let api = BlockProducerApi::from_shared_mempool(mempool.clone(), state, shutdown.clone());
        let block_prover = if let Some(url) = self.block_prover_url {
            Arc::new(BlockProver::remote(url, self.max_decoding_message_size)?)
        } else {
            Arc::new(BlockProver::local())
        };
        let chain_tip_rx = api.state.subscribe_committed_tip();
        info!("Sequencer initialized");

        // Spawn batch builder, block builder, and proof scheduler. The builders communicate
        // indirectly via a shared mempool.
        //
        // These should run forever, so if any complete or fail, the sequencer reports the failure
        // and aborts the rest when the task set is dropped.
        let mut tasks = Tasks::new();

        tasks.spawn("batch-builder", {
            let mempool = mempool.clone();
            let shutdown = shutdown.clone();
            async { batch_builder.run(mempool, shutdown).await }
        });
        tasks.spawn("block-builder", {
            let mempool = mempool.clone();
            let shutdown = shutdown.clone();
            async { Box::pin(block_builder.run(mempool, shutdown)).await }
        });
        tasks.spawn("proof-scheduler", {
            let state = Arc::clone(&api.state);
            let proof_writer = self.proof_writer;
            let shutdown = shutdown.clone();
            async move {
                proof_scheduler::run(
                    block_prover,
                    state,
                    proof_writer,
                    chain_tip_rx,
                    self.max_concurrent_proofs,
                    shutdown,
                )
                .await
            }
        });
        let task = tokio::spawn(async move { tasks.join_next_or_cancelled(shutdown).await });

        Ok(SequencerHandle { api, task, validator_config })
    }
}

/// Running sequencer tasks plus the API used to submit work to them.
pub struct SequencerHandle {
    api: BlockProducerApi,
    task: JoinHandle<anyhow::Result<()>>,
    validator_config: crate::validator_config::ValidatorConfigState,
}

impl SequencerHandle {
    /// Returns access to the sequencer's validator configuration registration.
    pub fn validator_config(&self) -> crate::validator_config::ValidatorConfigState {
        self.validator_config.clone()
    }

    /// Returns a cloneable handle to the block producer API.
    pub fn api(&self) -> BlockProducerApi {
        self.api.clone()
    }

    /// Waits for the sequencer tasks to end.
    pub async fn wait(self) -> anyhow::Result<()> {
        self.task.await?
    }
}

// BLOCK PRODUCER API
// ================================================================================================

/// In-process block producer API used by the RPC layer.
#[derive(Clone)]
pub struct BlockProducerApi {
    /// The mutex effectively rate limits incoming transactions into the mempool by forcing them
    /// through a queue.
    ///
    /// This gives mempool users such as the batch and block builders equal footing with __all__
    /// incoming transactions combined. Without this incoming transactions would greatly restrict
    /// the block-producers usage of the mempool.
    mempool: Arc<Mutex<SharedMempool>>,

    state: Arc<State>,

    /// Cached mempool statistics that are updated periodically to avoid locking the mempool for
    /// each status request.
    cached_mempool_stats: Arc<RwLock<MempoolStats>>,
}

impl std::fmt::Debug for BlockProducerApi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlockProducerApi").finish_non_exhaustive()
    }
}

/// Current block producer status.
#[derive(Clone, Debug)]
pub struct BlockProducerStatus {
    /// The block producer crate version.
    pub version: String,
    /// Human-readable status string.
    pub status: String,
    /// The mempool's current view of the chain tip height.
    pub chain_tip: BlockNumber,
    /// Cached mempool statistics.
    pub mempool_stats: MempoolStats,
}

impl BlockProducerApi {
    /// Creates an API backed by a fresh mempool.
    ///
    /// The background mempool statistics updater runs until `shutdown` is cancelled.
    pub fn new(
        state: Arc<State>,
        chain_tip: BlockNumber,
        config: BlockProducerApiConfig,
        shutdown: CancellationToken,
    ) -> Self {
        Self::from_shared_mempool(
            Mempool::shared(chain_tip, config.mempool_config()),
            state,
            shutdown,
        )
    }

    fn from_shared_mempool(
        mempool: SharedMempool,
        state: Arc<State>,
        shutdown: CancellationToken,
    ) -> Self {
        let cached_mempool_stats =
            mempool.lock().map_or_default(|mempool| MempoolStats::from_mempool(&mempool));
        let api = Self {
            mempool: Arc::new(Mutex::new(mempool)),
            state,
            cached_mempool_stats: Arc::new(RwLock::new(cached_mempool_stats)),
        };
        api.spawn_mempool_stats_updater(shutdown);
        api
    }

    /// Starts a background task that periodically updates the cached mempool statistics.
    ///
    /// This prevents the need to lock the mempool for each status request.
    fn spawn_mempool_stats_updater(&self, shutdown: CancellationToken) {
        let cached_mempool_stats = Arc::clone(&self.cached_mempool_stats);
        let mempool = Arc::clone(&self.mempool);

        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };

        handle.spawn(async move {
            let mempool = mempool.lock().await.clone();
            let mut interval = tokio::time::interval(CACHED_MEMPOOL_STATS_UPDATE_INTERVAL);

            loop {
                tokio::select! {
                    () = shutdown.cancelled() => return,
                    _ = interval.tick() => {},
                }

                let stats = {
                    let Ok(mempool) = mempool.lock() else {
                        error!(
                            anyhow::anyhow!("mempool lock poisoned"),
                            "Mempool lock poisoned, stopping mempool stats updater"
                        );
                        return;
                    };
                    MempoolStats::from_mempool(&mempool)
                };

                let mut cache = cached_mempool_stats.write().await;
                *cache = stats;
            }
        });
    }

    // ENDPOINTS
    // --------------------------------------------------------------------------------------------

    #[instrument(name = "submit_proven_tx")]
    pub async fn submit_proven_tx(
        &self,
        tx: ProvenTransaction,
    ) -> Result<BlockNumber, MempoolSubmissionError> {
        debug!(
            "Submitting transaction",
            transaction.id = tx.id(),
            account.id = tx.account_id(),
            account.initial_state.commitment = tx.account_update().initial_state_commitment(),
            account.final_state.commitment = tx.account_update().final_state_commitment(),
            transaction.input_notes = format_input_notes(tx.input_notes()),
            transaction.output_notes = format_output_notes(tx.output_notes()),
            transaction.reference_block.commitment = tx.ref_block_commitment()
        );
        debug!("Transaction proof received");

        // Authenticate against the local store, then add to the mempool.
        let inputs = get_tx_inputs(&self.state, &tx).await?;
        // SAFETY: we assume that the rpc component has verified the transaction proof already.
        let tx = TransactionCandidate::new_unchecked(tx.into(), inputs)
            .map_err(StateConflict::from)
            .map_err(MempoolSubmissionError::AuthenticationFailed)?;
        self.submit_authenticated_tx(tx).await
    }

    /// Adds a transaction that has already been authenticated.
    #[instrument(name = "submit_authenticated_tx")]
    #[expect(clippy::let_and_return, reason = "required to lengthen arc lifetime")]
    pub async fn submit_authenticated_tx(
        &self,
        tx: TransactionCandidate,
    ) -> Result<BlockNumber, MempoolSubmissionError> {
        validate_transaction_code(tx.raw_proven_transaction())?;
        let shared_mempool = self.mempool.lock().await;
        // We need the let binding here to avoid E0597 `shared_mempool` does not live long enough
        let result = shared_mempool
            .lock()
            .map_err(MempoolSubmissionError::MempoolPoisoned)?
            .add_transaction(tx.into());
        result
    }

    #[instrument(name = "submit_proven_tx_batch")]
    pub async fn submit_proven_tx_batch(
        &self,
        proof: ProvenBatch,
        batch: ProposedBatch,
    ) -> Result<BlockNumber, MempoolSubmissionError> {
        // We assume that the rpc component has verified everything, including the transaction
        // proofs.

        // Authenticate each transaction against the local store, then add the batch to the mempool.
        let mut inputs = Vec::with_capacity(batch.transactions().len());
        for tx in batch.transactions() {
            inputs.push(get_tx_inputs(&self.state, tx).await?);
        }

        self.submit_authenticated_tx_batch(proof, batch, inputs).await
    }

    /// Adds a batch whose transactions have already been authenticated against the store to the
    /// mempool.
    ///
    /// # Panics
    ///
    /// Panics if the number of transactions in `batch` does not match the number of inputs in
    /// `inputs`.
    #[instrument(name = "submit_authenticated_tx_batch")]
    #[expect(clippy::let_and_return)]
    pub async fn submit_authenticated_tx_batch(
        &self,
        proof: ProvenBatch,
        batch: ProposedBatch,
        inputs: Vec<TransactionInputs>,
    ) -> Result<BlockNumber, MempoolSubmissionError> {
        assert_eq!(
            batch.transactions().len(),
            inputs.len(),
            "transaction inputs must match the batch's transactions"
        );

        let parameters = BatchParameters {
            reference_block: batch.reference_block_header().block_num(),
        };
        let mut txs = Vec::with_capacity(batch.transactions().len());
        for (tx, inputs) in batch.transactions().iter().zip(inputs) {
            validate_transaction_code(tx)?;
            // SAFETY: We assume that the rpc component has verified the transaction proofs, as well
            // as the batch integrity itself.
            let tx = TransactionCandidate::new_unchecked(Arc::clone(tx), inputs)
                .map(Arc::new)
                .map_err(StateConflict::from)
                .map_err(MempoolSubmissionError::StateConflict)?;
            txs.push(tx);
        }

        let shared_mempool = self.mempool.lock().await;
        // We need the let binding here to avoid E0597 `shared_mempool` does not live long enough
        let result = shared_mempool
            .lock()
            .map_err(MempoolSubmissionError::MempoolPoisoned)?
            .add_user_batch(&txs, parameters, Arc::new(proof));
        result
    }

    pub async fn status(&self) -> BlockProducerStatus {
        let mempool_stats = *self.cached_mempool_stats.read().await;

        BlockProducerStatus {
            version: env!("CARGO_PKG_VERSION").to_string(),
            status: "connected".to_string(),
            chain_tip: mempool_stats.chain_tip,
            mempool_stats,
        }
    }
}

// MEMPOOL STATISTICS
// ================================================================================================

/// Mempool statistics that are updated periodically to avoid locking the mempool.
#[derive(Clone, Copy, Debug, Default)]
pub struct MempoolStats {
    /// The mempool's current view of the chain tip height.
    pub chain_tip: BlockNumber,
    /// Number of transactions that have not yet been committed.
    pub uncommitted_transactions: u64,
    /// Number of transactions currently in the mempool waiting to be batched.
    pub unbatched_transactions: u64,
    /// Number of batches currently being proven.
    pub proposed_batches: u64,
    /// Number of proven batches waiting for block inclusion.
    pub proven_batches: u64,
}

impl MempoolStats {
    fn from_mempool(mempool: &Mempool) -> Self {
        Self {
            chain_tip: mempool.committed_chain_tip(),
            uncommitted_transactions: mempool.uncommitted_transactions_count() as u64,
            unbatched_transactions: mempool.unbatched_transactions_count() as u64,
            proposed_batches: mempool.proposed_batches_count() as u64,
            proven_batches: mempool.proven_batches_count() as u64,
        }
    }
}
