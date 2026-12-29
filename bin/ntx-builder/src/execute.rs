use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use backon::ExponentialBuilder;
use miden_node_code_registry::CodeRegistry;
use miden_node_proto::domain::account::{AccountHeaders, AccountSyncState};
use miden_node_proto::generated::miden::node::v2::ErrorReason;
use miden_node_tracing::spawn::spawn_blocking_in_current_span;
use miden_node_tracing::{ErrorSpanExt, Instrument, info, instrument, miden_span_record, warn};
use miden_node_utils::lru_cache::LruCache;
use miden_node_utils::retry::{self, Retryable};
use miden_protocol::account::{
    Account,
    AccountCode,
    AccountHeader,
    AccountId,
    AccountStorage,
    AccountStorageHeader,
    PartialAccount,
    PartialStorage,
    StorageMap,
    StorageMapKey,
    StorageMapWitness,
    StorageSlot,
    StorageSlotContent,
    StorageSlotName,
    StorageSlotType,
};
use miden_protocol::assembly::mast::MastForestError;
use miden_protocol::asset::{Asset, AssetId, AssetVault, AssetWitness, PartialVault};
use miden_protocol::block::account_tree::AccountWitness;
use miden_protocol::block::code_tree::{CodeTreeRoot, CodeWitness};
use miden_protocol::block::{BlockHeader, BlockNumber};
use miden_protocol::code::ProcedureRoot;
use miden_protocol::crypto::merkle::smt::SmtProofError;
use miden_protocol::errors::{AccountError, AssetError, TransactionInputError};
use miden_protocol::note::{Note, NoteId, NoteScript};
use miden_protocol::protocol_config::ProtocolConfig;
use miden_protocol::transaction::{
    AccountInputs,
    InputNote,
    InputNotes,
    PartialBlockchain,
    ProvableTransaction,
    ProvenTransaction,
    TransactionId,
    TransactionInputs,
};
use miden_protocol::vm::FutureMaybeSend;
use miden_protocol::{MastForest, Word};
use miden_standards::account::fees::FeePolicyManager;
use miden_standards::tx_script::ExpirationTransactionScript;
use miden_tx::auth::UnreachableAuth;
use miden_tx::{
    DataStore,
    DataStoreError,
    ExecutionOptions,
    FailedNote,
    LoadedMastForest,
    MastForestStore,
    NoteCheckerError,
    NoteConsumptionChecker,
    TransactionExecutor,
    TransactionExecutorError,
    TransactionMastStore,
    TransactionProverError,
};

use crate::account_cache::{AccountCache, CachedAccount};
use crate::candidate::{SponsoredFeatureNote, TransactionCandidate};
use crate::clients::{RemoteTransactionProver, RpcClient, RpcError, log_transient_retry};
use crate::db::NtxDbReader;
use crate::tx_args::NetworkTxArgs;

mod proving;
mod replay;

#[derive(Debug, thiserror::Error)]
pub enum NtxError {
    #[error("note inputs were invalid")]
    InputNotes(#[source] TransactionInputError),
    #[error("failed to load note code for replay")]
    ReplayCode(#[source] anyhow::Error),
    #[error("failed to filter notes")]
    NoteFilter(#[source] NoteCheckerError),
    #[error("all notes failed to be executed")]
    AllNotesFailed(Vec<FailedNote>),
    #[error("failed to execute transaction")]
    Execution(#[source] TransactionExecutorError),
    #[error("failed to prove transaction")]
    Proving(#[source] TransactionProverError),
    #[error("failed to submit transaction")]
    Submission(#[source] tonic::Status),
    #[error("the account changed after the reference block of the transaction")]
    AccountCommitmentMismatch(#[source] tonic::Status),
    #[error("failed to read the fee asset ID from the network account")]
    FeeAssetStorage(#[source] AccountError),
    #[error("invalid fee asset ID in the network account")]
    FeeAsset(#[source] AssetError),
    #[error("network account fee asset does not match the protocol configuration")]
    FeeAssetMismatch,
    #[error("protocol configuration does not match the reference block")]
    ProtocolConfigCommitmentMismatch,
}

type NtxResult<T> = Result<T, NtxError>;

/// Errors raised while loading an account at the reference block.
///
/// None of these are attributable to the notes of the transaction, so the caller aborts the attempt
/// without penalizing any note.
#[derive(Debug, thiserror::Error)]
pub enum AccountLoadError {
    #[error("failed to fetch the account from the RPC service")]
    Rpc(#[source] RpcError),
    #[error("account does not exist at the reference block")]
    NotFound,
    #[error("account headers and code do not form a valid account")]
    InvalidAccount(#[source] AccountError),
    #[error("account storage map entries and vault assets do not form a valid account")]
    InvalidContents(#[source] anyhow::Error),
    #[error("account procedure {0} is not in the code registry")]
    UnregisteredProcedure(Word),
    #[error("failed to extract the account code from the code registry")]
    ExtractCode(#[source] MastForestError),
    #[error("account witness is malformed")]
    MalformedWitness(#[source] SmtProofError),
    #[error("account witness does not open to the account root of the reference block")]
    AccountRootMismatch,
    #[error("account state does not match the state commitment in its witness")]
    StateCommitmentMismatch,
}

/// Returns `true` for gRPC status codes that indicate a transient transport- or server-side problem
/// worth retrying. Content-rejection codes (`InvalidArgument`, `FailedPrecondition`, ...) reflect
/// the batch itself and are not retried.
fn is_transient_status(status: &tonic::Status) -> bool {
    matches!(
        status.code(),
        tonic::Code::Unavailable
            | tonic::Code::DeadlineExceeded
            | tonic::Code::Cancelled
            | tonic::Code::Aborted
            | tonic::Code::Unknown
            | tonic::Code::Internal
            | tonic::Code::ResourceExhausted,
    )
}

/// Returns `true` for submission failures worth retrying with the same transaction.
///
/// The node reports submission state conflicts with `ABORTED`. Resubmitting the same transaction
/// cannot resolve them, so they are not retried.
fn is_transient_submission(status: &tonic::Status) -> bool {
    status.code() != tonic::Code::Aborted && is_transient_status(status)
}

/// Resolves a submission that failed after its retries.
///
/// A transaction the node already holds as pending was accepted by an earlier attempt, so it counts
/// as submitted. An account commitment mismatch means the account changed after the reference
/// block, which is reported separately because it is not attributable to the notes.
fn resolve_submission_failure(tx_id: TransactionId, status: tonic::Status) -> NtxResult<()> {
    match ErrorReason::from_status(&status) {
        Some(ErrorReason::TransactionAlreadyPending) => {
            info!(
                "transaction is already pending in the node, treating it as submitted",
                transaction.id = tx_id
            );
            Ok(())
        },
        Some(ErrorReason::AccountCommitmentMismatch) => {
            Err(NtxError::AccountCommitmentMismatch(status))
        },
        _ => Err(NtxError::Submission(status)),
    }
}

/// Returns `true` for `RpcError`s that originate from a transient gRPC condition. All other RPC
/// errors (deserialization, missing fields) are content errors and are not retried.
///
/// A read at a block the RPC service has not applied yet is also retried. It happens when the
/// service that answers the read lags behind the one that streamed the block.
fn is_transient_rpc_error(err: &RpcError) -> bool {
    matches!(
        err,
        RpcError::GrpcClientError(status)
            if is_transient_status(status)
                || ErrorReason::from_status(status) == Some(ErrorReason::FutureTarget)
    )
}

/// Maximum number of retries applied to a single transient request before the error is propagated
/// to the caller.
const MAX_REQUEST_RETRIES: usize = 20;

/// Builds the [`ExponentialBuilder`] used to back off retries on transient request failures.
fn request_backoff(initial: Duration, max: Duration) -> ExponentialBuilder {
    retry::exponential_bounded(initial, max, MAX_REQUEST_RETRIES)
}

/// The result of a successful transaction execution.
pub struct NtxExecutionResult {
    /// ID of the submitted transaction.
    pub tx_id: TransactionId,
    /// Notes that failed consumability filtering for a genuine reason (not a cycle-budget drop).
    /// Their attempt counters should be incremented.
    pub failed_notes: Vec<FailedNote>,
    /// Notes dropped by the checker only because the combined per-tx cycle budget was exhausted,
    /// yet proven consumable on their own. They are intentionally left un-penalized so
    /// `available_notes` re-selects them next round, letting a large note land in its own
    /// transaction once its batch-mates have committed.
    pub deferred_notes: Vec<FailedNote>,
    /// Notes whose own consumption exceeds the per-tx cycle budget. They can never be consumed in
    /// any transaction and should be discarded immediately.
    pub oversized_notes: Vec<FailedNote>,
    /// Sponsorship notes that failed while their feature note was consumed without them. Their
    /// errors are recorded on the sponsorship. Their feature notes are not charged.
    pub dropped_sponsorships: Vec<FailedNote>,
    /// Note scripts fetched from the remote RPC service that should be persisted to the local DB
    /// cache.
    pub fetched_scripts: Vec<(Word, NoteScript)>,
}

/// The outcome of consumability filtering: the executable set plus the failed notes partitioned by
/// how the caller should treat them. See [`NtxExecutionResult`] for the meaning of each bucket.
struct FilteredNotes {
    successful: InputNotes<InputNote>,
    failed: Vec<FailedNote>,
    deferred: Vec<FailedNote>,
    oversized: Vec<FailedNote>,
    dropped_sponsorships: Vec<FailedNote>,
}

// NETWORK TRANSACTION CONTEXT
// ================================================================================================

/// Provides the context for execution [network transaction candidates](TransactionCandidate).
#[derive(Clone)]
pub struct NtxContext {
    /// The prover to delegate proofs to.
    prover: RemoteTransactionProver,

    /// The RPC client for retrieving note scripts.
    rpc: RpcClient,

    /// LRU cache for storing retrieved note scripts to avoid repeated RPC calls.
    script_cache: LruCache<Word, NoteScript>,

    /// Network accounts kept in memory between transactions.
    account_cache: AccountCache,

    /// Local database for persistent note script caching.
    db: NtxDbReader,

    /// Maximum number of VM execution cycles for network transactions.
    max_cycles: u32,

    /// Expiration script attached to every network transaction. Serviced network accounts must
    /// allowlist its root ([`ExpirationTransactionScript::script_root`]).
    expiration_script: ExpirationTransactionScript,

    /// [`ExponentialBuilder`] used to back off retries on transient request failures.
    request_backoff: ExponentialBuilder,
}

impl NtxContext {
    /// Creates a new [`NtxContext`] instance.
    #[expect(
        clippy::too_many_arguments,
        reason = "execution context aggregates the resources of one attempt"
    )]
    pub fn new(
        prover: RemoteTransactionProver,
        rpc: RpcClient,
        script_cache: LruCache<Word, NoteScript>,
        account_cache: AccountCache,
        db: NtxDbReader,
        max_cycles: u32,
        expiration_script: ExpirationTransactionScript,
        request_backoff_initial: Duration,
        request_backoff_max: Duration,
    ) -> Self {
        let request_backoff = request_backoff(request_backoff_initial, request_backoff_max);
        Self {
            prover,
            rpc,
            script_cache,
            account_cache,
            db,
            max_cycles,
            expiration_script,
            request_backoff,
        }
    }

    /// Returns the [`ExponentialBuilder`] used for per-request retry backoff.
    fn request_backoff(&self) -> ExponentialBuilder {
        self.request_backoff
    }

    /// Loads the native account at the chain tip of `chain`, the reference block.
    ///
    /// The store only changes through committed blocks, so reading the account at the block the
    /// transaction builds against gives exactly the state the transaction must start from. The
    /// account is checked against the reference block header rather than trusted: its witness must
    /// open to the block's account root, and the account state must match the witness.
    ///
    /// A cached account is used when it passes these checks. Otherwise the account is read from
    /// the RPC service and cached, unless it is too large to read in one response.
    #[instrument(name = "load_account", err)]
    pub async fn load_account(
        &self,
        account_id: AccountId,
        chain: &crate::chain_state::ChainState,
    ) -> Result<NativeAccount, AccountLoadError> {
        let reference_block = &chain.chain_tip_header;
        let ref_block = reference_block.block_num();
        let backoff = self.request_backoff();
        let witness = fetch_account_witness(&self.rpc, backoff, account_id, ref_block)
            .await
            .map_err(AccountLoadError::Rpc)?;

        let cached = self.account_cache.get(account_id);
        if let Some(CachedAccount::Full(account)) = &cached {
            match NativeAccount::verify(Arc::clone(account), witness.clone(), reference_block) {
                Ok(account) => return Ok(account),
                Err(err) => {
                    info!(
                        &err,
                        "cached account does not match the reference block, loading it again",
                        account.id = account_id
                    );
                    self.account_cache.remove(account_id);
                },
            }
        }

        let headers = fetch_account_headers(&self.rpc, backoff, account_id, ref_block)
            .await
            .map_err(AccountLoadError::Rpc)?
            .ok_or(AccountLoadError::NotFound)?;
        let code = replay::executable_account_code(&headers.code, &chain.code_registry)?;
        let contents = match cached {
            Some(CachedAccount::TooLarge) => None,
            _ => fetch_account_contents(&self.rpc, backoff, account_id, ref_block)
                .await
                .map_err(AccountLoadError::Rpc)?,
        };

        let Some(contents) = contents else {
            self.account_cache.mark_too_large(account_id);
            let partial = partial_account(&headers.account_header, headers.storage_header, code)?;
            let inputs = AccountInputs::new(partial, witness);
            verify_account_inputs(&inputs, reference_block)?;
            return Ok(NativeAccount {
                partial: inputs.into_parts().0,
                full: None,
            });
        };

        let account = Arc::new(
            full_account(&headers, code, contents).map_err(AccountLoadError::InvalidContents)?,
        );
        let native = NativeAccount::verify(Arc::clone(&account), witness, reference_block)?;
        self.account_cache.insert(account);
        Ok(native)
    }

    /// Creates a [`TransactionExecutor`] configured with the network transaction cycle limit.
    fn create_executor<'a, 'b>(
        &self,
        data_store: &'a NtxDataStore,
    ) -> TransactionExecutor<'a, 'b, NtxDataStore, UnreachableAuth> {
        let exec_options = ExecutionOptions::new(
            Some(self.max_cycles),
            self.max_cycles,
            ExecutionOptions::DEFAULT_CORE_TRACE_FRAGMENT_SIZE,
        )
        .expect("max_cycles should be within valid range");

        TransactionExecutor::new(data_store)
            .with_options(exec_options)
            .expect("execution options should be valid for transaction executor")
    }

    /// Executes a transaction end-to-end: filtering, executing, proving, and submitting through
    /// the RPC service.
    ///
    /// The provided [`TransactionCandidate`] is processed in the following stages:
    /// 1. Note filtering – all input notes are checked for consumability. Any notes that cannot be
    ///    executed are returned as [`FailedNote`]s.
    /// 2. Execution – the remaining notes are executed against the account state.
    /// 3. Proving – a proof is generated for the executed transaction.
    /// 4. Submission – the proven transaction is submitted through the RPC service.
    ///
    /// Each call is one attempt and builds its own [`NetworkTxArgs`], so every attempt seals with
    /// a fresh seed. Filtering and execution share these arguments, while proving and submission
    /// take them from the executed transaction's inputs.
    ///
    /// # Returns
    ///
    /// On success, returns an [`NtxExecutionResult`] containing the transaction ID, any notes that
    /// failed during filtering, and note scripts fetched from the remote RPC service that should be
    /// persisted to the local DB cache.
    ///
    /// # Errors
    ///
    /// Returns an [`NtxError`] if any step of the pipeline fails, including:
    /// - Note filtering (e.g., all notes fail consumability checks).
    /// - Transaction execution.
    /// - Proof generation.
    /// - Submission to the network.
    #[instrument(name = "execute_transaction", err)]
    pub fn execute_transaction(
        self,
        account: NativeAccount,
        tx: TransactionCandidate,
    ) -> impl FutureMaybeSend<NtxResult<NtxExecutionResult>> {
        let num_notes = tx.num_notes();
        let TransactionCandidate { notes, chain_state } = tx;
        let tx_args = NetworkTxArgs::new(self.expiration_script, &mut rand::rng());
        miden_span_record!(
            account.id = account.id(),
            account.id.network_prefix = account.id().prefix(),
            note.count = num_notes,
            reference_block.number = chain_state.chain_tip_header.block_num()
        );

        async move {
            Box::pin(async move {
                // VM execution (note filtering + transaction execution) is CPU-intensive and may
                // not yield between await points. Run it on a dedicated blocking thread while using
                // the parent runtime handle to drive async RPC callbacks.
                let ctx = self.clone();
                let handle = tokio::runtime::Handle::current();
                let span = miden_node_tracing::Span::current();

                let (
                    executed_tx,
                    failed_notes,
                    deferred_notes,
                    oversized_notes,
                    dropped_sponsorships,
                    scripts_to_cache,
                ) = spawn_blocking_in_current_span(move || {
                    let data_store = NtxDataStore::new(account, chain_state, &ctx)?;
                    handle.block_on(
                        async {
                            let FilteredNotes {
                                successful,
                                failed,
                                deferred,
                                oversized,
                                dropped_sponsorships,
                            } = ctx.filter_notes(&data_store, notes, &tx_args).await?;
                            let executed_tx =
                                Box::pin(ctx.execute(&data_store, successful, &tx_args)).await?;
                            let scripts_to_cache = data_store.take_fetched_scripts();
                            Ok::<_, NtxError>((
                                executed_tx,
                                failed,
                                deferred,
                                oversized,
                                dropped_sponsorships,
                                scripts_to_cache,
                            ))
                        }
                        .instrument(span),
                    )
                })
                .await
                .unwrap_or_else(|err| std::panic::resume_unwind(err.into_panic()))?;

                // The committed account state is derived from the block that lands this
                // transaction, so the patch the execution produced is not needed here.
                let tx_inputs = executed_tx.executed_transaction().tx_inputs().clone();
                let witness = miden_protocol::transaction::TransactionWitness::from(executed_tx);

                // Prove transaction.
                let proven_tx = Box::pin(self.prove(&witness)).await?;

                // Submit transaction through the RPC service.
                self.submit(&proven_tx, &tx_inputs).await?;

                Ok(NtxExecutionResult {
                    tx_id: proven_tx.id(),
                    failed_notes,
                    deferred_notes,
                    oversized_notes,
                    dropped_sponsorships,
                    fetched_scripts: scripts_to_cache,
                })
            })
            .in_current_span()
            .await
            .inspect_err(|err| miden_node_tracing::Span::current().set_error(err))
        }
    }

    /// Filters the candidate's bundles down to those that can execute together, and classifies
    /// the rest.
    ///
    /// [`NoteConsumptionChecker`] groups each feature note with the sponsorships bound to it. When
    /// it searches for an executable set, it adds or rejects each group as a unit.
    ///
    /// # Guarantees
    ///
    /// - On success, the returned [`InputNotes`] set is guaranteed to be non-empty.
    /// - The original ordering of notes is not preserved if any notes have failed.
    ///
    /// # Errors
    ///
    /// Returns an [`NtxError`] if:
    /// - The consumability check fails unexpectedly.
    /// - All notes fail the check (i.e., no note is consumable).
    #[instrument(name = "filter_notes", err)]
    async fn filter_notes(
        &self,
        data_store: &NtxDataStore,
        sponsored_notes: Vec<SponsoredFeatureNote>,
        tx_args: &NetworkTxArgs,
    ) -> NtxResult<FilteredNotes> {
        let all_notes = sponsored_notes.iter().flat_map(bundled_notes).collect::<Vec<_>>();
        let (successful_notes, failed) =
            self.check_consumability(data_store, all_notes, tx_args).await?;
        let successful_ids = successful_notes.iter().map(Note::id).collect::<BTreeSet<_>>();

        let sponsor_to_feature = sponsored_notes
            .iter()
            .flat_map(|sponsored| {
                let feature_id = sponsored.feature.as_note().id();
                sponsored
                    .sponsorships
                    .iter()
                    .map(move |sponsorship| (sponsorship.id(), feature_id))
            })
            .collect::<HashMap<_, _>>();

        // The checker can eliminate a single sponsorship and still accept its feature note. Do not
        // charge the feature note for that failure, because the feature note is submitted
        // successfully. Return the sponsorship separately so that it records its own error.
        let (failed, dropped_sponsorships): (Vec<_>, Vec<_>) =
            failed.into_iter().partition(|failed| {
                should_record_failure(failed.note().id(), &successful_ids, &sponsor_to_feature)
            });

        for failed_note in &failed {
            if let Some(error) = failed_note.execution_error() {
                info!(
                    error,
                    "note failed consumability check",
                    note.id = failed_note.note().id(),
                    note.nullifier = failed_note.note().nullifier()
                );
            } else {
                info!(
                    "note rejected with its bundle",
                    note.id = failed_note.note().id(),
                    note.nullifier = failed_note.note().nullifier()
                );
            }
        }

        let successful_notes = data_store
            .include_replay_code(successful_notes)
            .await
            .map_err(NtxError::ReplayCode)?;
        let successful = InputNotes::from_unauthenticated_notes(successful_notes)
            .map_err(NtxError::InputNotes)?;

        // If none are successful, abort.
        if successful.is_empty() {
            return Err(NtxError::AllNotesFailed(failed));
        }

        let (cycle_limited, failed) = partition_cycle_limited(failed);
        let (deferred, oversized) =
            self.classify_cycle_limited(data_store, cycle_limited, tx_args).await;

        Ok(FilteredNotes {
            successful,
            failed,
            deferred,
            oversized,
            dropped_sponsorships,
        })
    }

    /// Runs the consumability checker over `notes` and returns the notes it accepted alongside the
    /// notes it rejected.
    async fn check_consumability(
        &self,
        data_store: &NtxDataStore,
        notes: Vec<Note>,
        tx_args: &NetworkTxArgs,
    ) -> NtxResult<(Vec<Note>, Vec<FailedNote>)> {
        let executor = self.create_executor(data_store);
        let checker = NoteConsumptionChecker::new(&executor);

        let consumption_info = Box::pin(checker.check_notes_consumability(
            data_store.account.id(),
            data_store.reference_block.block_num(),
            notes,
            tx_args.to_transaction_args(),
        ))
        .await
        .map_err(NtxError::NoteFilter)?;

        let (successful, failed) = consumption_info.into_parts();
        Ok((successful.into_iter().map(|s| s.note().clone()).collect(), failed))
    }

    /// Splits cycle-limited failed notes into `(deferred, oversized)` by re-checking each one on
    /// its own.
    async fn classify_cycle_limited(
        &self,
        data_store: &NtxDataStore,
        cycle_limited: Vec<FailedNote>,
        tx_args: &NetworkTxArgs,
    ) -> (Vec<FailedNote>, Vec<FailedNote>) {
        let mut deferred = Vec::new();
        let mut oversized = Vec::new();
        for failed in cycle_limited {
            if self.note_exceeds_budget_alone(data_store, failed.note(), tx_args).await {
                oversized.push(failed);
            } else {
                deferred.push(failed);
            }
        }
        (deferred, oversized)
    }

    /// Returns `true` if the note trips the cycle limit even as a single-note transaction, i.e. its
    /// own consumption exceeds the per-tx cycle budget and it can never be consumed.
    async fn note_exceeds_budget_alone(
        &self,
        data_store: &NtxDataStore,
        note: &Note,
        tx_args: &NetworkTxArgs,
    ) -> bool {
        let executor = self.create_executor(data_store);
        let checker = NoteConsumptionChecker::new(&executor);

        match Box::pin(checker.check_notes_consumability(
            data_store.account.id(),
            data_store.reference_block.block_num(),
            vec![note.clone()],
            tx_args.to_transaction_args(),
        ))
        .await
        {
            Ok(info) => {
                let (successful, failed) = info.into_parts();
                // Alone and still cycle-limited: the note needs ~the entire budget for itself.
                successful.is_empty() && failed.iter().any(|f| f.num_cycles().is_some())
            },
            Err(err) => {
                warn!(
                    &err,
                    "isolation re-check for a cycle-limited note failed; treating it as deferrable",
                    note.id = note.id()
                );
                false
            },
        }
    }

    /// Creates an executes a transaction with the network account and the given set of notes.
    #[instrument(name = "execute", err)]
    async fn execute(
        &self,
        data_store: &NtxDataStore,
        notes: InputNotes<InputNote>,
        tx_args: &NetworkTxArgs,
    ) -> NtxResult<ProvableTransaction> {
        let executor = self.create_executor(data_store);

        Box::pin(executor.execute_provable_transaction(
            data_store.account.id(),
            data_store.reference_block.block_num(),
            notes,
            tx_args.to_transaction_args(),
        ))
        .await
        .map_err(NtxError::Execution)
    }

    /// Submits the transaction through the RPC service.
    ///
    /// Transient gRPC failures (`Unavailable`, `DeadlineExceeded`, ...) are retried in-place;
    /// rejections escape on the first attempt and are resolved by
    /// [`resolve_submission_failure`].
    #[instrument(name = "submit", err)]
    async fn submit(
        &self,
        proven_tx: &ProvenTransaction,
        tx_inputs: &TransactionInputs,
    ) -> NtxResult<()> {
        (|| async { self.rpc.submit_proven_tx(proven_tx, tx_inputs).await })
            .retry(self.request_backoff())
            .when(is_transient_submission)
            .notify(|status, dur| {
                log_transient_retry("rpc.submit_proven_tx", status, dur);
            })
            .await
            .or_else(|status| resolve_submission_failure(proven_tx.id(), status))
    }
}

/// Returns a bundle's notes: the feature note followed by the sponsorships that pay its fee.
fn bundled_notes(sponsored: &SponsoredFeatureNote) -> Vec<Note> {
    std::iter::once(sponsored.feature.as_note().clone())
        .chain(sponsored.sponsorships.iter().cloned())
        .collect()
}

/// Returns `false` if `failed_note` is a sponsorship and its feature note is in `successful`.
fn should_record_failure(
    failed_note: NoteId,
    successful: &BTreeSet<NoteId>,
    sponsor_to_feature: &HashMap<NoteId, NoteId>,
) -> bool {
    sponsor_to_feature
        .get(&failed_note)
        .is_none_or(|feature| !successful.contains(feature))
}

/// Splits failed notes into `(cycle_limited, genuine)`.
fn partition_cycle_limited(failed: Vec<FailedNote>) -> (Vec<FailedNote>, Vec<FailedNote>) {
    failed.into_iter().partition(|note| note.num_cycles().is_some())
}

// ACCOUNT LOADING
// ================================================================================================

/// Fetches an account's inputs at `ref_block`, retrying transient RPC failures.
///
/// The headers carry the procedure roots of the account, and `code_registry`, pinned at
/// `ref_block`, supplies the procedure bodies.
async fn fetch_account_inputs(
    rpc: &RpcClient,
    backoff: ExponentialBuilder,
    code_registry: &CodeRegistry,
    account_id: AccountId,
    ref_block: BlockNumber,
) -> Result<AccountInputs, AccountLoadError> {
    let (headers, witness) = tokio::try_join!(
        fetch_account_headers(rpc, backoff, account_id, ref_block),
        fetch_account_witness(rpc, backoff, account_id, ref_block),
    )
    .map_err(AccountLoadError::Rpc)?;
    let AccountHeaders { account_header, storage_header, code } =
        headers.ok_or(AccountLoadError::NotFound)?;
    let code = replay::executable_account_code(&code, code_registry)?;
    let account = partial_account(&account_header, storage_header, code)?;

    Ok(AccountInputs::new(account, witness))
}

/// Builds a partial account with the headers and code of an account, and none of its storage map
/// entries or vault assets.
fn partial_account(
    header: &AccountHeader,
    storage_header: AccountStorageHeader,
    code: AccountCode,
) -> Result<PartialAccount, AccountLoadError> {
    let storage =
        PartialStorage::new(storage_header, []).map_err(AccountLoadError::InvalidAccount)?;
    PartialAccount::new(
        header.id(),
        header.nonce(),
        code,
        storage,
        PartialVault::new(header.vault_root()),
        None,
    )
    .map_err(AccountLoadError::InvalidAccount)
}

/// Builds the full account from its headers, executable code, and storage map entries and vault
/// assets.
///
/// The caller must check the account against its account witness.
fn full_account(
    headers: &AccountHeaders,
    code: AccountCode,
    contents: AccountSyncState,
) -> anyhow::Result<Account> {
    let AccountSyncState { mut maps, vault } = contents;
    let slots = headers
        .storage_header
        .slots()
        .map(|slot| {
            let name = slot.name().clone();
            Ok(match slot.slot_type() {
                StorageSlotType::Value => StorageSlot::with_value(name, slot.value()),
                StorageSlotType::Map => {
                    let entries = maps.remove(&name).unwrap_or_default();
                    StorageSlot::with_map(name, StorageMap::with_entries(entries)?)
                },
            })
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    let assets = vault
        .into_iter()
        .map(|(id, value)| Asset::new(id, value))
        .collect::<Result<Vec<_>, _>>()?;

    let header = &headers.account_header;
    Ok(Account::new_unchecked(
        header.id(),
        AssetVault::new(&assets)?,
        AccountStorage::new(slots)?,
        code,
        header.nonce(),
        None,
    ))
}

/// Fetches an account's headers at `ref_block`, retrying transient RPC failures.
async fn fetch_account_headers(
    rpc: &RpcClient,
    backoff: ExponentialBuilder,
    account_id: AccountId,
    ref_block: BlockNumber,
) -> Result<Option<AccountHeaders>, RpcError> {
    (|| rpc.get_account_headers(account_id, ref_block))
        .retry(backoff)
        .when(is_transient_rpc_error)
        .notify(|err, dur| log_transient_retry("rpc.get_account_headers", err, dur))
        .await
}

/// Fetches an account's witness at `ref_block`, retrying transient RPC failures.
async fn fetch_account_witness(
    rpc: &RpcClient,
    backoff: ExponentialBuilder,
    account_id: AccountId,
    ref_block: BlockNumber,
) -> Result<AccountWitness, RpcError> {
    (|| rpc.get_account_witness(account_id, ref_block))
        .retry(backoff)
        .when(is_transient_rpc_error)
        .notify(|err, dur| log_transient_retry("rpc.get_account_witness", err, dur))
        .await
}

/// Fetches an account's storage map entries and vault assets at `ref_block`, retrying transient
/// RPC failures.
///
/// Returns `None` if the account is too large to read in one response.
async fn fetch_account_contents(
    rpc: &RpcClient,
    backoff: ExponentialBuilder,
    account_id: AccountId,
    ref_block: BlockNumber,
) -> Result<Option<AccountSyncState>, RpcError> {
    (|| rpc.get_account_contents(account_id, ref_block))
        .retry(backoff)
        .when(is_transient_rpc_error)
        .notify(|err, dur| log_transient_retry("rpc.get_account_contents", err, dur))
        .await
}

/// Checks that account inputs fetched from the RPC service describe the account state committed in
/// `reference_block`.
///
/// The witness must open to the block's account root, and the partial account must hash to the
/// state commitment in the witness. The second check binds the headers and the code to the
/// authenticated account state.
fn verify_account_inputs(
    inputs: &AccountInputs,
    reference_block: &BlockHeader,
) -> Result<(), AccountLoadError> {
    let account_root = inputs.compute_account_root().map_err(AccountLoadError::MalformedWitness)?;
    if account_root != reference_block.account_root() {
        return Err(AccountLoadError::AccountRootMismatch);
    }
    if inputs.account().to_commitment() != inputs.witness().state_commitment() {
        return Err(AccountLoadError::StateCommitmentMismatch);
    }
    Ok(())
}

/// The native account of a transaction at its reference block.
pub struct NativeAccount {
    /// The headers and code of the account. The executor requests storage map entries and vault
    /// assets as it needs them.
    partial: PartialAccount,
    /// The full account, if it is cached. Requested storage map entries and vault assets are opened
    /// from it instead of fetched from the RPC service.
    full: Option<Arc<Account>>,
}

impl NativeAccount {
    pub fn id(&self) -> AccountId {
        self.partial.id()
    }

    /// Checks a full account against its account witness and the reference block.
    fn verify(
        account: Arc<Account>,
        witness: AccountWitness,
        reference_block: &BlockHeader,
    ) -> Result<Self, AccountLoadError> {
        let partial = partial_account(
            &AccountHeader::from(account.as_ref()),
            account.storage().to_header(),
            account.code().clone(),
        )?;
        let inputs = AccountInputs::new(partial, witness);
        verify_account_inputs(&inputs, reference_block)?;
        Ok(Self {
            partial: inputs.into_parts().0,
            full: Some(account),
        })
    }
}

#[cfg(test)]
impl From<PartialAccount> for NativeAccount {
    fn from(partial: PartialAccount) -> Self {
        Self { partial, full: None }
    }
}

// NETWORK TRANSACTION DATA STORE
// ================================================================================================

/// A [`DataStore`] implementation which provides transaction inputs for a single account and
/// reference block with LRU caching for note scripts.
///
/// This implementation includes an LRU (Least Recently Used) cache for note scripts to improve
/// performance by avoiding repeated RPC calls for the same script roots. The cache automatically
/// manages memory usage by evicting least recently used entries when the cache reaches capacity.
///
/// This is sufficient for executing a network transaction.
struct NtxDataStore {
    /// The native account at the reference block. It holds the account header, storage header and
    /// code; storage map entries and vault assets are fetched on demand.
    account: PartialAccount,
    /// The full native account, if it is cached. Storage map entries and vault assets of the native
    /// account are opened from it.
    full_account: Option<Arc<Account>>,
    reference_block: BlockHeader,
    protocol_config: Arc<ProtocolConfig>,
    /// The chain MMR, wrapped in `Arc` to avoid expensive clones when reading the chain state.
    chain_mmr: Arc<PartialBlockchain>,
    mast_store: TransactionMastStore,
    code_registry: Arc<CodeRegistry>,
    /// RPC client for retrieving note scripts.
    rpc: RpcClient,
    /// LRU cache for storing retrieved note scripts to avoid repeated RPC calls.
    script_cache: LruCache<Word, NoteScript>,
    /// Local database for persistent note script.
    db: NtxDbReader,
    /// Scripts fetched from the remote RPC service during execution. They are reported in the
    /// execution result and persisted by the scheduler, which owns the database writer.
    fetched_scripts: Arc<Mutex<Vec<(Word, NoteScript)>>>,
    /// Maps storage map roots to storage slot names.
    ///
    /// The RPC service identifies maps by slot name. The [`DataStore`] interface identifies maps by
    /// root. Native and foreign account loading populate this map before witness retrieval.
    ///
    /// The mapping for a loaded account remains stable during transaction execution. A transaction
    /// cannot access a storage slot that it creates during the same execution.
    ///
    /// Two storage maps can have the same root. In this case, the last inserted slot name replaces
    /// the other slot name. Identical maps have identical witnesses, so the selected slot does not
    /// change the witness.
    storage_slots: Arc<Mutex<HashMap<(AccountId, Word), StorageSlotName>>>,
    /// Per-request retry backoff for transient RPC failures.
    request_backoff: ExponentialBuilder,
}

impl NtxDataStore {
    /// Pins the transaction's reference block and its code registry.
    fn new(
        account: NativeAccount,
        chain_state: crate::chain_state::ChainState,
        ctx: &NtxContext,
    ) -> NtxResult<Self> {
        let NativeAccount { partial: account, full: full_account } = account;
        let mast_store = TransactionMastStore::new();
        mast_store.load_account_code(account.code());
        let crate::chain_state::ChainState {
            chain_tip_header: reference_block,
            chain_mmr,
            protocol_config,
            code_registry,
        } = chain_state;

        if protocol_config.to_commitment() != reference_block.protocol_config_commitment() {
            return Err(NtxError::ProtocolConfigCommitmentMismatch);
        }
        let fee_asset_slot = FeePolicyManager::fee_asset_id_slot();
        let fee_asset_id: AssetId = account
            .storage()
            .header()
            .find_slot_header_by_name(fee_asset_slot)
            .ok_or_else(|| {
                NtxError::FeeAssetStorage(AccountError::StorageSlotNameNotFound {
                    slot_name: fee_asset_slot.clone(),
                })
            })?
            .value()
            .try_into()
            .map_err(NtxError::FeeAsset)?;
        if fee_asset_id != protocol_config.fee_asset_id() {
            return Err(NtxError::FeeAssetMismatch);
        }

        Ok(Self {
            account,
            full_account,
            reference_block,
            protocol_config,
            chain_mmr,
            mast_store,
            code_registry,
            rpc: ctx.rpc.clone(),
            script_cache: ctx.script_cache.clone(),
            db: ctx.db.clone(),
            fetched_scripts: Arc::new(Mutex::new(Vec::new())),
            storage_slots: Arc::new(Mutex::new(HashMap::default())),
            request_backoff: ctx.request_backoff,
        })
    }

    /// Resolves transaction and registered code without fetching a note script from RPC.
    fn resolve_local_code(&self, root: ProcedureRoot) -> Option<LoadedMastForest> {
        self.mast_store
            .get(&root.as_word())
            .or_else(|| self.code_registry.resolve(&root).map(LoadedMastForest::new))
    }

    /// Returns the vault of the cached native account if it has the given root.
    fn cached_vault(&self, account_id: AccountId, vault_root: Word) -> Option<&AssetVault> {
        self.full_account
            .as_ref()
            .filter(|account| account.id() == account_id)
            .map(|account| account.vault())
            .filter(|vault| vault.root() == vault_root)
    }

    /// Returns a storage map of the cached native account with the given root.
    fn cached_storage_map(&self, account_id: AccountId, map_root: Word) -> Option<&StorageMap> {
        let account = self.full_account.as_ref().filter(|account| account.id() == account_id)?;
        account.storage().slots().iter().find_map(|slot| match slot.content() {
            StorageSlotContent::Map(map) if map.root() == map_root => Some(map),
            StorageSlotContent::Map(_) | StorageSlotContent::Value(_) => None,
        })
    }

    /// Returns the [`ExponentialBuilder`] used for per-request retry backoff against the RPC
    /// service.
    fn rpc_backoff(&self) -> ExponentialBuilder {
        self.request_backoff
    }

    /// Returns the list of note scripts fetched from the remote RPC service during execution.
    fn take_fetched_scripts(&self) -> Vec<(Word, NoteScript)> {
        self.fetched_scripts
            .lock()
            .expect("fetched scripts lock poisoned")
            .drain(..)
            .collect()
    }

    /// Registers storage map slot names for the given account ID and storage header.
    ///
    /// These slot names are subsequently used to query for storage map witnesses against the RPC service.
    fn register_storage_map_slots(
        &self,
        account_id: AccountId,
        storage_header: &AccountStorageHeader,
    ) {
        let mut storage_slots = self.storage_slots.lock().expect("storage slots lock poisoned");
        for slot_header in storage_header.slots() {
            if let StorageSlotType::Map = slot_header.slot_type() {
                storage_slots.insert((account_id, slot_header.value()), slot_header.name().clone());
            }
        }
    }
}

impl DataStore for NtxDataStore {
    fn get_transaction_inputs(
        &self,
        account_id: AccountId,
        ref_blocks: BTreeSet<BlockNumber>,
    ) -> impl FutureMaybeSend<
        Result<(PartialAccount, BlockHeader, ProtocolConfig, PartialBlockchain), DataStoreError>,
    > {
        async move {
            if self.account.id() != account_id {
                return Err(DataStoreError::AccountNotFound(account_id));
            }

            // The latest supplied reference block must match the current reference block.
            match ref_blocks.last().copied() {
                Some(reference) if reference == self.reference_block.block_num() => {},
                Some(other) => return Err(DataStoreError::BlockNotFound(other)),
                None => return Err(DataStoreError::other("no reference block requested")),
            }

            // Register slot names from the native account for later use.
            self.register_storage_map_slots(account_id, self.account.storage().header());

            Ok((
                self.account.clone(),
                self.reference_block.clone(),
                self.protocol_config.as_ref().clone(),
                (*self.chain_mmr).clone(),
            ))
        }
    }

    fn get_foreign_account_inputs(
        &self,
        foreign_account_id: AccountId,
        ref_block: BlockNumber,
    ) -> impl FutureMaybeSend<Result<AccountInputs, DataStoreError>> {
        async move {
            debug_assert_eq!(ref_block, self.reference_block.block_num());

            let account_inputs = fetch_account_inputs(
                &self.rpc,
                self.rpc_backoff(),
                &self.code_registry,
                foreign_account_id,
                ref_block,
            )
            .await
            .map_err(|err| {
                DataStoreError::other_with_source("failed to get account inputs", err)
            })?;

            // Ensure foreign account procedures are available to the executor via the mast store.
            // This assumes the code was not loaded from before
            self.mast_store.load_account_code(account_inputs.code());

            // Register slot names from the foreign account for later use.
            self.register_storage_map_slots(foreign_account_id, account_inputs.storage().header());

            Ok(account_inputs)
        }
    }

    /// Fetches proofs for the requested vault assets at the transaction's reference block.
    ///
    /// The requested set is expected to be relatively small: the executor asks for one asset during
    /// execution or the assets in its bounded set of input notes during preparation. Selective
    /// queries avoid loading the account's potentially much larger vault.
    fn get_vault_asset_witnesses(
        &self,
        account_id: AccountId,
        vault_root: Word,
        vault_keys: BTreeSet<AssetId>,
    ) -> impl FutureMaybeSend<Result<Vec<AssetWitness>, DataStoreError>> {
        async move {
            if let Some(vault) = self.cached_vault(account_id, vault_root) {
                return Ok(vault_keys.into_iter().map(|key| vault.open(key)).collect());
            }
            let ref_block = self.reference_block.block_num();

            // Get vault asset witnesses from RPC, retrying on transient gRPC failures.
            let witnesses = (|| {
                let vault_keys = vault_keys.clone();
                async move {
                    self.rpc
                        .get_vault_asset_witnesses(account_id, vault_root, vault_keys, ref_block)
                        .await
                }
            })
            .retry(self.rpc_backoff())
            .when(is_transient_rpc_error)
            .notify(|err, dur| {
                log_transient_retry("rpc.get_vault_asset_witnesses", err, dur);
            })
            .await
            .map_err(|err| {
                DataStoreError::other_with_source("failed to get vault asset witnesses", err)
            })?;

            Ok(witnesses)
        }
    }

    fn get_storage_map_witness(
        &self,
        account_id: AccountId,
        map_root: Word,
        map_key: StorageMapKey,
    ) -> impl FutureMaybeSend<Result<StorageMapWitness, DataStoreError>> {
        async move {
            if let Some(map) = self.cached_storage_map(account_id, map_root) {
                return Ok(map.open(&map_key));
            }

            // The slot name that corresponds to the given account ID and map root must have been
            // registered during previous calls of this data store.
            let slot_name = {
                let storage_slots = self.storage_slots.lock().expect("storage slots lock poisoned");
                let Some(slot_name) = storage_slots.get(&(account_id, map_root)) else {
                    return Err(DataStoreError::other(
                        "requested storage slot has not been registered",
                    ));
                };
                slot_name.clone()
            };

            let ref_block = self.reference_block.block_num();

            // Get storage map witness from RPC, retrying on transient gRPC failures.
            let witness = (|| {
                let slot_name = slot_name.clone();
                async move {
                    self.rpc
                        .get_storage_map_witness(
                            account_id, slot_name, map_root, map_key, ref_block,
                        )
                        .await
                }
            })
            .retry(self.rpc_backoff())
            .when(is_transient_rpc_error)
            .notify(|err, dur| {
                log_transient_retry("rpc.get_storage_map_witness", err, dur);
            })
            .await
            .map_err(|err| {
                DataStoreError::other_with_source("failed to get storage map witness", err)
            })?;

            Ok(witness)
        }
    }

    fn get_code_witnesses(
        &self,
        code_tree_root: CodeTreeRoot,
        procedure_roots: Vec<ProcedureRoot>,
    ) -> impl FutureMaybeSend<Result<Vec<CodeWitness>, DataStoreError>> {
        async move {
            self.code_registry
                .witnesses_at(self.reference_block.block_num(), code_tree_root, &procedure_roots)
                .map_err(|err| {
                    DataStoreError::other_with_source("failed to get code witnesses", err)
                })
        }
    }

    /// This store has no code designated for publication in the code registry.
    fn get_code_to_register(
        &self,
        _procedure_roots: BTreeSet<ProcedureRoot>,
    ) -> impl FutureMaybeSend<Result<Vec<Arc<MastForest>>, DataStoreError>> {
        async move { Ok(Vec::new()) }
    }

    /// Resolves registered code locally before looking up a note script by its root.
    fn get_mast_forest(
        &self,
        procedure_root: ProcedureRoot,
    ) -> impl FutureMaybeSend<Result<Option<LoadedMastForest>, DataStoreError>> {
        async move {
            let script_root = procedure_root.as_word();
            if let Some(forest) = self.resolve_local_code(procedure_root) {
                return Ok(Some(forest));
            }
            // 1. In-memory LRU cache.
            if let Some(cached_script) = self.script_cache.get(&script_root) {
                return Ok(Some(LoadedMastForest::new(cached_script.mast())));
            }

            // 2. Local DB.
            if let Some(script) = self.db.lookup_note_script(script_root).await.map_err(|err| {
                DataStoreError::other_with_source("failed to look up note script in local DB", err)
            })? {
                self.script_cache.put(script_root, script.clone());
                return Ok(Some(LoadedMastForest::new(script.mast())));
            }

            // 3. Remote RPC, retrying on transient gRPC failures.
            let maybe_script = (|| async { self.rpc.get_note_script_by_root(script_root).await })
                .retry(self.rpc_backoff())
                .when(is_transient_rpc_error)
                .notify(|err, dur| {
                    log_transient_retry("rpc.get_note_script_by_root", err, dur);
                })
                .await
                .map_err(|err| {
                    DataStoreError::other_with_source(
                        "failed to retrieve note script from RPC",
                        err,
                    )
                })?;

            if let Some(script) = maybe_script {
                // Collect so the scheduler can persist the script after the attempt returns.
                self.fetched_scripts
                    .lock()
                    .expect("fetched scripts lock poisoned")
                    .push((script_root, script.clone()));
                self.script_cache.put(script_root, script.clone());
                Ok(Some(LoadedMastForest::new(script.mast())))
            } else {
                Ok(None)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeSet, HashMap};
    use std::sync::Arc;

    use miden_node_proto::generated::miden::node::v2::ErrorReason;
    use miden_protocol::Felt;
    use miden_protocol::account::PartialAccount;
    use miden_protocol::block::account_tree::{AccountIdKey, AccountTree};
    use miden_protocol::block::{BlockHeader, BlockNumber};
    use miden_protocol::crypto::merkle::smt::Smt;
    use miden_protocol::protocol_config::ProtocolConfig;
    use miden_protocol::transaction::AccountInputs;
    use miden_tx::{
        DataStore,
        FailedNote,
        NoteFailure,
        TransactionExecutorError,
        TransactionProverError,
    };
    use rstest::rstest;
    use tonic::Code;

    use super::{
        AccountLoadError,
        NativeAccount,
        NtxDataStore,
        NtxError,
        RpcError,
        SponsoredFeatureNote,
        full_account,
        is_transient_rpc_error,
        is_transient_status,
        is_transient_submission,
        partition_cycle_limited,
        resolve_submission_failure,
        should_record_failure,
        verify_account_inputs,
    };
    use crate::test_utils::{
        mock_account_contents,
        mock_network_account,
        mock_network_account_id,
        mock_single_target_note,
        mock_sponsorship_note_with_amount,
        mock_transaction_id,
        mock_v2_error,
    };

    /// Transaction inputs must use the verified snapshot config without deriving it from account
    /// storage.
    #[tokio::test]
    async fn data_store_returns_snapshot_protocol_config() {
        let (db, _dir) = crate::db::test_setup().await;
        let context = crate::network_transaction::NetworkTransactionContext::test(&db.reader());
        let allowed_root =
            mock_single_target_note(mock_network_account_id(), 77).as_note().script().root();
        let account = PartialAccount::from(&mock_network_account([allowed_root]));
        let block_header = crate::test_utils::mock_block_header(0_u32.into());
        let protocol_config = Arc::new(ProtocolConfig::mock());
        let chain_state = crate::chain_state::ChainState::new(
            block_header.clone(),
            miden_protocol::crypto::merkle::mmr::PartialMmr::default(),
            protocol_config.as_ref().clone(),
            Arc::default(),
        );
        let data_store =
            NtxDataStore::new(account.clone().into(), chain_state, &context.ntx_context()).unwrap();

        let (_, returned_header, returned_config, _) = data_store
            .get_transaction_inputs(account.id(), BTreeSet::from([block_header.block_num()]))
            .await
            .unwrap();

        assert_eq!(returned_header, block_header);
        assert_eq!(returned_config, *protocol_config);
    }

    #[tokio::test]
    async fn data_store_reads_registered_code_at_its_reference_block() {
        use miden_node_code_registry::CodeRegistry;
        use miden_protocol::block::BlockCodePatch;
        use miden_protocol::block::code_tree::CodeTree;
        use miden_protocol::crypto::merkle::mmr::PartialMmr;
        use miden_protocol::testing::assembler::assemble_test_package;

        let (db, _dir) = crate::db::test_setup().await;
        let context = crate::network_transaction::NetworkTransactionContext::test(&db.reader());
        let package = assemble_test_package(
            "registered-code",
            "test::registered_code",
            "pub proc entry push.1 drop end",
        );
        let patch = BlockCodePatch::new(package.mast_forest().clone()).unwrap();
        let procedure = patch.created_procedures().into_iter().next().unwrap();
        let tree = CodeTree::with_entries([procedure]).unwrap();
        let mut registry = Arc::new(CodeRegistry::default());
        let header = crate::test_utils::mock_block_header_with_code_root(
            BlockNumber::GENESIS,
            registry.root(),
        );
        let chain = crate::chain_state::ChainState::new(
            header,
            PartialMmr::default(),
            ProtocolConfig::mock(),
            Arc::clone(&registry),
        );
        let script =
            mock_single_target_note(mock_network_account_id(), 77).as_note().script().root();
        let account = PartialAccount::from(&mock_network_account([script]));
        let previous =
            NtxDataStore::new(account.clone().into(), chain, &context.ntx_context()).unwrap();
        registry.apply_patch(BlockNumber::ONE, &patch, tree.root()).unwrap();
        assert!(previous.resolve_local_code(procedure).is_none());
        assert!(previous.get_code_witnesses(tree.root(), vec![procedure]).await.is_err());

        let chain = crate::chain_state::ChainState::new(
            crate::test_utils::mock_block_header_with_code_root(BlockNumber::ONE, tree.root()),
            PartialMmr::default(),
            ProtocolConfig::mock(),
            registry,
        );
        let data_store = NtxDataStore::new(account.into(), chain, &context.ntx_context()).unwrap();
        assert_eq!(
            data_store.get_code_witnesses(tree.root(), vec![procedure]).await.unwrap(),
            [tree.open(&procedure)]
        );
        let loaded = data_store.get_mast_forest(procedure).await.unwrap().unwrap();
        assert!(loaded.mast_forest().find_procedure_root(procedure.as_word()).is_some());
    }

    /// A network account allowlisting a single note script.
    fn test_network_account() -> miden_protocol::account::Account {
        let root = mock_single_target_note(mock_network_account_id(), 1).as_note().script().root();
        mock_network_account([root])
    }

    /// Builds account inputs for `account` whose witness comes from an account tree holding
    /// `tree_accounts`.
    fn account_inputs(
        account: &miden_protocol::account::Account,
        tree_accounts: &[miden_protocol::account::Account],
    ) -> AccountInputs {
        let smt = Smt::with_entries(
            tree_accounts
                .iter()
                .map(|acct| (AccountIdKey::from(acct.id()).as_word(), acct.to_commitment())),
        )
        .unwrap();
        let tree = AccountTree::new(smt).unwrap();
        AccountInputs::new(PartialAccount::from(account), tree.open(account.id()))
    }

    /// Account inputs that open to the reference block's account root and match their witness are
    /// accepted.
    #[test]
    fn account_inputs_matching_the_reference_block_are_accepted() {
        let account = test_network_account();
        let header = BlockHeader::mock(5_u32, None, None, std::slice::from_ref(&account));

        let inputs = account_inputs(&account, std::slice::from_ref(&account));

        verify_account_inputs(&inputs, &header).unwrap();
    }

    /// A witness taken from a different account tree than the reference block's is rejected, so a
    /// response for another block cannot be used.
    #[test]
    fn account_inputs_from_another_block_are_rejected() {
        let account = test_network_account();
        // The reference block's account tree does not contain the account yet.
        let header = BlockHeader::mock(5_u32, None, None, &[]);

        let inputs = account_inputs(&account, std::slice::from_ref(&account));

        assert!(matches!(
            verify_account_inputs(&inputs, &header),
            Err(AccountLoadError::AccountRootMismatch)
        ));
    }

    /// A partial account whose state differs from the witnessed commitment is rejected, which is
    /// what catches stale cached code.
    #[test]
    fn account_inputs_with_mismatched_state_are_rejected() {
        let account = test_network_account();
        let header = BlockHeader::mock(5_u32, None, None, std::slice::from_ref(&account));
        let (partial, witness) =
            account_inputs(&account, std::slice::from_ref(&account)).into_parts();
        let stale = PartialAccount::new(
            partial.id(),
            partial.nonce() + Felt::ONE,
            partial.code().clone(),
            partial.storage().clone(),
            partial.vault().clone(),
            None,
        )
        .unwrap();

        let inputs = AccountInputs::new(stale, witness);

        assert!(matches!(
            verify_account_inputs(&inputs, &header),
            Err(AccountLoadError::StateCommitmentMismatch)
        ));
    }

    /// A network account with one asset in its vault.
    fn test_network_account_with_asset() -> miden_protocol::account::Account {
        use miden_protocol::asset::{AssetVault, FungibleAsset};

        let account = test_network_account();
        let asset = FungibleAsset::new(FungibleAsset::mock_issuer(), 10).unwrap();
        miden_protocol::account::Account::new_unchecked(
            account.id(),
            AssetVault::new(&[asset.into()]).unwrap(),
            account.storage().clone(),
            account.code().clone(),
            account.nonce(),
            None,
        )
    }

    #[test]
    fn full_account_is_rebuilt_from_its_headers_and_contents() {
        use miden_node_proto::domain::account::AccountHeaders;

        let account = test_network_account_with_asset();
        let headers = AccountHeaders {
            account_header: (&account).into(),
            storage_header: account.storage().to_header(),
            code: account.code().to_minimal(),
        };

        let rebuilt =
            full_account(&headers, account.code().clone(), mock_account_contents(&account))
                .unwrap();

        assert_eq!(rebuilt, account);
    }

    /// The data store opens storage map entries and vault assets of a cached native account without
    /// the RPC service, which the test context cannot reach.
    #[tokio::test]
    async fn data_store_opens_witnesses_of_the_cached_account() {
        use miden_protocol::account::StorageSlotContent;

        let (db, _dir) = crate::db::test_setup().await;
        let context = crate::network_transaction::NetworkTransactionContext::test(&db.reader());
        let account = test_network_account_with_asset();
        let header = BlockHeader::mock(5_u32, None, None, std::slice::from_ref(&account));
        let (_, witness) = account_inputs(&account, std::slice::from_ref(&account)).into_parts();
        let native = NativeAccount::verify(Arc::new(account.clone()), witness, &header).unwrap();
        let chain_state = crate::chain_state::ChainState::new(
            header,
            miden_protocol::crypto::merkle::mmr::PartialMmr::default(),
            ProtocolConfig::mock(),
            Arc::default(),
        );
        let data_store = NtxDataStore::new(native, chain_state, &context.ntx_context()).unwrap();

        let asset_id = account.vault().assets().next().unwrap().id();
        let vault_witnesses = data_store
            .get_vault_asset_witnesses(
                account.id(),
                account.vault().root(),
                BTreeSet::from([asset_id]),
            )
            .await
            .unwrap();
        assert_eq!(vault_witnesses, [account.vault().open(asset_id)]);

        let map = account
            .storage()
            .slots()
            .iter()
            .find_map(|slot| match slot.content() {
                StorageSlotContent::Map(map) => Some(map),
                StorageSlotContent::Value(_) => None,
            })
            .unwrap();
        let key = *map.entries().next().unwrap().0;
        let map_witness =
            data_store.get_storage_map_witness(account.id(), map.root(), key).await.unwrap();
        assert_eq!(map_witness, map.open(&key));
    }

    fn sponsored_note_with_two_sponsorships() -> SponsoredFeatureNote {
        let account_id = mock_network_account_id();
        let feature = mock_single_target_note(account_id, 1);
        let feature_id = feature.as_note().id();
        let sponsorships = vec![
            mock_sponsorship_note_with_amount(account_id, feature_id, 2, 1),
            mock_sponsorship_note_with_amount(account_id, feature_id, 3, 100),
        ];
        SponsoredFeatureNote { feature, sponsorships }
    }

    #[test]
    fn successful_feature_suppresses_its_sponsorship_failures() {
        let sponsored = sponsored_note_with_two_sponsorships();
        let feature_id = sponsored.feature.as_note().id();
        let sponsorship_id = sponsored.sponsorships[0].id();
        let sponsor_to_feature = HashMap::from([(sponsorship_id, feature_id)]);

        assert!(should_record_failure(sponsorship_id, &BTreeSet::new(), &sponsor_to_feature,));
        assert!(should_record_failure(feature_id, &BTreeSet::new(), &sponsor_to_feature));

        let successful = BTreeSet::from([feature_id]);
        assert!(!should_record_failure(sponsorship_id, &successful, &sponsor_to_feature,));
    }

    /// `partition_cycle_limited` must route notes carrying a cycle count (`num_cycles = Some`) into
    /// the cycle-limited bucket (which is then isolation-re-checked) and notes without one
    /// (`num_cycles = None`) into the genuine-failure bucket. A misclassification here would either
    /// skip the oversized re-check for a note that needs it or wrongly re-check a genuine failure.
    #[test]
    fn partition_cycle_limited_splits_on_cycle_count() {
        let account_id = mock_network_account_id();
        let cycle_limited_note = mock_single_target_note(account_id, 1).into_note();
        let genuine_note = mock_single_target_note(account_id, 2).into_note();
        let cycle_limited_id = cycle_limited_note.id();
        let genuine_id = genuine_note.id();

        let err = || TransactionExecutorError::AccountUpdateCommitment("test error");
        let failed = vec![
            // Dropped because a per-tx cycle budget was exhausted: carries a cycle count.
            FailedNote::new(
                cycle_limited_note,
                NoteFailure::Blamed { error: err(), num_cycles: Some(1234) },
            ),
            // A genuine consumability failure: no cycle count.
            FailedNote::new(genuine_note, NoteFailure::Blamed { error: err(), num_cycles: None }),
        ];

        let (cycle_limited, genuine) = partition_cycle_limited(failed);

        assert_eq!(cycle_limited.len(), 1, "exactly the cycle-limited note must be re-checked");
        assert_eq!(cycle_limited[0].note().id(), cycle_limited_id);
        assert_eq!(genuine.len(), 1, "exactly the genuine failure must be penalized directly");
        assert_eq!(genuine[0].note().id(), genuine_id);
    }

    #[test]
    fn transient_status_classifies_transport_codes() {
        let transient = [
            tonic::Status::unavailable("u"),
            tonic::Status::deadline_exceeded("d"),
            tonic::Status::cancelled("c"),
            tonic::Status::aborted("a"),
            tonic::Status::unknown("u"),
            tonic::Status::internal("i"),
            tonic::Status::resource_exhausted("r"),
        ];
        for s in &transient {
            assert!(is_transient_status(s), "{:?} should be transient", s.code());
        }

        let terminal = [
            tonic::Status::invalid_argument("ia"),
            tonic::Status::failed_precondition("fp"),
            tonic::Status::out_of_range("oor"),
            tonic::Status::not_found("nf"),
            tonic::Status::already_exists("ae"),
            tonic::Status::unauthenticated("ua"),
            tonic::Status::permission_denied("pd"),
            tonic::Status::unimplemented("ui"),
            tonic::Status::data_loss("dl"),
        ];
        for s in &terminal {
            assert!(!is_transient_status(s), "{:?} should be terminal", s.code());
        }
    }

    /// What the builder does with a submission failure reported by the node.
    #[derive(Debug, PartialEq)]
    enum SubmissionHandling {
        /// Resubmits the same transaction after a backoff.
        Retried,
        /// Treats the transaction as submitted, so the account goes in flight.
        Submitted,
        /// Aborts the attempt without penalizing its notes.
        AccountChanged,
        /// Fails the attempt and penalizes its notes.
        Rejected,
    }

    fn submission_handling(status: tonic::Status) -> SubmissionHandling {
        if is_transient_submission(&status) {
            return SubmissionHandling::Retried;
        }
        match resolve_submission_failure(mock_transaction_id(1), status) {
            Ok(()) => SubmissionHandling::Submitted,
            Err(NtxError::AccountCommitmentMismatch(_)) => SubmissionHandling::AccountChanged,
            Err(NtxError::Submission(_)) => SubmissionHandling::Rejected,
            Err(other) => panic!("unexpected submission error: {other}"),
        }
    }

    #[rstest]
    #[case::backend_unavailable(
        Code::Unavailable,
        ErrorReason::BackendUnavailable,
        SubmissionHandling::Retried
    )]
    #[case::mempool_full(
        Code::ResourceExhausted,
        ErrorReason::MempoolCapacityExceeded,
        SubmissionHandling::Retried
    )]
    #[case::already_pending(
        Code::Aborted,
        ErrorReason::TransactionAlreadyPending,
        SubmissionHandling::Submitted
    )]
    #[case::account_changed(
        Code::Aborted,
        ErrorReason::AccountCommitmentMismatch,
        SubmissionHandling::AccountChanged
    )]
    #[case::state_conflict(
        Code::Aborted,
        ErrorReason::TransactionStateConflict,
        SubmissionHandling::Rejected
    )]
    #[case::authentication_failed(
        Code::Aborted,
        ErrorReason::TransactionAuthenticationFailed,
        SubmissionHandling::Rejected
    )]
    #[case::expired(
        Code::FailedPrecondition,
        ErrorReason::TransactionExpired,
        SubmissionHandling::Rejected
    )]
    #[case::invalid_proof(
        Code::InvalidArgument,
        ErrorReason::InvalidProof,
        SubmissionHandling::Rejected
    )]
    fn submission_failures_are_handled_by_reason(
        #[case] code: Code,
        #[case] reason: ErrorReason,
        #[case] expected: SubmissionHandling,
    ) {
        assert_eq!(submission_handling(mock_v2_error(code, reason)), expected);
    }

    #[test]
    fn transient_rpc_error_only_for_transient_grpc() {
        let transient = RpcError::GrpcClientError(tonic::Status::unavailable("down"));
        assert!(is_transient_rpc_error(&transient));

        let terminal_grpc = RpcError::GrpcClientError(tonic::Status::invalid_argument("bad input"));
        assert!(!is_transient_rpc_error(&terminal_grpc));

        let non_grpc =
            RpcError::Conversion(miden_node_proto::errors::ConversionError::message("bad input"));
        assert!(!is_transient_rpc_error(&non_grpc));
    }

    /// A read at a block the RPC service has not applied yet succeeds once it catches up. A read
    /// below the retained history never succeeds.
    #[rstest]
    #[case::future_target(ErrorReason::FutureTarget, true)]
    #[case::history_unavailable(ErrorReason::HistoryUnavailable, false)]
    #[case::request_limit_exceeded(ErrorReason::RequestLimitExceeded, false)]
    fn out_of_range_reads_are_retried_only_for_future_targets(
        #[case] reason: ErrorReason,
        #[case] retried: bool,
    ) {
        let err = RpcError::GrpcClientError(mock_v2_error(Code::OutOfRange, reason));

        assert_eq!(is_transient_rpc_error(&err), retried);
    }

    /// Smoke-test that the predicates used by the request-level retry wrappers compile and select
    /// the expected variants. Prover transport failures live behind `Other` only.
    #[test]
    fn prover_other_is_the_retried_variant() {
        let err = TransactionProverError::other("remote prover unreachable");
        assert!(matches!(err, TransactionProverError::Other { .. }));
    }
}
