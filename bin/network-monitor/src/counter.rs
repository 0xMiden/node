//! Counter increment task functionality.
//!
//! This module contains the implementation for periodically incrementing the counter
//! of the network account deployed at startup by creating and submitting network notes.

use std::fmt::Write;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use miden_node_proto::DecodeMessageExt;
use miden_node_proto::clients::{ForeignAccount, RpcClient};
use miden_node_proto::generated::miden::node::v1::get_account_request::account_detail_request::VaultRequest;
use miden_node_tracing::spawn::spawn_blocking_in_current_span;
use miden_node_tracing::{Span, debug, error, info, instrument, warn};
use miden_node_utils::usdcx_p2id::UsdcxP2Id;
use miden_protocol::account::auth::AuthSecretKey;
use miden_protocol::account::{
    Account,
    AccountId,
    AccountPatch,
    AccountStorageHeader,
    StorageSlotType,
};
use miden_protocol::asset::AssetId;
use miden_protocol::block::BlockNumber;
use miden_protocol::crypto::dsa::falcon512_eidos::SecretKey;
use miden_protocol::crypto::rand::EidosRandomCoin;
use miden_protocol::note::{
    Note,
    NoteAssets,
    NoteAttachment,
    NoteAttachments,
    NoteRecipient,
    NoteScript,
    NoteStorage,
    NoteType,
    PartialNote,
    PartialNoteMetadata,
};
use miden_protocol::transaction::{InputNote, InputNotes, TransactionArgs, TransactionScript};
use miden_protocol::{Felt, Word};
use miden_standards::account::auth::{FeeConversionInfo, commit_fee_conversion_info};
use miden_standards::code_builder::CodeBuilder;
use miden_standards::note::{NetworkAccountTarget, NoteExecutionHint};
use miden_tx::auth::BasicAuthenticator;
use miden_tx::{LocalTransactionProver, TransactionExecutor};
use rand::RngExt;
use tokio::sync::Mutex;

use crate::config::MonitorConfig;
use crate::current_unix_timestamp_secs;
use crate::deploy::counter::COUNTER_SLOT_NAME;
use crate::deploy::wallet::WALLET_COUNTER_SLOT_NAME;
use crate::deploy::{
    CodeWitnessCache,
    CounterAnchor,
    DeployedMonitorAccounts,
    MonitorDataStore,
    TransactionSubmissionClient,
    create_genesis_aware_rpc_client,
    fetch_account_at_tip,
    refresh_counter_anchor,
};
use crate::funding::{
    FeeFunder,
    FundingClient,
    FundingWait,
    PendingFunding,
    wallet_budget_per_increment,
    wallet_topup_threshold,
};
use crate::service::{Service, check_span, endpoint};
use crate::status::{
    CounterTrackingDetails,
    IncrementDetails,
    PendingLatencyDetails,
    ServiceDetails,
    ServiceStatus,
};

/// Number of consecutive increment failures before re-syncing the wallet account from the RPC.
const RESYNC_FAILURE_THRESHOLD: usize = 3;

/// Number of consecutive polls observing the pending-increments gap above
/// [`MonitorConfig::counter_pending_unhealthy_threshold`] before flipping the Network Transactions
/// card to unhealthy. Buffers against a single in-flight batch of notes flapping the card.
const PENDING_UNHEALTHY_CONFIRMATION_POLLS: u32 = 3;

/// Message of the Network Transactions card while the wallet account is not on chain.
const WALLET_DEPLOYMENT_WAIT: &str = "waiting for the wallet account deployment to be committed";

// SHARED STATE
// ================================================================================================

#[derive(Debug, Default, Clone)]
pub struct LatencyState {
    pending: Option<PendingLatencyDetails>,
    pending_started: Option<Instant>,
    last_latency_blocks: Option<u32>,
}

// TX BUILDER
// ================================================================================================

/// Everything needed to build and submit one increment network note.
///
/// Produced by [`setup_increment_task`].
struct TxBuilder {
    wallet_account: Account,
    counter_id: AccountId,
    secret_key: SecretKey,
    increment_script: NoteScript,
    counter_anchor: Arc<CounterAnchor>,
    code_witnesses: CodeWitnessCache,
    rng: EidosRandomCoin,
}

// FAILURE TRACKER
// ================================================================================================

/// Tracks consecutive increment failures and gates the wallet re-sync.
///
/// The monitor never replaces its accounts on its own: a new pair needs new funding, and
/// requesting it while failures continue would only add to the funding service's backlog.
/// Restarting the monitor creates a fresh pair.
#[derive(Default)]
struct FailureTracker {
    consecutive_failures: usize,
    resynced_this_streak: bool,
}

impl FailureTracker {
    fn record_failure(&mut self) {
        self.consecutive_failures += 1;
    }

    fn reset(&mut self) {
        self.consecutive_failures = 0;
        self.resynced_this_streak = false;
    }

    fn should_resync(&self) -> bool {
        self.consecutive_failures >= RESYNC_FAILURE_THRESHOLD && !self.resynced_this_streak
    }

    fn mark_resynced(&mut self) {
        self.resynced_this_streak = true;
    }
}

// INCREMENT SERVICE
// ================================================================================================

/// Periodically submits a network note that increments the counter account.
pub struct IncrementService {
    config: MonitorConfig,
    rpc_client: RpcClient,
    tx: TxBuilder,
    prover: LocalTransactionProver,
    failures: FailureTracker,
    details: IncrementDetails,
    latency_state: Arc<Mutex<LatencyState>>,
    /// Shared client for attestation verification, sealing, and transaction submission.
    submission_client: TransactionSubmissionClient,
    /// The funding service client; `None` when none is configured (zero-fee chains only).
    funding: Option<FundingClient>,
    /// Funding note for the wallet, consumed by the first increment after it commits.
    pending_funding_note: Option<PendingFunding>,
}

impl IncrementService {
    /// Display name of the service, shared with the bootstrap seeding code in
    /// [`crate::monitor::tasks`].
    pub const NAME: &'static str = "Local Transactions";

    pub fn new(
        config: MonitorConfig,
        accounts: DeployedMonitorAccounts,
        prover: LocalTransactionProver,
        submission_client: TransactionSubmissionClient,
        latency_state: Arc<Mutex<LatencyState>>,
        funding: Option<FundingClient>,
    ) -> Result<Self> {
        let rpc_client = submission_client.rpc_client();
        let pending_funding_note = accounts.wallet_funding_note;
        let (tx, details) = setup_increment_task(
            accounts.wallet,
            accounts.secret_key,
            accounts.counter.id(),
            accounts.counter_anchor,
        )?;
        Ok(Self {
            config,
            rpc_client,
            tx,
            prover,
            failures: FailureTracker::default(),
            details,
            latency_state,
            submission_client,
            funding,
            pending_funding_note,
        })
    }

    /// Applies a successful increment: advances the local wallet by the transaction's account
    /// delta, bumps the success count, and returns the value used as the latency-measurement
    /// target.
    ///
    /// The authoritative `expected` value lives in the wallet's on-chain counter slot (read by
    /// [`CounterTrackingService`]); the returned success count is used purely as a best-effort
    /// latency target — on a fresh wallet/counter pair both start at zero and advance together.
    fn handle_increment_success(
        &mut self,
        account_patch: &AccountPatch,
        tx_id: String,
        consumed_funding: bool,
    ) -> u64 {
        // The wallet is created in-memory and never separately deployed, so its first increment
        // doubles as the account-creation transaction. `apply_patch` handles that patch as well.
        self.tx
            .wallet_account
            .apply_patch(account_patch)
            .expect("successful tx should apply patch correctly");
        if consumed_funding {
            // The transaction consumed the pending funding note; do not offer it again.
            self.pending_funding_note = None;
        }
        self.details.success_count += 1;
        self.details.last_tx_id = Some(tx_id);

        self.details.success_count
    }

    /// Re-sync the wallet account from the RPC after repeated failures.
    #[instrument(
        parent = None,
        name = "try_resync_wallet_account",
        fields(
            account.id = self.tx.wallet_account.id(),
        ),
        level = "warn",
        err,
    )]
    async fn try_resync_wallet_account(&mut self) -> Result<()> {
        let fresh_account = fetch_account_at_tip(
            &mut self.rpc_client,
            self.tx.wallet_account.id(),
            self.submission_client.genesis_commitment(),
        )
        .await
        .inspect_err(|e| {
            error!(
                e,
                "Failed to re-sync wallet account from RPC",
                account.id = self.tx.wallet_account.id()
            );
        })?;

        debug!("Wallet account re-synced from RPC", account.id = self.tx.wallet_account.id());
        self.tx.wallet_account = fresh_account;
        // The pending note may have been consumed by a transaction whose success was missed, and
        // re-offering a spent note fails every increment. Drop it; the top-up check will request a
        // fresh one if needed.
        self.pending_funding_note = None;
        Ok(())
    }

    /// Returns the funding note the next increment consumes, or the wait which holds it back.
    ///
    /// A note is consumed only once it has committed. Until then the wallet keeps paying from its
    /// balance, and increments wait once that balance no longer covers one.
    async fn next_funding_note(&mut self) -> Result<Option<UsdcxP2Id>, FundingWait> {
        let verification_base_fee =
            self.tx.counter_anchor.block_header.fee_parameters().verification_base_fee();
        let can_pay = self.fee_balance() >= wallet_budget_per_increment(verification_base_fee);
        let Some(pending) = self.pending_funding_note.as_ref() else {
            return Ok(None);
        };

        pending.next_transaction_note(&mut self.rpc_client, can_pay).await
    }

    /// The wallet's balance of the chain's fee asset, in base units.
    fn fee_balance(&self) -> u64 {
        let fee_faucet_id = self.tx.counter_anchor.protocol_config.fee_asset_id().faucet_id();
        self.tx
            .wallet_account
            .vault()
            .get_balance(AssetId::new_fungible(fee_faucet_id))
            .map_or(0, |amount| amount.as_u64())
    }

    /// Create and submit a network note that increments the counter account.
    ///
    /// The transaction consumes `funding_note` when one is given.
    #[instrument(
        parent = None,
        name = "submit_increment",
        level = "info",
        err,
    )]
    async fn submit_increment(
        &mut self,
        funding_note: Option<UsdcxP2Id>,
    ) -> Result<(String, AccountPatch, BlockNumber)> {
        let anchor = refresh_counter_anchor(
            &mut self.rpc_client,
            &self.tx.counter_anchor,
            self.submission_client.genesis_commitment(),
        )
        .await
        .context("failed to refresh the counter anchor")?;
        self.tx.counter_anchor = Arc::new(anchor);

        let (network_note, note_recipient) = create_network_note(
            &self.tx.wallet_account,
            self.tx.counter_id,
            self.tx.increment_script.clone(),
            &mut self.tx.rng,
        )?;

        // One transaction does two things atomically: it increments the wallet's own on-chain
        // counter slot (the authoritative `expected`) and emits the network note that increments
        // the counter account (`observed`). If the tx is reverted, neither commits.
        let script = create_increment_tx_script(&network_note)?;

        let mut tx_args = TransactionArgs::default().with_tx_script(script);
        let (auth_args, conversion_info_preimage) = fee_conversion_auth_args(
            self.tx.counter_anchor.protocol_config.fee_asset_id().faucet_id(),
            &mut self.tx.rng,
        );
        tx_args = tx_args.with_auth_args(auth_args);
        tx_args.extend_advice_map([(auth_args, conversion_info_preimage)]);
        tx_args.add_output_note_recipient(note_recipient);

        // A committed funding note rides along as an unauthenticated input note; its assets land
        // before the epilogue withdraws the fee.
        let input_notes = match funding_note {
            Some(note) => InputNotes::new(vec![InputNote::unauthenticated(note.into_note())])
                .context("failed to build the funding input notes")?,
            None => InputNotes::default(),
        };

        let wallet_account = self.tx.wallet_account.clone();
        let anchor = self.tx.counter_anchor.clone();
        let secret_key = self.tx.secret_key.clone();
        let prover = self.prover.clone();
        let rpc_client = self.rpc_client.clone();
        let code_witnesses = self.tx.code_witnesses.clone();
        let (proven_tx, tx_inputs, account_patch) = spawn_blocking_in_current_span(move || {
            let account_id = wallet_account.id();
            let block_num = anchor.block_header.block_num();
            let mut data_store = MonitorDataStore::new(
                anchor.block_header.clone(),
                anchor.protocol_config.clone(),
                anchor.blockchain.clone(),
                rpc_client,
                code_witnesses,
            );
            data_store.add_account(wallet_account);
            data_store.add_foreign_account(ForeignAccount::from_account(
                anchor.counter_account.clone(),
                anchor.witness.clone(),
            ));
            // Moving the callback-enabled fee asset loads the issuing faucet.
            if let Some(faucet) = &anchor.fee_faucet {
                data_store.add_foreign_account(faucet.clone().into_foreign_account());
            }

            let authenticator =
                BasicAuthenticator::new(&[AuthSecretKey::Falcon512Eidos(secret_key)]);
            let executor = TransactionExecutor::new(&data_store).with_authenticator(&authenticator);

            let executed_tx = futures::executor::block_on(executor.execute_provable_transaction(
                account_id,
                block_num,
                input_notes,
                tx_args,
            ))
            .context("Failed to execute transaction")?;

            let tx_inputs = executed_tx.executed_transaction().tx_inputs().clone();
            // The patch captures the wallet's nonce bump and counter-slot write; the increment task
            // applies it to keep its local wallet copy in sync with chain.
            let account_patch = executed_tx.executed_transaction().account_patch().clone();
            let proven_tx = prover.prove(executed_tx).context("failed to prove transaction")?;

            Ok::<_, anyhow::Error>((proven_tx, tx_inputs, account_patch))
        })
        .await
        .context("counter increment task failed")??;

        let block_height = self.submission_client.submit(&proven_tx, &tx_inputs).await?;

        let tx_id = proven_tx.id().to_hex();
        info!("Submitted proven transaction to RPC", transaction.id = tx_id.as_str());

        Ok((tx_id, account_patch, block_height))
    }

    /// Tracks the wallet's fee balance and requests a faucet top-up when it runs low.
    ///
    /// No-op on zero-fee chains. A top-up failure flips the card instead of failing the
    /// increment: the wallet keeps transacting on its remaining balance.
    async fn maybe_topup_fee_funding(&mut self) {
        let verification_base_fee =
            self.tx.counter_anchor.block_header.fee_parameters().verification_base_fee();
        if verification_base_fee == 0 {
            return;
        }
        let Some(funding) = self.funding.clone() else {
            // `create_and_deploy_accounts` rejects fee-charging chains without a faucet.
            return;
        };

        let fee_faucet_id = self.tx.counter_anchor.protocol_config.fee_asset_id().faucet_id();
        let balance = self.fee_balance();
        self.details.fee_balance = Some(balance);

        let funding_amount = self.config.wallet_funding_amount;
        if balance >= wallet_topup_threshold(funding_amount) {
            self.details.fee_topup_error = None;
            return;
        }
        if self.pending_funding_note.is_some() {
            // A requested note is waiting to commit or to be consumed by the next increment.
            return;
        }

        info!(
            "Wallet fee balance is low, requesting a faucet top-up",
            account.id = self.tx.wallet_account.id(),
            asset.balance = balance
        );
        let mut funder = FeeFunder::new(funding, fee_faucet_id);
        match funder.fund(self.tx.wallet_account.id(), funding_amount.get()).await {
            Ok(note) => {
                self.pending_funding_note = Some(PendingFunding::new(note));
                self.details.fee_topup_error = None;
            },
            Err(err) => {
                error!(&err, "Faucet top-up failed");
                self.details.fee_topup_error = Some(format!("{err:#}"));
            },
        }
    }
}

impl Service for IncrementService {
    fn name(&self) -> &'static str {
        Self::NAME
    }

    fn interval(&self) -> Duration {
        self.config.counter_increment_interval.into()
    }

    fn initial_status(&self) -> ServiceStatus {
        ServiceStatus::unknown(
            self.name(),
            ServiceDetails::NtxIncrement(IncrementDetails::default()),
        )
    }

    fn check_span(&self) -> Span {
        check_span!(self.name(), endpoint(&self.config.rpc_url))
    }

    async fn check(&mut self) -> ServiceStatus {
        let mut last_error = None;

        self.maybe_topup_fee_funding().await;

        // Waiting for a funding note is not a failed increment, so it never triggers recovery.
        let funding_note = match self.next_funding_note().await {
            Ok(funding_note) => funding_note,
            Err(wait) => {
                return wait.status(Self::NAME, ServiceDetails::NtxIncrement(self.details.clone()));
            },
        };
        let consumes_funding = funding_note.is_some();

        match self.submit_increment(funding_note).await {
            Ok((tx_id, account_patch, block_height)) => {
                self.failures.reset();
                let target_value =
                    self.handle_increment_success(&account_patch, tx_id, consumes_funding);
                let mut guard = self.latency_state.lock().await;
                guard.pending = Some(PendingLatencyDetails {
                    submit_height: block_height.as_u32(),
                    target_value,
                });
                guard.pending_started = Some(Instant::now());
            },
            Err(e) => {
                error!(&e, "Failed to create and submit network note");
                self.details.failure_count += 1;
                self.failures.record_failure();
                last_error = Some(format!("create/submit note failed: {e}"));

                if self.failures.should_resync() && self.try_resync_wallet_account().await.is_ok() {
                    self.failures.mark_resynced();
                }
            },
        }

        {
            let guard = self.latency_state.lock().await;
            self.details.last_latency_blocks = guard.last_latency_blocks;
        }

        build_increment_status(&self.details, last_error)
    }
}

// COUNTER TRACKING SERVICE
// ================================================================================================

/// Periodically fetches the counter value and reports how far the observed value trails the
/// expected value.
pub struct CounterTrackingService {
    config: MonitorConfig,
    rpc_client: RpcClient,
    /// Source of the `expected` value: the wallet's on-chain counter slot.
    wallet_account: Account,
    /// Source of the `observed` value: the counter account's slot.
    counter_account: Account,
    details: CounterTrackingDetails,
    latency_state: Arc<Mutex<LatencyState>>,
    /// Consecutive polls that observed `pending_increments > counter_pending_unhealthy_threshold`.
    /// Used to confirm a real backlog before flipping the card to unhealthy.
    over_threshold_streak: u32,
}

impl CounterTrackingService {
    /// Display name of the service, shared with the bootstrap seeding code in
    /// [`crate::monitor::tasks`].
    pub const NAME: &'static str = "Network Transactions";

    /// Tracks the given wallet/counter pair, which [`IncrementService`] drives.
    pub async fn new(
        config: MonitorConfig,
        wallet_account: Account,
        counter_account: Account,
        latency_state: Arc<Mutex<LatencyState>>,
    ) -> Result<Self> {
        let (mut rpc_client, _) = create_genesis_aware_rpc_client(
            &config.rpc_url,
            config.request_timeout.into(),
            config.grpc.max_decoding_message_size.get(),
        )
        .await?;

        let mut details = CounterTrackingDetails::default();
        initialize_tracking_state(&mut rpc_client, &wallet_account, &counter_account, &mut details)
            .await;

        Ok(Self {
            config,
            rpc_client,
            wallet_account,
            counter_account,
            details,
            latency_state,
            over_threshold_streak: 0,
        })
    }

    /// Poll the counter once, updating details and latency tracking state.
    ///
    /// `observed` comes from the counter account's slot; `expected` comes from the wallet's own
    /// on-chain counter slot, which is bumped atomically with each committed increment note.
    async fn poll_counter_once(&mut self) -> Option<String> {
        let mut last_error = None;
        let current_time = current_unix_timestamp_secs();

        let observed = match fetch_slot_value(
            &mut self.rpc_client,
            self.counter_account.id(),
            COUNTER_SLOT_NAME.as_str(),
        )
        .await
        {
            Ok(Some(value)) => value,
            // Counter value not available yet, but not an error.
            Ok(None) => return None,
            Err(e) => {
                error!(&e, "Failed to fetch counter value");
                return Some(format!("fetch counter value failed: {e}"));
            },
        };

        self.details.current_value = Some(observed);
        self.details.last_updated = Some(current_time);

        match fetch_slot_value(
            &mut self.rpc_client,
            self.wallet_account.id(),
            WALLET_COUNTER_SLOT_NAME.as_str(),
        )
        .await
        {
            Ok(Some(expected)) => {
                update_expected_and_pending(&mut self.details, expected, observed);
            },
            // Wallet not on-chain yet (no committed increment): leave `expected` unknown.
            Ok(None) => {},
            Err(e) => {
                error!(&e, "Failed to fetch expected wallet counter value");
                last_error = Some(format!("fetch expected value failed: {e}"));
            },
        }

        self.handle_latency_tracking(observed, &mut last_error).await;

        last_error
    }

    /// Update latency tracking state, performing RPC as needed while minimizing lock hold time.
    async fn handle_latency_tracking(
        &mut self,
        observed_value: u64,
        last_error: &mut Option<String>,
    ) {
        let (pending, pending_started) = {
            let guard = self.latency_state.lock().await;
            (guard.pending.clone(), guard.pending_started)
        };

        let Some(pending) = pending else {
            return;
        };

        if observed_value >= pending.target_value {
            match fetch_chain_tip(&mut self.rpc_client).await {
                Ok(observed_height) => {
                    let latency_blocks = observed_height.saturating_sub(pending.submit_height);
                    let mut guard = self.latency_state.lock().await;
                    if guard.pending.as_ref().map(|p| p.target_value) == Some(pending.target_value)
                    {
                        guard.last_latency_blocks = Some(latency_blocks);
                        guard.pending = None;
                        guard.pending_started = None;
                    }
                },
                Err(e) => {
                    *last_error = Some(format!("Failed to fetch chain tip for latency calc: {e}"));
                },
            }
        } else if let Some(started) = pending_started {
            if Instant::now().saturating_duration_since(started)
                >= Duration::from(self.config.counter_latency_timeout)
            {
                warn!(
                    "Latency measurement timed out",
                    counter.latency.timeout_ms =
                        Duration::from(self.config.counter_latency_timeout).as_millis() as u64,
                    counter.value.target = pending.target_value
                );
                let mut guard = self.latency_state.lock().await;
                if guard.pending.as_ref().map(|p| p.target_value) == Some(pending.target_value) {
                    guard.pending = None;
                    guard.pending_started = None;
                }
                *last_error = Some(format!(
                    "Timed out after {} waiting for counter to reach {}",
                    self.config.counter_latency_timeout, pending.target_value
                ));
            }
        }
    }
}

impl Service for CounterTrackingService {
    fn name(&self) -> &'static str {
        Self::NAME
    }

    fn interval(&self) -> Duration {
        // Tracking polls twice per increment cadence so it catches freshly-incremented values soon
        // after submission.
        Duration::from(self.config.counter_increment_interval) / 2
    }

    fn initial_status(&self) -> ServiceStatus {
        ServiceStatus::unknown(self.name(), ServiceDetails::NtxTracking(self.details.clone()))
    }

    fn check_span(&self) -> Span {
        check_span!(self.name(), endpoint(&self.config.rpc_url))
    }

    async fn check(&mut self) -> ServiceStatus {
        let last_error = self.poll_counter_once().await;
        self.update_over_threshold_streak();
        build_tracking_status(
            &self.details,
            last_error,
            self.over_threshold_streak,
            self.config.counter_pending_unhealthy_threshold,
        )
    }
}

impl CounterTrackingService {
    /// Update the over-threshold streak using the most recent pending-increments observation.
    ///
    /// - A fresh observation strictly above the threshold extends the streak.
    /// - A fresh observation at or below the threshold resets it.
    /// - No fresh observation (RPC error, counter not yet observed) leaves the streak unchanged
    ///   so a single missing tick doesn't paper over a real backlog.
    fn update_over_threshold_streak(&mut self) {
        let Some(pending) = self.details.pending_increments else {
            return;
        };
        if pending > self.config.counter_pending_unhealthy_threshold {
            self.over_threshold_streak = self.over_threshold_streak.saturating_add(1);
        } else {
            self.over_threshold_streak = 0;
        }
    }
}

// SETUP
// ================================================================================================

/// Build the increment script and transaction state needed to produce network notes from a
/// freshly-created wallet/counter pair. The accounts and the counter's FPI anchor are passed in
/// already constructed by [`crate::deploy::create_and_deploy_accounts`]; there is no file I/O.
fn setup_increment_task(
    wallet_account: Account,
    secret_key: SecretKey,
    counter_id: AccountId,
    counter_anchor: CounterAnchor,
) -> Result<(TxBuilder, IncrementDetails)> {
    let increment_script = create_increment_script()?;

    let tx = TxBuilder {
        wallet_account,
        counter_id,
        secret_key,
        increment_script,
        counter_anchor: Arc::new(counter_anchor),
        code_witnesses: CodeWitnessCache::default(),
        rng: EidosRandomCoin::new(Word::from(rand::random::<[u32; 4]>())),
    };

    Ok((tx, IncrementDetails::default()))
}

/// Initialize tracking state by fetching the current observed (counter) and expected (wallet slot)
/// values from the node.
async fn initialize_tracking_state(
    rpc_client: &mut RpcClient,
    wallet_account: &Account,
    counter_account: &Account,
    details: &mut CounterTrackingDetails,
) {
    match fetch_slot_value(rpc_client, counter_account.id(), COUNTER_SLOT_NAME.as_str()).await {
        Ok(Some(observed)) => {
            details.current_value = Some(observed);
            details.last_updated = Some(current_unix_timestamp_secs());
            info!("Initialized counter tracking", counter.value.observed = observed);
        },
        Ok(None) => warn!("Counter account not found at init"),
        Err(e) => error!(&e, "Failed to fetch initial counter value"),
    }

    match fetch_slot_value(rpc_client, wallet_account.id(), WALLET_COUNTER_SLOT_NAME.as_str()).await
    {
        Ok(Some(expected)) => details.expected_value = Some(expected),
        Ok(None) => {},
        Err(e) => {
            error!(&e, "Failed to fetch initial expected wallet value");
        },
    }

    if let (Some(expected), Some(observed)) = (details.expected_value, details.current_value) {
        update_expected_and_pending(details, expected, observed);
    }
}

// STATUS BUILDERS
// ================================================================================================

/// Build a `ServiceStatus` snapshot from the current increment details and last error.
///
/// A failed top-up flips the card even while increments succeed: it only happens when the
/// balance is low, so it is the early warning.
fn build_increment_status(details: &IncrementDetails, last_error: Option<String>) -> ServiceStatus {
    let service_details = ServiceDetails::NtxIncrement(details.clone());

    if let Some(err) = last_error {
        ServiceStatus::unhealthy(IncrementService::NAME, err, service_details)
    } else if details.success_count == 0 && details.failure_count > 0 {
        ServiceStatus::unhealthy(
            IncrementService::NAME,
            format!("no successful increments ({} failures)", details.failure_count),
            service_details,
        )
    } else if let Some(topup_error) = &details.fee_topup_error {
        ServiceStatus::unhealthy(
            IncrementService::NAME,
            format!("fee balance is low and the faucet top-up failed: {topup_error}"),
            service_details,
        )
    } else {
        ServiceStatus::healthy(IncrementService::NAME, service_details)
    }
}

/// Build a `ServiceStatus` snapshot from the current tracking details and last error.
///
/// Health priority:
/// 1. Explicit RPC errors from this poll flip the card to unhealthy immediately.
/// 2. A sustained backlog (the pending-increments gap exceeded the configured threshold for at
///    least [`PENDING_UNHEALTHY_CONFIRMATION_POLLS`] polls in a row) flips the card to
///    unhealthy. A single in-flight batch of notes won't hit this; a network silently dropping
///    notes will.
/// 3. Unknown until a counter value is observed, and while the wallet account is not on chain. The
///    wallet's first increment creates it, so there is no expected value until that transaction
///    is committed, and the status reports the wait.
/// 4. Otherwise healthy.
fn build_tracking_status(
    details: &CounterTrackingDetails,
    last_error: Option<String>,
    over_threshold_streak: u32,
    threshold: u64,
) -> ServiceStatus {
    let service_details = ServiceDetails::NtxTracking(details.clone());

    if let Some(err) = last_error {
        return ServiceStatus::unhealthy(CounterTrackingService::NAME, err, service_details);
    }

    if over_threshold_streak >= PENDING_UNHEALTHY_CONFIRMATION_POLLS {
        let pending = details.pending_increments.unwrap_or(0);
        let err = format!(
            "counter trailing expected by {pending} (> {threshold}) for {over_threshold_streak} \
             consecutive polls",
        );
        return ServiceStatus::unhealthy(CounterTrackingService::NAME, err, service_details);
    }

    if details.current_value.is_none() {
        return ServiceStatus::unknown(CounterTrackingService::NAME, service_details);
    }

    if details.expected_value.is_none() {
        let mut status = ServiceStatus::unknown(CounterTrackingService::NAME, service_details);
        status.error = Some(WALLET_DEPLOYMENT_WAIT.to_string());
        return status;
    }

    ServiceStatus::healthy(CounterTrackingService::NAME, service_details)
}

/// Update expected and pending counters from the latest on-chain expected (wallet slot) and
/// observed (counter) values.
fn update_expected_and_pending(
    details: &mut CounterTrackingDetails,
    expected: u64,
    observed_value: u64,
) {
    details.expected_value = Some(expected);

    if expected >= observed_value {
        details.pending_increments = Some(expected - observed_value);
    } else {
        warn!(
            "Expected counter value is less than current value, setting pending to 0",
            counter.value.expected = expected,
            counter.value.observed = observed_value
        );
        details.pending_increments = Some(0);
    }
}

// RPC HELPERS
// ================================================================================================

/// Code the RPC puts in the status details when `GetAccount` is asked for the details of an
/// account that is not on chain.
///
/// The codes are part of the RPC's client API, so the value is stable.
const ACCOUNT_NOT_FOUND_CODE: u8 = 2;

/// Reports whether the RPC rejected a `GetAccount` request because the account is not on chain.
fn is_account_not_found(status: &tonic::Status) -> bool {
    status.code() == tonic::Code::InvalidArgument && status.details() == [ACCOUNT_NOT_FOUND_CODE]
}

/// Fetch the storage header of the given account from RPC.
///
/// Returns `None` if the account is not on chain or has no details available. The RPC rejects a
/// details request for an account it does not know, and an account is in that state until the
/// transaction which creates it is committed, so that rejection is not an error.
async fn fetch_account_storage_header(
    rpc_client: &mut RpcClient,
    account_id: AccountId,
) -> Result<Option<AccountStorageHeader>> {
    let request = build_account_request(account_id, false);
    let resp = match rpc_client.get_account(request).await {
        Ok(resp) => resp.into_inner(),
        Err(status) if is_account_not_found(&status) => return Ok(None),
        Err(status) => return Err(status.into()),
    };

    let Some(details) = resp.details else {
        return Ok(None);
    };

    let details = details.decode_and_verify().context("invalid account details")?;
    Ok(Some(details.storage_details.header))
}

/// Fetch the u64 value held in the named value slot of the given account from RPC.
///
/// Returns `None` if the account is not yet available on-chain. The value is stored as a `Word`,
/// with the actual u64 in the first element.
async fn fetch_slot_value(
    rpc_client: &mut RpcClient,
    account_id: AccountId,
    slot_name: &str,
) -> Result<Option<u64>> {
    let Some(storage_header) = fetch_account_storage_header(rpc_client, account_id).await? else {
        return Ok(None);
    };

    let slot = storage_header
        .slots()
        .find(|slot| slot.name().as_str() == slot_name)
        .context(format!("slot '{slot_name}' not found"))?;
    anyhow::ensure!(
        slot.slot_type() == StorageSlotType::Value,
        "slot '{slot_name}' is a storage map"
    );
    let slot_value = slot.value();

    let value = slot_value
        .as_elements()
        .first()
        .expect("Word has 4 elements")
        .as_canonical_u64();

    Ok(Some(value))
}

/// Build an account request for the given account ID.
///
/// If `include_code_and_vault` is true, uses dummy commitments to force the server
/// to return code and vault data (server only returns data when our commitment differs).
fn build_account_request(
    account_id: AccountId,
    include_code_and_vault: bool,
) -> miden_node_proto::generated::miden::node::v1::GetAccountRequest {
    let account_id_proto: miden_node_proto::generated::account::AccountId = account_id.into();

    let (code_commitment, asset_vault_commitment) = if include_code_and_vault {
        let dummy: miden_node_proto::generated::primitives::Word = Word::default().into();
        (Some(dummy.clone()), Some(dummy))
    } else {
        (None, None)
    };

    miden_node_proto::generated::miden::node::v1::GetAccountRequest {
        account_id: Some(account_id_proto),
        block_num: None,
        details: Some(
            miden_node_proto::generated::miden::node::v1::get_account_request::AccountDetailRequest {
                code_commitment,
                vault_request: asset_vault_commitment.map(VaultRequest::AssetVaultCommitment),
                storage_request: None,
            },
        ),
    }
}

/// Create the increment procedure script.
pub(crate) fn create_increment_script() -> Result<NoteScript> {
    let script =
        include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/assets/counter_program.masm"));

    let script_builder = CodeBuilder::new()
        .with_linked_module("external_contract::counter_contract", script)
        .context("Failed to create script builder with library")?;

    let note_script = script_builder
        .compile_note_script(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/src/assets/increment_counter.masm"
        )))
        .context("Failed to compile note script")?;

    Ok(note_script)
}

/// Build the transaction script for one increment.
///
/// The whole transaction is a single `call` into the wallet's `increment_and_create_note` account
/// procedure, which atomically (1) creates the network note targeting the counter account (the
/// `observed` value) and (2) bumps the wallet's own on-chain counter slot (the authoritative
/// `expected` value).
///
/// The note attachments (the `NetworkAccountTarget`) are added afterwards with
/// `output_note::add_attachment`, which is not account-restricted, mirroring `miden_standards`'
/// `SendNotesTransactionScript`. The `wallet_self_increment_tx` test exercises this end-to-end.
fn create_increment_tx_script(network_note: &Note) -> Result<TransactionScript> {
    let wallet_component = crate::deploy::wallet::wallet_counter_component_code()
        .context("failed to compile wallet counter component code")?;

    let partial: PartialNote = network_note.clone().into();
    let recipient = partial.recipient_digest();
    let note_type = Felt::from(partial.metadata().note_type());
    let tag = Felt::from(partial.metadata().tag());

    // The wallet's own account procedure creates the note *and* bumps the counter atomically, so
    // the whole transaction is a single `call` into the wallet component.
    // `increment_and_create_note` shares `create_note`'s stack contract: it consumes `[tag,
    // note_type, RECIPIENT, pad(10)]` and returns `[note_idx, pad(15)]`. We build the padded input
    // explicitly and reduce the trailing pads back to `[note_idx]`, otherwise the extra pads
    // survive on the overflow stack and `main` returns with the wrong depth ("stack depth must be
    // 16, but was 21").
    let increment_and_create_note = format!(
        "::{}::increment_and_create_note",
        crate::deploy::wallet::WALLET_COUNTER_COMPONENT_PATH
    );
    let mut note_section = format!(
        "
        padw padw push.0.0
        push.{recipient}
        push.{note_type}
        push.{tag}
        # => [tag, note_type, RECIPIENT, pad(10)]
        call.{increment_and_create_note}
        # => [note_idx, pad(15)]
        movdn.15 dropw dropw dropw drop drop drop
        # => [note_idx]
        "
    );
    for attachment in partial.attachments().iter() {
        let scheme = attachment.attachment_scheme().as_u16();
        let commitment = attachment.content().to_commitment();
        // `add_attachment` consumes `[attachment_scheme, ATTACHMENT_COMMITMENT, note_idx]`, so dup
        // the note index for it to consume and keep our own copy for the next attachment / drop.
        write!(
            note_section,
            "
        dup
        push.{commitment}
        push.{scheme}
        # => [attachment_scheme, ATTACHMENT_COMMITMENT, note_idx, note_idx]
        exec.::miden::protocol::output_note::add_attachment
        # => [note_idx]
        "
        )
        .expect("writing to a String cannot fail");
    }
    note_section.push_str("        exec.::miden::protocol::output_note::seal\n");

    let script_src = format!(
        "@transaction_script
        pub proc main
{note_section}
        end"
    );

    let mut code_builder = CodeBuilder::new()
        .with_dynamically_linked_package(&wallet_component)
        .context("Failed to dynamically link wallet counter component")?;

    // The note's attachments (e.g. the network-account target) are resolved at runtime from the
    // advice map keyed by their commitment, matching `build_send_notes_script`.
    for attachment in partial.attachments().iter() {
        code_builder.add_advice_map_entry(attachment.to_commitment(), attachment.to_elements());
    }

    let tx_script = code_builder
        .compile_tx_script(script_src)
        .context("Failed to compile increment transaction script")?;

    Ok(tx_script)
}

/// Build the auth args committing to paying the transaction fee in the chain's native fee asset at
/// rate 1/1, together with the advice-map preimage `miden::standards::fee::load_conversion_info`
/// verifies against them in-VM.
fn fee_conversion_auth_args(
    fee_faucet_id: AccountId,
    rng: &mut EidosRandomCoin,
) -> (Word, Vec<Felt>) {
    // The salt keeps the auth args usable as a per-transaction unique value for replay protection.
    let salt = rng.random();
    commit_fee_conversion_info(FeeConversionInfo::one_to_one(fee_faucet_id), salt)
}

/// Create a network note that targets the counter account.
fn create_network_note(
    wallet_account: &Account,
    counter_account_id: AccountId,
    script: NoteScript,
    rng: &mut EidosRandomCoin,
) -> Result<(Note, NoteRecipient)> {
    let target = NetworkAccountTarget::new(counter_account_id, NoteExecutionHint::Always)
        .context("Failed to create NetworkAccountTarget for counter account")?;
    let attachment: NoteAttachment = target.into();
    let attachments = NoteAttachments::from(attachment);

    let partial_metadata = PartialNoteMetadata::new(wallet_account.id(), NoteType::Public);

    let serial_num = rng.random();

    let recipient = NoteRecipient::new(serial_num, script, NoteStorage::new(vec![])?);

    let network_note = Note::with_attachments(
        NoteAssets::new(vec![])?,
        partial_metadata,
        recipient.clone(),
        attachments,
    );
    Ok((network_note, recipient))
}

/// Fetch the current chain tip height from RPC status.
async fn fetch_chain_tip(rpc_client: &mut RpcClient) -> Result<u32> {
    let status = rpc_client
        .status(miden_node_proto::generated::miden::node::v1::StatusRequest {})
        .await?
        .into_inner();

    if let Some(block_producer_status) = status.block_producer {
        Ok(block_producer_status.chain_tip)
    } else {
        Ok(status.chain_tip)
    }
}

// TESTS
// ================================================================================================

#[cfg(test)]
mod tests {
    use std::convert::Infallible;
    use std::future::{Ready, ready};
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use clap::Parser;
    use miden_node_proto::clients::{ForeignAccount, RpcClient, UsdcxFaucet};
    use miden_node_proto::generated::miden::node::v1::{GetAccountRequest, GetAccountResponse};
    use miden_node_utils::usdcx_p2id::UsdcxP2Id;
    use miden_protocol::Word;
    use miden_protocol::account::auth::AuthSecretKey;
    use miden_protocol::account::{Account, AccountId};
    use miden_protocol::asset::{AssetAmount, AssetId, FungibleAsset, TokenSymbol};
    use miden_protocol::crypto::rand::EidosRandomCoin;
    use miden_protocol::note::NoteType;
    use miden_protocol::transaction::{InputNote, InputNotes, TransactionArgs};
    use miden_standards::account::access::AccessControl;
    use miden_standards::account::faucets::{
        FungibleFaucet as FungibleFaucetComponent,
        TokenName,
        create_network_fungible_faucet,
    };
    use miden_standards::account::fees::{BasicConstantFeePolicy, FeePolicyManager};
    use miden_standards::account::policies::{
        BurnPolicy,
        MintPolicy,
        ReceivePolicy,
        SendPolicy,
        TokenPolicyManager,
    };
    use miden_standards::note::{BurnNote, MintNote, P2idNote};
    use miden_testing::MockChain;
    use miden_tx::TransactionExecutor;
    use miden_tx::auth::BasicAuthenticator;
    use rstest::rstest;
    use tonic::body::Body;
    use tonic::codegen::{Service, http};
    use tonic::server::{Grpc, NamedService, UnaryService};
    use tonic_prost::ProstCodec;

    use crate::config::MonitorConfig;
    use crate::counter::{
        FailureTracker,
        PENDING_UNHEALTHY_CONFIRMATION_POLLS,
        RESYNC_FAILURE_THRESHOLD,
        WALLET_DEPLOYMENT_WAIT,
        build_tracking_status,
        create_increment_script,
        create_increment_tx_script,
        create_network_note,
        fee_conversion_auth_args,
        fetch_slot_value,
    };
    use crate::deploy::counter::create_counter_account;
    use crate::deploy::wallet::{WALLET_COUNTER_SLOT_NAME, create_wallet_account};
    use crate::deploy::{MonitorDataStore, execute_counter_genesis_tx};
    use crate::funding::{counter_funding_amount, max_fee_per_transaction};
    use crate::status::{CounterTrackingDetails, Status};

    /// Serves openings at the mock chain's current code tree root.
    async fn rpc_client(chain: &MockChain) -> RpcClient {
        serve(miden_node_proto::clients::CodeWitnessFixture(std::sync::Arc::new(
            chain.code_tree().clone(),
        )))
        .await
    }

    /// Serves `service` on a local port and returns a client connected to it.
    async fn serve<S>(service: S) -> RpcClient
    where
        S: Service<http::Request<Body>, Response = http::Response<Body>, Error = Infallible>
            + NamedService
            + Clone
            + Send
            + Sync
            + 'static,
        S::Future: Send + 'static,
    {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(service)
                .serve_with_incoming(miden_node_utils::grpc::tcp_incoming(listener))
                .await
                .unwrap();
        });
        miden_node_proto::clients::Builder::new(url.parse().unwrap())
            .without_tls()
            .without_metadata_version()
            .without_metadata_genesis()
            .without_auth_header()
            .without_otel_context_injection()
            .connect_lazy()
    }

    /// Rejects every `GetAccount` request with a fixed status.
    #[derive(Clone)]
    struct GetAccountRejection(tonic::Status);

    impl NamedService for GetAccountRejection {
        const NAME: &'static str = "miden.node.v1.NodeService";
    }

    impl Service<http::Request<Body>> for GetAccountRejection {
        type Response = http::Response<Body>;
        type Error = Infallible;
        type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

        fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, request: http::Request<Body>) -> Self::Future {
            assert_eq!(request.uri().path(), "/miden.node.v1.NodeService/GetAccount");
            let service = self.clone();
            Box::pin(
                async move { Ok(Grpc::new(ProstCodec::default()).unary(service, request).await) },
            )
        }
    }

    impl UnaryService<GetAccountRequest> for GetAccountRejection {
        type Response = GetAccountResponse;
        type Future = Ready<tonic::Result<tonic::Response<Self::Response>>>;

        fn call(&mut self, _: tonic::Request<GetAccountRequest>) -> Self::Future {
            ready(Err(self.0.clone()))
        }
    }

    const THRESHOLD: u64 = 5;

    /// Builds the public P2ID note the faucet would mint for the given recipient.
    fn funding_note(fee_faucet_id: AccountId, target: AccountId, amount: u64) -> UsdcxP2Id {
        let note = P2idNote::builder()
            .sender(fee_faucet_id)
            .target(target)
            .serial_number(Word::from([42u32; 4]))
            .note_type(NoteType::Public)
            .asset(FungibleAsset::new(fee_faucet_id, amount).expect("amount is a valid asset"))
            .build()
            .expect("the funding note should build")
            .into();
        UsdcxP2Id::from_note(note, AssetId::new_fungible(fee_faucet_id)).unwrap()
    }

    /// Executes one increment transaction end to end against a chain that holds the deployed
    /// counter account.
    #[tokio::test]
    async fn increment_transaction_executes_against_the_committed_counter() -> anyhow::Result<()> {
        let fee_faucet_id = FungibleAsset::mock_issuer();
        let (wallet, secret_key) = create_wallet_account()?;
        let counter = create_counter_account(wallet.id(), fee_faucet_id, 0)?;

        // The counter reaches the chain through its own creation transaction, so the chain must
        // hold the committed (post-creation) state, exactly as `resolve_counter_anchor` requires
        // on-chain.
        let bootstrap_chain = MockChain::builder().fee_faucet_id(fee_faucet_id).build()?;
        let creation_tx = execute_counter_genesis_tx(
            &counter,
            bootstrap_chain.latest_block_header(),
            bootstrap_chain.protocol_config().clone(),
            bootstrap_chain.latest_partial_blockchain(),
            None,
            None,
            rpc_client(&bootstrap_chain).await,
        )
        .await?;
        let mut committed_counter = counter.clone();
        committed_counter.apply_patch(creation_tx.executed_transaction().account_patch())?;

        let mut builder = MockChain::builder().fee_faucet_id(fee_faucet_id);
        builder.add_account(committed_counter.clone())?;
        let chain = builder.build()?;

        let block_header = chain.latest_block_header();
        let witness = chain
            .account_witnesses([committed_counter.id()])
            .remove(&committed_counter.id())
            .expect("a witness was requested for the counter");
        assert_eq!(
            witness.state_commitment(),
            committed_counter.to_commitment(),
            "the chain must hold the counter in the state fed to the executor"
        );

        let increment_script = create_increment_script()?;
        let mut rng = EidosRandomCoin::new(Word::from([11u32; 4]));
        let (network_note, note_recipient) =
            create_network_note(&wallet, committed_counter.id(), increment_script, &mut rng)?;
        let script = create_increment_tx_script(&network_note)?;

        let mut tx_args = TransactionArgs::default().with_tx_script(script);
        let (auth_args, preimage) =
            fee_conversion_auth_args(chain.protocol_config().fee_asset_id().faucet_id(), &mut rng);
        tx_args = tx_args.with_auth_args(auth_args);
        tx_args.extend_advice_map([(auth_args, preimage)]);
        tx_args.add_output_note_recipient(note_recipient);

        let mut data_store = MonitorDataStore::new(
            block_header.clone(),
            chain.protocol_config().clone(),
            chain.latest_partial_blockchain(),
            rpc_client(&chain).await,
            super::CodeWitnessCache::default(),
        );
        data_store.add_account(wallet.clone());
        data_store.add_foreign_account(ForeignAccount::from_account(committed_counter, witness));

        let authenticator = BasicAuthenticator::new(&[AuthSecretKey::Falcon512Eidos(secret_key)]);
        let executor = TransactionExecutor::new(&data_store).with_authenticator(&authenticator);

        let executed_tx = executor
            .execute_transaction(
                wallet.id(),
                block_header.block_num(),
                InputNotes::default(),
                tx_args,
            )
            .await?;

        // The wallet's own procedure emits the increment note and bumps its counter slot
        // atomically, so a successful execution must show both.
        assert_eq!(
            executed_tx.output_notes().num_notes(),
            1,
            "the increment transaction must emit exactly the network note"
        );
        let mut updated_wallet = wallet.clone();
        updated_wallet.apply_patch(executed_tx.account_patch())?;
        let counter_slot = updated_wallet.storage().get_item(&WALLET_COUNTER_SLOT_NAME)?;
        assert_eq!(
            counter_slot.as_elements()[0].as_canonical_u64(),
            1,
            "the wallet's expected-value slot must be bumped by the same transaction"
        );

        Ok(())
    }

    /// Builds a network fungible faucet shaped like the genesis native faucet. Its asset triggers
    /// the kernel's asset callbacks, which `FungibleAsset::mock_issuer()` does not.
    fn genesis_style_network_faucet(operator: AccountId) -> anyhow::Result<Account> {
        let faucet_component = FungibleFaucetComponent::builder()
            .name(TokenName::new("MIDEN").expect("valid token name"))
            .symbol(TokenSymbol::new("MIDEN").expect("valid token symbol"))
            .decimals(6)
            .max_supply(AssetAmount::new(100_000_000_000_000_000).expect("valid supply"))
            .build()?;
        let policies = TokenPolicyManager::builder()
            .active_mint_policy(MintPolicy::owner_only())
            .active_burn_policy(BurnPolicy::allow_all())
            .active_send_policy(SendPolicy::allow_all())
            .active_receive_policy(ReceivePolicy::allow_all())
            .build();
        let fee_policy = BasicConstantFeePolicy::new()
            .with_fees([
                (MintNote::script_root(), AssetAmount::ZERO),
                (BurnNote::script_root(), AssetAmount::ZERO),
            ])
            .into();
        let fee_policy_manager = FeePolicyManager::builder()
            .fee_faucet_id(operator)
            .active_fee_policy(fee_policy)
            .build();
        let mut faucet = create_network_fungible_faucet(
            [7u8; 32],
            faucet_component,
            AccessControl::Ownable2Step { owner: operator },
            policies,
            fee_policy_manager,
        )?;
        // Mark the faucet as deployed, the same way genesis does, so the mock chain accepts it.
        faucet.set_nonce(miden_protocol::Felt::ONE)?;
        Ok(faucet)
    }

    /// The native faucet issues a callback-enabled asset: moving it loads the issuing faucet in a
    /// foreign context. The creation transaction must fail without the provisioned faucet and
    /// succeed with it.
    #[tokio::test]
    async fn creation_with_callback_asset_requires_the_provisioned_faucet() -> anyhow::Result<()> {
        const BASE_FEE: u32 = 500;
        let (wallet, _secret_key) = create_wallet_account()?;
        let faucet = genesis_style_network_faucet(wallet.id())?;
        let fee_faucet_id = faucet.id();

        let counter = create_counter_account(wallet.id(), fee_faucet_id, BASE_FEE)?;
        let mut builder = MockChain::builder()
            .fee_faucet_id(fee_faucet_id)
            .verification_base_fee(BASE_FEE);
        builder.add_account(faucet.clone())?;
        let chain = builder.build()?;

        let note = funding_note(fee_faucet_id, counter.id(), counter_funding_amount(BASE_FEE));

        // Without the faucet provisioned the kernel cannot start the callback context.
        let err = execute_counter_genesis_tx(
            &counter,
            chain.latest_block_header(),
            chain.protocol_config().clone(),
            chain.latest_partial_blockchain(),
            Some(note.clone()),
            None,
            rpc_client(&chain).await,
        )
        .await
        .expect_err("moving a callback-enabled asset requires the issuing faucet");
        assert!(
            format!("{err:#}").contains("foreign account"),
            "expected a foreign-account failure, got: {err:#}"
        );

        // With the committed faucet state and witness the creation transaction succeeds.
        let committed_faucet = chain
            .committed_account(fee_faucet_id)
            .expect("the faucet is part of the chain")
            .clone();
        let witness = chain
            .account_witnesses([fee_faucet_id])
            .remove(&fee_faucet_id)
            .expect("a witness was requested for the faucet");
        let creation_tx = execute_counter_genesis_tx(
            &counter,
            chain.latest_block_header(),
            chain.protocol_config().clone(),
            chain.latest_partial_blockchain(),
            Some(note),
            Some(UsdcxFaucet::new(ForeignAccount::from_account(committed_faucet, witness))),
            rpc_client(&chain).await,
        )
        .await?;
        let mut committed_counter = counter.clone();
        committed_counter.apply_patch(creation_tx.executed_transaction().account_patch())?;
        let balance = committed_counter
            .vault()
            .get_balance(AssetId::new_fungible(fee_faucet_id))?
            .as_u64();
        assert!(
            balance > 0 && balance < counter_funding_amount(BASE_FEE),
            "the creation fee must have been paid from the funding note, got {balance}"
        );
        Ok(())
    }

    /// The full fee flow: the counter's creation transaction pays its fee from a consumed faucet
    /// note, and the wallet's increment pays its fee and the sponsorship from another one. Both
    /// vaults start empty, since input-note assets land before the epilogue withdraws the fee.
    #[tokio::test]
    async fn increment_pays_fees_from_a_consumed_funding_note() -> anyhow::Result<()> {
        const BASE_FEE: u32 = 500;
        let fee_faucet_id = FungibleAsset::mock_issuer();
        let fee_asset = AssetId::new_fungible(fee_faucet_id);
        let (wallet, secret_key) = create_wallet_account()?;
        let counter = create_counter_account(wallet.id(), fee_faucet_id, BASE_FEE)?;

        // The counter's creation transaction consumes its funding note and pays a non-zero fee.
        let bootstrap_chain = MockChain::builder()
            .fee_faucet_id(fee_faucet_id)
            .verification_base_fee(BASE_FEE)
            .build()?;
        let counter_funding =
            funding_note(fee_faucet_id, counter.id(), counter_funding_amount(BASE_FEE));
        let creation_tx = execute_counter_genesis_tx(
            &counter,
            bootstrap_chain.latest_block_header(),
            bootstrap_chain.protocol_config().clone(),
            bootstrap_chain.latest_partial_blockchain(),
            Some(counter_funding),
            None,
            rpc_client(&bootstrap_chain).await,
        )
        .await?;
        let mut committed_counter = counter.clone();
        committed_counter.apply_patch(creation_tx.executed_transaction().account_patch())?;
        let counter_balance = committed_counter.vault().get_balance(fee_asset)?.as_u64();
        assert!(
            counter_balance > 0 && counter_balance < counter_funding_amount(BASE_FEE),
            "the creation fee must have been paid out of the funding note, got {counter_balance}"
        );

        let mut builder = MockChain::builder()
            .fee_faucet_id(fee_faucet_id)
            .verification_base_fee(BASE_FEE);
        builder.add_account(committed_counter.clone())?;
        let chain = builder.build()?;

        let block_header = chain.latest_block_header();
        let witness = chain
            .account_witnesses([committed_counter.id()])
            .remove(&committed_counter.id())
            .expect("a witness was requested for the counter");

        let increment_script = create_increment_script()?;
        let mut rng = EidosRandomCoin::new(Word::from([11u32; 4]));
        let (network_note, note_recipient) =
            create_network_note(&wallet, committed_counter.id(), increment_script, &mut rng)?;
        let script = create_increment_tx_script(&network_note)?;

        let mut tx_args = TransactionArgs::default().with_tx_script(script);
        let (auth_args, preimage) =
            fee_conversion_auth_args(chain.protocol_config().fee_asset_id().faucet_id(), &mut rng);
        tx_args = tx_args.with_auth_args(auth_args);
        tx_args.extend_advice_map([(auth_args, preimage)]);
        tx_args.add_output_note_recipient(note_recipient);

        let mut data_store = MonitorDataStore::new(
            block_header.clone(),
            chain.protocol_config().clone(),
            chain.latest_partial_blockchain(),
            rpc_client(&chain).await,
            super::CodeWitnessCache::default(),
        );
        data_store.add_account(wallet.clone());
        data_store.add_foreign_account(ForeignAccount::from_account(committed_counter, witness));

        let authenticator = BasicAuthenticator::new(&[AuthSecretKey::Falcon512Eidos(secret_key)]);
        let executor = TransactionExecutor::new(&data_store).with_authenticator(&authenticator);

        let funded = MonitorConfig::parse_from(["monitor"]).wallet_funding_amount.get();
        let wallet_funding = funding_note(fee_faucet_id, wallet.id(), funded);
        let input_notes =
            InputNotes::new(vec![InputNote::unauthenticated(wallet_funding.into_note())])?;

        let executed_tx = executor
            .execute_transaction(wallet.id(), block_header.block_num(), input_notes, tx_args)
            .await?;

        // Fee payment adds the sponsorship note and the public TX_FEE note.
        assert_eq!(
            executed_tx.output_notes().num_notes(),
            3,
            "expected the increment, fee-sponsorship, and tx-fee notes"
        );

        let mut updated_wallet = wallet.clone();
        updated_wallet.apply_patch(executed_tx.account_patch())?;
        let balance = updated_wallet.vault().get_balance(fee_asset)?.as_u64();
        let sponsorship = max_fee_per_transaction(BASE_FEE);
        assert!(
            balance < funded - sponsorship,
            "the wallet must have paid the sponsorship and its own fee, got {balance}"
        );
        assert!(balance > 0, "the funding must cover far more than one increment");

        let counter_slot = updated_wallet.storage().get_item(&WALLET_COUNTER_SLOT_NAME)?;
        assert_eq!(
            counter_slot.as_elements()[0].as_canonical_u64(),
            1,
            "the wallet's expected-value slot must still be bumped under fees"
        );

        Ok(())
    }

    /// A successful re-sync is not repeated within a failure streak, and a successful increment
    /// re-arms it for the next streak.
    #[test]
    fn resync_runs_once_per_failure_streak() {
        let mut failures = FailureTracker::default();

        for _ in 0..RESYNC_FAILURE_THRESHOLD {
            failures.record_failure();
        }
        assert!(failures.should_resync(), "a re-sync should be attempted at the threshold");

        failures.mark_resynced();
        failures.record_failure();
        assert!(!failures.should_resync(), "a successful re-sync must not repeat");

        failures.reset();
        assert!(!failures.should_resync());
        for _ in 0..RESYNC_FAILURE_THRESHOLD {
            failures.record_failure();
        }
        assert!(failures.should_resync(), "a new failure streak must re-sync again");
    }

    /// A re-sync that *fails* must be retried, since the transient RPC errors that make a re-sync
    /// fail are the same ones that make increments fail. Gating on the attempt rather than on its
    /// success would forfeit re-sync for the whole streak after one blip.
    #[test]
    fn failed_resync_is_retried_on_the_next_failure() {
        let mut failures = FailureTracker::default();

        for _ in 0..RESYNC_FAILURE_THRESHOLD {
            failures.record_failure();
        }
        assert!(failures.should_resync());

        // The re-sync attempt errored, so nothing is marked.
        failures.record_failure();
        assert!(failures.should_resync(), "a failed re-sync must be retried");

        failures.mark_resynced();
        assert!(!failures.should_resync());
    }

    /// The wallet's self-counter component, the increment note script, and the combined increment
    /// transaction script must all assemble, and the tx script must link against the wallet's
    /// `increment` procedure. This guards the hand-authored MASM (which mirrors `miden-standards`
    /// note-emission internals) against silent breakage on dependency bumps.
    #[test]
    fn increment_masm_assembles_and_links() {
        let (wallet, _secret_key) = create_wallet_account().expect("wallet account should build");
        let counter = create_counter_account(wallet.id(), FungibleAsset::mock_issuer(), 0)
            .expect("counter account should build");
        let note_script = create_increment_script().expect("note script should compile");

        let mut rng = EidosRandomCoin::new(Word::from([7u32; 4]));
        let (network_note, _recipient) =
            create_network_note(&wallet, counter.id(), note_script, &mut rng)
                .expect("network note should build");

        create_increment_tx_script(&network_note)
            .expect("combined increment tx script should compile and link the wallet procedure");
    }

    fn details(current: u64, expected: u64) -> CounterTrackingDetails {
        let pending = expected.saturating_sub(current);
        CounterTrackingDetails {
            current_value: Some(current),
            expected_value: Some(expected),
            last_updated: Some(1),
            pending_increments: Some(pending),
        }
    }

    #[test]
    fn healthy_when_pending_under_threshold() {
        // When pending sits at or below the threshold, `update_over_threshold_streak` keeps the
        // streak at zero, so the card stays green regardless of how long we have been polling.
        let status = build_tracking_status(&details(100, 102), None, 0, THRESHOLD);
        assert_eq!(status.status, Status::Healthy);
        assert!(status.error.is_none());
    }

    #[test]
    fn healthy_while_streak_below_confirmation_window() {
        // Pending is over threshold this tick (8 > 5) but the streak hasn't crossed the window yet,
        // so we keep the card green until we've confirmed sustained backlog.
        let streak = PENDING_UNHEALTHY_CONFIRMATION_POLLS - 1;
        let status = build_tracking_status(&details(10, 18), None, streak, THRESHOLD);
        assert_eq!(status.status, Status::Healthy);
    }

    #[test]
    fn unhealthy_when_streak_reaches_window() {
        let status = build_tracking_status(
            &details(10, 20),
            None,
            PENDING_UNHEALTHY_CONFIRMATION_POLLS,
            THRESHOLD,
        );
        assert_eq!(status.status, Status::Unhealthy);
        let err = status.error.expect("error message should be set");
        assert!(err.contains("10"), "should mention pending count, got: {err}");
        assert!(err.contains('5'), "should mention threshold, got: {err}");
    }

    #[test]
    fn rpc_error_wins_over_streak() {
        let status = build_tracking_status(
            &details(10, 20),
            Some("fetch counter value failed".to_string()),
            PENDING_UNHEALTHY_CONFIRMATION_POLLS,
            THRESHOLD,
        );
        assert_eq!(status.status, Status::Unhealthy);
        let err = status.error.expect("error message should be set");
        assert!(err.contains("fetch counter value failed"));
    }

    #[test]
    fn unknown_when_no_observation_yet() {
        let blank = CounterTrackingDetails {
            current_value: None,
            expected_value: None,
            last_updated: None,
            pending_increments: None,
        };
        let status = build_tracking_status(&blank, None, 0, THRESHOLD);
        assert_eq!(status.status, Status::Unknown);
    }

    /// The wallet's first increment creates the account, so there is no expected value until that
    /// transaction commits. The card reports the wait instead of a failure.
    #[test]
    fn waits_while_the_wallet_is_not_on_chain() {
        let details = CounterTrackingDetails {
            current_value: Some(0),
            expected_value: None,
            last_updated: Some(1),
            pending_increments: None,
        };
        let status = build_tracking_status(&details, None, 0, THRESHOLD);
        assert_eq!(status.status, Status::Unknown);
        assert_eq!(status.error.as_deref(), Some(WALLET_DEPLOYMENT_WAIT));
    }

    /// The RPC rejects a details request for an account which is not on chain with the
    /// `AccountNotFound` code, which is `2`. The lookup reports no value instead of failing.
    #[tokio::test]
    async fn an_account_which_is_not_on_chain_has_no_slot_value() -> anyhow::Result<()> {
        let (wallet, _secret_key) = create_wallet_account()?;
        let rejection = tonic::Status::with_details(
            tonic::Code::InvalidArgument,
            "account not found",
            vec![2].into(),
        );
        let mut rpc_client = serve(GetAccountRejection(rejection)).await;

        let value =
            fetch_slot_value(&mut rpc_client, wallet.id(), WALLET_COUNTER_SLOT_NAME.as_str())
                .await?;

        assert_eq!(value, None);
        Ok(())
    }

    /// Any other rejection still fails the lookup.
    #[rstest]
    #[case::pruned_block(tonic::Status::with_details(
        tonic::Code::InvalidArgument,
        "block pruned",
        vec![5].into(),
    ))]
    #[case::internal_error(tonic::Status::internal("database error"))]
    #[tokio::test]
    async fn other_rejections_fail_the_slot_value_lookup(
        #[case] rejection: tonic::Status,
    ) -> anyhow::Result<()> {
        let (wallet, _secret_key) = create_wallet_account()?;
        let mut rpc_client = serve(GetAccountRejection(rejection)).await;

        let value =
            fetch_slot_value(&mut rpc_client, wallet.id(), WALLET_COUNTER_SLOT_NAME.as_str()).await;

        assert!(value.is_err(), "the rejection should fail the lookup, got {value:?}");
        Ok(())
    }
}
