//! One network transaction built for one network account.

use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use miden_node_tracing::{error, info, instrument};
use miden_node_utils::lru_cache::LruCache;
use miden_protocol::Word;
use miden_protocol::account::{AccountCode, AccountId, PartialAccount};
use miden_protocol::block::BlockNumber;
use miden_protocol::note::{Note, NoteScript, Nullifier};
use miden_protocol::transaction::TransactionId;
use miden_standards::tx_script::ExpirationTransactionScript;

use crate::candidate::TransactionCandidate;
use crate::chain_state::ChainState;
use crate::clients::{RemoteTransactionProver, RpcClient};
use crate::db::NtxDbReader;
use crate::execute::{NtxError, NtxExecutionResult};
use crate::selection::{
    Selection,
    attribute_failed_notes,
    log_deferred_notes,
    log_oversized_notes,
    select_candidate,
    sponsorship_failures,
};
use crate::{NoteError, execute};

// NETWORK TRANSACTION CONTEXT
// ================================================================================================

/// gRPC clients used by a build to interact with the node's services.
#[derive(Clone)]
pub struct GrpcClients {
    /// Client for interacting with the RPC service in order to load account state.
    pub rpc: RpcClient,
    /// Client for remote transaction proving.
    pub prover: RemoteTransactionProver,
}

/// Configuration knobs for one network transaction.
#[derive(Debug, Clone, Copy)]
pub struct NetworkTransactionConfig {
    /// Maximum number of notes per transaction. Sponsorship notes count against this budget.
    pub max_notes_per_tx: NonZeroUsize,
    /// Maximum number of note execution attempts before dropping a note.
    pub max_note_attempts: usize,
    /// Maximum number of VM execution cycles for network transactions.
    pub max_cycles: u32,
    /// Initial sleep applied between per-request retries on transient infrastructure failures
    /// (prover unreachable, RPC transport error, RPC gRPC hiccup). Doubles each retry up to
    /// [`Self::request_backoff_max`].
    pub request_backoff_initial: Duration,
    /// Upper bound on the per-request retry backoff sleep.
    pub request_backoff_max: Duration,
}

/// Resources every build shares.
#[derive(Clone)]
pub struct NetworkTransactionContext {
    /// gRPC clients used by the build.
    pub clients: GrpcClients,
    /// Read-only database handle. A build performs no writes.
    pub db: NtxDbReader,
    /// Shared LRU cache for note scripts retrieved over RPC.
    pub script_cache: LruCache<Word, NoteScript>,
    /// Shared LRU cache of account code retrieved over RPC, keyed by account ID.
    pub code_cache: LruCache<AccountId, AccountCode>,
    /// Expiration script attached to every network transaction, which bounds how long a submitted
    /// transaction stays valid.
    pub expiration_script: ExpirationTransactionScript,
    /// Configuration knobs for one network transaction.
    pub config: NetworkTransactionConfig,
}

#[cfg(test)]
impl NetworkTransactionContext {
    /// Creates a minimal [`NetworkTransactionContext`] for tests.
    pub fn test(db: &NtxDbReader) -> Self {
        use url::Url;

        let url = Url::parse("http://127.0.0.1:1").unwrap();
        let block_header = crate::test_utils::mock_block_header(0_u32.into());
        let trusted_validator_signing_keys = block_header.validator_config().keys().to_vec();

        Self {
            clients: GrpcClients {
                rpc: RpcClient::new(
                    url.clone(),
                    Word::default(),
                    trusted_validator_signing_keys,
                    Duration::from_secs(10),
                    Duration::from_millis(1),
                    Duration::from_millis(10),
                    miden_node_utils::grpc::DEFAULT_MAX_DECODING_MESSAGE_SIZE,
                )
                .expect("rpc client should be constructed"),
                prover: RemoteTransactionProver::new(
                    url,
                    Duration::from_secs(10),
                    miden_node_utils::grpc::DEFAULT_MAX_DECODING_MESSAGE_SIZE,
                )
                .expect("prover client should be constructed"),
            },
            db: db.clone(),
            script_cache: LruCache::new(NonZeroUsize::new(1).unwrap()),
            code_cache: LruCache::new(NonZeroUsize::new(1).unwrap()),
            expiration_script: ExpirationTransactionScript::new(
                std::num::NonZeroU16::new(30).expect("literal is non-zero"),
            ),
            config: NetworkTransactionConfig {
                max_notes_per_tx: NonZeroUsize::new(20).expect("literal is non-zero"),
                max_note_attempts: 30,
                max_cycles: 1 << 18,
                request_backoff_initial: Duration::from_millis(1),
                request_backoff_max: Duration::from_millis(10),
            },
        }
    }
}

// NETWORK TRANSACTION OUTCOME
// ================================================================================================

/// Note bookkeeping a build produced. The scheduler persists all of it, whatever the
/// [`NetworkTransactionResult`].
#[derive(Default)]
pub struct NoteUpdates {
    /// Notes whose attempt counter must be incremented, keyed by the nullifier the failure is
    /// recorded under.
    pub failed: Vec<(Nullifier, NoteError)>,
    /// Failed `FEE_SPONSORSHIP` notes, keyed by the nullifier of each sponsorship. Only the latest
    /// error is recorded for them. Their attempts are charged through [`Self::failed`].
    pub failed_sponsorships: Vec<(Nullifier, NoteError)>,
    /// Notes that can never be consumed and must be marked permanently unconsumable.
    pub discarded: Vec<Nullifier>,
    /// Corrected eligibility blocks for notes whose stored block is earlier than the exact rule
    /// allows. Persisting these is what stops the account being selected again for a note it cannot
    /// consume. See [`crate::db::eligibility`].
    pub eligibility: Vec<(Nullifier, BlockNumber)>,
    /// Note scripts fetched over RPC that should be persisted to the local cache.
    pub scripts: Vec<(Word, NoteScript)>,
}

/// How a build ended.
pub enum NetworkTransactionResult {
    /// A transaction was proven and submitted. The account is now in flight and is not retried
    /// until the transaction commits or expires.
    Submitted { tx_id: TransactionId },
    /// Selection produced no candidate. Any note whose stored eligibility was wrong is corrected
    /// through [`NoteUpdates::eligibility`], so the account is not selected again for it.
    NoWork,
    /// The candidate failed for a reason attributed to its notes, which are named in
    /// [`NoteUpdates::failed`].
    Failed,
    /// The build could not be attributed to any note: the account or its notes could not be read,
    /// or the node rejected the transaction because the account changed after its reference block.
    /// No note is penalized, because the failure is not the notes' fault.
    Aborted(anyhow::Error),
}

/// What a build did, and what the scheduler must persist as a result.
pub struct NetworkTransactionOutcome {
    /// The account the build ran against.
    pub account_id: AccountId,
    /// Reference block of the build. Note bookkeeping is recorded against it.
    pub block_num: BlockNumber,
    /// Note bookkeeping to persist, populated on every path.
    pub notes: NoteUpdates,
    /// How the build ended.
    pub result: NetworkTransactionResult,
}

// NETWORK TRANSACTION BUILD
// ================================================================================================

impl NetworkTransactionContext {
    /// Builds, proves and submits one network transaction for `account_id`.
    #[instrument(
        name = "build",
        fields(
            account.id = account_id,
            reference_block.number = chain.chain_tip_header.block_num(),
        ),
    )]
    pub async fn build(
        self,
        account_id: AccountId,
        chain: ChainState,
    ) -> NetworkTransactionOutcome {
        let block_num = chain.chain_tip_header.block_num();
        match self.try_build(account_id, chain).await {
            Ok(outcome) => outcome,
            Err(err) => NetworkTransactionOutcome {
                account_id,
                block_num,
                notes: NoteUpdates::default(),
                result: NetworkTransactionResult::Aborted(err),
            },
        }
    }

    /// The build body. Errors here are infrastructure failures that cannot be charged to a note.
    async fn try_build(
        &self,
        account_id: AccountId,
        chain: ChainState,
    ) -> anyhow::Result<NetworkTransactionOutcome> {
        let block_num = chain.chain_tip_header.block_num();

        let Some(account) = self
            .db
            .get_account(account_id)
            .await
            .context("failed to load committed account")?
        else {
            return Ok(NetworkTransactionOutcome {
                account_id,
                block_num,
                notes: NoteUpdates::default(),
                result: NetworkTransactionResult::NoWork,
            });
        };
        let Selection { candidate, rejected, stale_eligibility } = select_candidate(
            &self.db,
            &account,
            chain,
            self.config.max_notes_per_tx,
            self.config.max_note_attempts,
        )
        .await?;

        let mut notes = NoteUpdates {
            failed: rejected,
            eligibility: stale_eligibility,
            ..NoteUpdates::default()
        };

        let Some(candidate) = candidate else {
            return Ok(NetworkTransactionOutcome {
                account_id,
                block_num,
                notes,
                result: NetworkTransactionResult::NoWork,
            });
        };

        // A failed load is an infrastructure failure, so it aborts the attempt instead of being
        // charged to the selected notes. The selection bookkeeping is still persisted.
        let context = self.ntx_context();
        let account =
            match context.load_account(account_id, &candidate.chain_state.chain_tip_header).await {
                Ok(account) => account,
                Err(err) => {
                    let err = anyhow::Error::new(err)
                        .context("failed to load the network account from the RPC service");
                    return Ok(NetworkTransactionOutcome {
                        account_id,
                        block_num,
                        notes,
                        result: NetworkTransactionResult::Aborted(err),
                    });
                },
            };

        let result = self.execute_candidate(context, account, candidate, &mut notes).await;

        Ok(NetworkTransactionOutcome { account_id, block_num, notes, result })
    }

    /// Creates the execution context shared by the account load and the execution of one attempt.
    pub(crate) fn ntx_context(&self) -> execute::NtxContext {
        execute::NtxContext::new(
            self.clients.prover.clone(),
            self.clients.rpc.clone(),
            self.script_cache.clone(),
            self.code_cache.clone(),
            self.db.clone(),
            self.config.max_cycles,
            self.expiration_script,
            self.config.request_backoff_initial,
            self.config.request_backoff_max,
        )
    }

    /// Executes, proves and submits `candidate` against `account`, recording the note bookkeeping
    /// into `notes`.
    async fn execute_candidate(
        &self,
        context: execute::NtxContext,
        account: PartialAccount,
        candidate: TransactionCandidate,
        notes: &mut NoteUpdates,
    ) -> NetworkTransactionResult {
        let account_id = account.id();
        let sponsor_to_feature = candidate.sponsor_to_feature_nullifier();
        let note_ids: Vec<_> = candidate
            .notes
            .iter()
            .flat_map(|sponsored| {
                std::iter::once(sponsored.feature.as_note().id())
                    .chain(sponsored.sponsorships.iter().map(Note::id))
            })
            .collect();
        let feature_nullifiers: Vec<_> = candidate
            .notes
            .iter()
            .map(|sponsored| sponsored.feature.as_note().nullifier())
            .collect();

        info!(
            "executing network transaction",
            account.id = account_id,
            note.ids = note_ids.as_slice(),
            note.count = note_ids.len()
        );

        match context.execute_transaction(account, candidate).await {
            Ok(NtxExecutionResult {
                tx_id,
                failed_notes,
                deferred_notes,
                oversized_notes,
                dropped_sponsorships,
                fetched_scripts,
            }) => {
                info!(
                    "network transaction executed",
                    account.id = account_id,
                    transaction.id = tx_id,
                    note.failed.count = failed_notes.len(),
                    note.deferred.count = deferred_notes.len(),
                    note.oversized.count = oversized_notes.len()
                );
                notes.scripts = fetched_scripts;

                log_deferred_notes(deferred_notes);

                let (oversized_sponsorships, oversized_features): (Vec<_>, Vec<_>) =
                    oversized_notes
                        .into_iter()
                        .partition(|f| sponsor_to_feature.contains_key(&f.note().id()));

                let mut to_penalize = failed_notes;
                to_penalize.extend(oversized_sponsorships);
                // A dropped sponsorship records its own error, but its feature note is not charged.
                notes.failed_sponsorships = sponsorship_failures(
                    to_penalize.iter().chain(&dropped_sponsorships),
                    &sponsor_to_feature,
                );
                notes.failed.extend(attribute_failed_notes(to_penalize, &sponsor_to_feature));
                notes.discarded = log_oversized_notes(oversized_features);

                NetworkTransactionResult::Submitted { tx_id }
            },
            // The node holds a newer account state than the reference block, for example a
            // transaction still pending from before a restart. The notes are not at fault.
            Err(err @ NtxError::AccountCommitmentMismatch(_)) => {
                NetworkTransactionResult::Aborted(anyhow::Error::new(err))
            },
            Err(err) => {
                error!(
                    &err,
                    "network transaction failed",
                    account.id = account_id,
                    note.ids = note_ids.as_slice()
                );

                // Each failed sponsorship records its own error. A whole-transaction error has no
                // single cause, so only the feature notes record it.
                let failed = match err {
                    NtxError::AllNotesFailed(per_note) => {
                        notes.failed_sponsorships =
                            sponsorship_failures(&per_note, &sponsor_to_feature);
                        attribute_failed_notes(per_note, &sponsor_to_feature)
                    },
                    other => {
                        let error: NoteError = Arc::new(other);
                        feature_nullifiers
                            .into_iter()
                            .map(|nullifier| {
                                info!(
                                    error.as_ref(),
                                    "note failed: transaction execution error",
                                    note.nullifier = nullifier
                                );
                                (nullifier, error.clone())
                            })
                            .collect()
                    },
                };
                notes.failed.extend(failed);

                NetworkTransactionResult::Failed
            },
        }
    }
}
