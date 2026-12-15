use std::sync::Arc;
use std::sync::atomic::AtomicU64;

use miden_node_db::DatabaseError;
use miden_node_proto::domain::encryption::TransactionEncryptionKeyInfo;
use miden_protocol::Word;
use miden_protocol::account::AccountId;
use miden_protocol::block::BlockNumber;
use miden_protocol::crypto::dsa::ecdsa_k256_keccak::{PublicKey, Signature};
use miden_protocol::crypto::utils::Serializable;
use miden_protocol::note::NoteId;
use miden_protocol::transaction::TransactionId;
use tokio::sync::{Mutex, OwnedMutexGuard, Semaphore, watch};

use crate::db::ValidatorDbWriter;
use crate::metrics::InitialMetrics;
use crate::{
    PrivateRecordChainId,
    PrivateRecordSealer,
    TransactionInputDecrypter,
    ValidatorSigner,
};

#[cfg(test)]
mod tests;

mod batch_notes;
mod block_subscription;
mod block_validation;
mod get_transaction_encryption_key;
mod index;
mod recovery;
mod sign_block;
mod status;
mod submit_proven_transaction;

// VALIDATOR ERROR
// ================================================================================================

#[derive(thiserror::Error, Debug)]
pub enum ValidatorError {
    #[error("Validator clock is before the Unix epoch")]
    ClockBeforeUnixEpoch(#[source] std::time::SystemTimeError),
    #[error("block timestamp {timestamp} is too far in the future (maximum {latest_timestamp})")]
    BlockTimestampTooFarInFuture { timestamp: u32, latest_timestamp: u64 },
    #[error("block contains unvalidated transactions {0:?}")]
    UnvalidatedTransactions(Vec<TransactionId>),
    #[error(
        "transaction {transaction_id} expired at block {expiration_block_num}, before proposed block {proposed_block_num}"
    )]
    ExpiredTransaction {
        transaction_id: TransactionId,
        expiration_block_num: BlockNumber,
        proposed_block_num: BlockNumber,
    },
    #[error("transaction {transaction_id} references unknown or replaced block {ref_block_num}")]
    InvalidTransactionReferenceBlock {
        transaction_id: TransactionId,
        ref_block_num: BlockNumber,
    },
    #[error("transaction {transaction_id} account id mismatch: expected {expected}, got {actual}")]
    TransactionAccountIdMismatch {
        transaction_id: TransactionId,
        expected: AccountId,
        actual: AccountId,
    },
    #[error("batch promoted unauthenticated input note {note_id} that does not exist on chain")]
    UnknownPromotedInputNote { note_id: NoteId },
    #[error(
        "batch promoted unauthenticated input note {note_id} created at block {created_at}, after batch reference block {batch_ref_block_num}"
    )]
    PromotedInputNoteCreatedAfterReferenceBlock {
        note_id: NoteId,
        created_at: BlockNumber,
        batch_ref_block_num: BlockNumber,
    },
    #[error("failed to sign block: {0}")]
    BlockSigningFailed(String),
    #[error("validator database read failed")]
    DatabaseError(#[source] DatabaseError),
    #[error("block number mismatch: expected {expected}, got {actual}")]
    BlockNumberMismatch {
        expected: BlockNumber,
        actual: BlockNumber,
    },
    #[error("previous block commitment does not match chain tip")]
    PrevBlockCommitmentMismatch,
    #[error("validator quorum change has not been registered")]
    UnregisteredValidatorQuorum,
    #[error("changing the validator key set is unsupported")]
    ValidatorKeySetChange,
    #[error("genesis block cannot be replaced")]
    CannotReplaceGenesis,
    #[error(
        "validator signing key {actual:?} is not a member of the validator set authorized to sign this block"
    )]
    ValidatorKeyNotInSet { actual: PublicKey },
    #[error("no chain tip exists")]
    NoChainTip,
    #[error("no genesis block header exists")]
    NoGenesisHeader,
    #[error("failed to attest the transaction encryption key: {0}")]
    EncryptionKeyAttestationFailed(String),
}

/// Maps a `Result`'s error into a `tonic::Status` carrying `context` and the error's full source
/// chain, collapsing the `map_err(|err| Status::<code>(err.as_report_context(...)))` boilerplate
/// every handler repeats.
trait StatusResultExt<T> {
    /// Maps the error to [`tonic::Status::internal`].
    fn or_internal(self, context: &'static str) -> tonic::Result<T>;
    /// Maps the error to [`tonic::Status::invalid_argument`].
    fn or_invalid_argument(self, context: &'static str) -> tonic::Result<T>;
}

impl<T, E: miden_node_tracing::ErrorReport> StatusResultExt<T> for Result<T, E> {
    fn or_internal(self, context: &'static str) -> tonic::Result<T> {
        self.map_err(|err| tonic::Status::internal(err.as_report_context(context)))
    }

    fn or_invalid_argument(self, context: &'static str) -> tonic::Result<T> {
        self.map_err(|err| tonic::Status::invalid_argument(err.as_report_context(context)))
    }
}

// VALIDATOR SERVICE
// ================================================================================

#[derive(Clone, Copy)]
enum SigningPause {
    Backup,
    Recovery,
}

impl SigningPause {
    fn error(self) -> tonic::Status {
        match self {
            Self::Backup => {
                tonic::Status::resource_exhausted("validator is busy streaming a backup")
            },
            Self::Recovery => tonic::Status::unavailable("validator is recovering"),
        }
    }
}

/// Clears the published pause before releasing the signing lock, including on cancellation.
struct SigningPauseGuard {
    pause: watch::Sender<Option<SigningPause>>,
    _lock: OwnedMutexGuard<()>,
}

impl Drop for SigningPauseGuard {
    fn drop(&mut self) {
        self.pause.send_replace(None);
    }
}

/// The underlying implementation of the gRPC validator server.
///
/// Implements the gRPC API for the validator.
pub(crate) struct ValidatorService {
    recovery: Option<recovery::Recovery>,
    signer: ValidatorSigner,
    /// Database handle for persisting signed blocks and validated transactions.
    db: ValidatorDbWriter,
    /// In-memory incremental indexes updated after transaction and block commits.
    index: Arc<index::ValidatorIndex>,
    /// Decrypter for transaction inputs sealed against the shared encryption key.
    decrypter: Arc<dyn TransactionInputDecrypter>,
    /// Commitment of the genesis block, loaded once at construction.
    genesis_commitment: Word,
    /// Public Golden key used to seal private records.
    private_record_sealer: PrivateRecordSealer,
    /// Genesis commitment bound into every private record context.
    private_record_chain_id: PrivateRecordChainId,
    /// Public metadata of the shared encryption key, fetched once at construction.
    encryption_key_info: TransactionEncryptionKeyInfo,
    /// Signature by this validator's own signing key over the encryption key attestation
    /// commitment, computed once at construction.
    encryption_key_attestation: Signature,
    /// Serializes block signing, catch-up, backup streams, and admin quorum updates.
    signing_lock: Arc<Mutex<()>>,
    /// Serializes transaction metadata persistence and in-memory publication so commit order
    /// matches cache order across concurrent submissions for the same transaction ID.
    tx_commit_lock: Arc<Mutex<()>>,
    /// Test-only signal notified once the detached block commit task owns `signing_guard`.
    #[cfg(test)]
    block_commit_started: Arc<tokio::sync::Notify>,
    /// Test-only signal notified just before a submission awaits `tx_commit_lock`.
    #[cfg(test)]
    tx_commit_waiting: Arc<tokio::sync::Notify>,
    /// Test-only signal notified once the detached transaction commit task owns `tx_commit_lock`
    /// and has invalidated any stale cached metadata for the transaction.
    #[cfg(test)]
    tx_commit_started: Arc<tokio::sync::Notify>,
    /// Test-only signal notified after `insert_validated_transaction` commits in SQLite and before
    /// the detached task publishes the updated variants into `index`.
    #[cfg(test)]
    tx_commit_db_committed: Arc<tokio::sync::Notify>,
    /// Test-only gate held to pause cache publication after SQLite commit.
    #[cfg(test)]
    tx_commit_publish_lock: Arc<Mutex<()>>,
    /// Lets signing requests fail promptly when a backup or catch-up holds the lock.
    signing_pause: watch::Sender<Option<SigningPause>>,
    /// Bounds concurrently executing transaction validations. Proof verification and re-execution
    /// each pin a CPU on the blocking pool, and unbounded concurrency saturates every core,
    /// starving the async runtime — and with it `sign_block` — of CPU time. A delayed block
    /// signature stalls the whole chain. A delayed validation only slows transaction admission: the
    /// RPC submits every transaction to every validator before it may enter the mempool, so blocks
    /// are proposed exclusively from already-validated transactions and signing never waits on
    /// validation. Validation is therefore capped below the core count to keep signing headroom.
    tx_validation_semaphore: Semaphore,
    /// In-memory count of validated transactions, incremented after each new insert.
    validated_transactions_count: Arc<AtomicU64>,
}

impl ValidatorService {
    fn pause_signing(&self, reason: SigningPause, lock: OwnedMutexGuard<()>) -> SigningPauseGuard {
        self.signing_pause.send_replace(Some(reason));
        SigningPauseGuard {
            pause: self.signing_pause.clone(),
            _lock: lock,
        }
    }

    /// Reads the committed height of the bootstrapped validator database.
    async fn committed_height(&self) -> tonic::Result<u32> {
        self.db
            .load_chain_tip_height()
            .await
            .or_internal("Failed to load chain tip")?
            .ok_or_else(|| tonic::Status::internal("Chain tip not found in database"))
    }

    pub(crate) async fn new(
        signer: ValidatorSigner,
        db: ValidatorDbWriter,
        decrypter: Arc<dyn TransactionInputDecrypter>,
        private_record_sealer: PrivateRecordSealer,
        signing_lock: Arc<Mutex<()>>,
        initial_metrics: InitialMetrics,
    ) -> Result<Self, ValidatorError> {
        // The chain tip's header commits to the validator set authorized to sign the next block, so
        // the signing key must be a member of that set for this validator to be useful. Reject a
        // misconfigured key here.
        let chain_tip = db
            .load_chain_tip()
            .await
            .map_err(ValidatorError::DatabaseError)?
            .ok_or(ValidatorError::NoChainTip)?;
        let signing_key = signer.public_key();
        if !chain_tip.validator_config().keys().contains(&signing_key) {
            return Err(ValidatorError::ValidatorKeyNotInSet { actual: signing_key });
        }

        // Both keys are fixed for the process lifetime, so the attestation is computed once. This
        // also keeps KMS-backed signers to a single signing call.
        let genesis_commitment = db
            .load_block_header(BlockNumber::GENESIS)
            .await
            .map_err(ValidatorError::DatabaseError)?
            .ok_or(ValidatorError::NoGenesisHeader)?
            .commitment();
        let private_record_chain_id = PrivateRecordChainId::new(
            genesis_commitment
                .to_bytes()
                .try_into()
                .expect("a Miden block commitment is always 32 bytes"),
        );
        let encryption_key_info = decrypter
            .encryption_key()
            .await
            .map_err(|err| ValidatorError::EncryptionKeyAttestationFailed(err.to_string()))?;
        let encryption_key_attestation = signer
            .sign_commitment(encryption_key_info.attestation_commitment(genesis_commitment))
            .await
            .map_err(|err| ValidatorError::EncryptionKeyAttestationFailed(err.to_string()))?;
        let index = Arc::new(
            index::ValidatorIndex::load(&db)
                .await
                .map_err(ValidatorError::DatabaseError)?
                .ok_or(ValidatorError::NoChainTip)?,
        );
        Ok(Self {
            recovery: None,
            signer,
            decrypter,
            genesis_commitment,
            private_record_sealer,
            private_record_chain_id,
            encryption_key_info,
            encryption_key_attestation,
            signing_pause: watch::channel(None).0,
            db,
            index,
            signing_lock,
            tx_commit_lock: Arc::new(Mutex::new(())),
            #[cfg(test)]
            block_commit_started: Arc::new(tokio::sync::Notify::new()),
            #[cfg(test)]
            tx_commit_waiting: Arc::new(tokio::sync::Notify::new()),
            #[cfg(test)]
            tx_commit_started: Arc::new(tokio::sync::Notify::new()),
            #[cfg(test)]
            tx_commit_db_committed: Arc::new(tokio::sync::Notify::new()),
            #[cfg(test)]
            tx_commit_publish_lock: Arc::new(Mutex::new(())),
            tx_validation_semaphore: Semaphore::new(max_tx_concurrency()),
            validated_transactions_count: Arc::new(AtomicU64::new(
                initial_metrics.validated_transactions,
            )),
        })
    }
}

/// Number of transaction validations allowed to execute concurrently: the core count minus headroom
/// reserved for the async runtime and the block-signing path, at least one.
fn max_tx_concurrency() -> usize {
    std::thread::available_parallelism().map_or(1, |n| n.get().saturating_sub(2).max(1))
}
