use std::num::NonZeroUsize;
use std::sync::Arc;

use anyhow::Context as AnyhowContext;
use miden_node_block_producer::{BlockProducerApi, MempoolSubmissionError};
use miden_node_code_registry::CodeRegistryError;
use miden_node_proto::clients::NtxBuilderClient;
use miden_node_proto::domain::block::{InvalidBlockRange, InvalidSyncRange, SyncRange};
use miden_node_proto::domain::encryption::{TransactionEncryptionKeyError, validate_key_id};
use miden_node_proto::errors::{ConversionError, IntoV1Status, IntoV2Status};
use miden_node_proto::generated::miden::node::v1::MempoolStats as ProtoMempoolStats;
use miden_node_proto::generated::{self as proto};
use miden_node_proto::{DecodeMessage, DecodeMessageExt, Verify};
use miden_node_store::read::ReadTransaction;
use miden_node_store::state::State;
use miden_node_store::{DatabaseError, NoteSyncError};
use miden_node_tracing::instrument;
use miden_node_utils::limiter::QueryParamLimiter;
use miden_node_utils::lru_cache::LruCache;
use miden_protocol::Word;
use miden_protocol::account::AccountId;
use miden_protocol::block::{BlockHeader, BlockNumber, ValidatorConfig};
use miden_protocol::crypto::merkle::MerkleError;
use miden_protocol::crypto::merkle::mmr::MmrError;
use miden_protocol::errors::AssetError;
use miden_protocol::protocol_config::ProtocolConfig;
use tokio::sync::Semaphore;
use tonic::metadata::MetadataMap;
use tonic::{Request, Status};

use self::error_codes::SyncErrorCode;
pub(crate) use self::error_codes::log_internal_error;
use crate::SyncAccountConfig;
pub(crate) use crate::server::api::get_transaction_encryption_key::cache::EncryptionKeyCache;
use crate::server::{AccountAdmission, NetworkTxAuth, RpcBackend, ValidatorClients};

// VALIDATOR FAN-OUT
// ================================================================================================

async fn process_submission(
    validators: &ValidatorClients,
    cache: &EncryptionKeyCache,
    request: proto::submission::ProvenTransactionSubmission,
) -> tonic::Result<proto::miden::validator::v1::StoreValidatedPrivateRecordRequest> {
    let key_id = request.sealed_transaction_inputs.as_ref().map(|inputs| inputs.key_id.clone());
    validators.processor.process(request).await.inspect_err(|err| {
        if err.code() == tonic::Code::FailedPrecondition
            && let Some(key_id) = key_id
        {
            cache.invalidate(&key_id);
        }
    })
}

pub(crate) async fn submit_tx_to_validators(
    state: &State,
    validators: &ValidatorClients,
    request: &proto::submission::ProvenTransactionSubmission,
    cache: &EncryptionKeyCache,
) -> Result<ValidatorConfig, SubmissionError> {
    let record = process_submission(validators, cache, request.clone())
        .await
        .map_err(SubmissionError::Validator)?;
    store_records(state, validators, &[record]).await
}

pub(crate) async fn submit_batch_to_validators(
    state: &State,
    validators: &ValidatorClients,
    proposed_batch: &miden_protocol::batch::ProposedBatch,
    sealed_transaction_inputs: &[proto::submission::SealedTransactionInputs],
    cache: &EncryptionKeyCache,
) -> Result<ValidatorConfig, SubmissionError> {
    if proposed_batch.transactions().len() != sealed_transaction_inputs.len() {
        return Err(SubmissionError::Validator(Status::invalid_argument(
            "transaction inputs do not match the batch's transactions",
        )));
    }
    // Even a processor with a single replay slot must be able to accept the entire batch.
    let mut records = Vec::with_capacity(sealed_transaction_inputs.len());
    for (tx, inputs) in proposed_batch.transactions().iter().zip(sealed_transaction_inputs) {
        let request = proto::submission::ProvenTransactionSubmission {
            transaction: Some(tx.as_ref().into()),
            sealed_transaction_inputs: Some(inputs.clone()),
        };
        records.push(
            process_submission(validators, cache, request)
                .await
                .map_err(SubmissionError::Validator)?,
        );
    }
    store_records(state, validators, &records).await
}

async fn store_records(
    state: &State,
    validators: &ValidatorClients,
    records: &[proto::miden::validator::v1::StoreValidatedPrivateRecordRequest],
) -> Result<ValidatorConfig, SubmissionError> {
    use miden_node_block_producer::RecordSubmissionError;
    miden_node_block_producer::store_replayed_records(
        state,
        validators.as_slice(),
        records,
        validators.transaction_request_timeout(),
    )
    .await
    .map_err(|error| match error {
        RecordSubmissionError::Expired { expired_at, limit } => {
            MempoolSubmissionError::Expired { expired_at, limit }.into()
        },
        RecordSubmissionError::MissingTransaction => SubmissionError::Invalid {
            field: "transaction",
            message: error.to_string(),
        },
        RecordSubmissionError::MissingExpiration => SubmissionError::Invalid {
            field: "expiration_block_num",
            message: error.to_string(),
        },
        RecordSubmissionError::Validator(error) => SubmissionError::Validator(error),
    })
}

// ================================================================================================
// API METHODS
// ================================================================================================

#[cfg(test)]
mod validator_tests;

mod error_codes;
mod get_account;
#[cfg(test)]
pub(crate) use get_account::read_account;
mod get_account_infos;
mod get_account_storage_witnesses;
mod get_account_vault_witnesses;
mod get_account_witnesses;
mod get_block_by_number;
mod get_block_header_by_number;
mod get_code_witnesses;
mod get_limits;
mod get_network_note_status;
mod get_note_script_by_root;
mod get_notes_by_id;
mod get_transaction_encryption_key;
mod get_transaction_logs;
mod get_transactions_by_id;
mod is_account_allowed;
mod is_invitation_code_valid;
mod register_account;
mod shared_v2;
mod status;
mod stream_settings;
mod submit_auth_tx;
mod submit_auth_tx_batch;
mod submit_proven_tx;
mod submit_proven_tx_batch;
mod subscription;
mod sync_account;
mod sync_account_storage_maps;
mod sync_account_storage_maps_v2;
mod sync_account_vault;
mod sync_account_vault_v2;
mod sync_chain_mmr;
mod sync_code_registry;
mod sync_notes;
mod sync_notes_v2;
mod sync_nullifiers;
mod sync_nullifiers_v2;
mod sync_stream;
mod sync_transactions;
mod sync_transactions_v2;
mod transaction_stream;
pub(super) mod v2_error;

// ================================================================================================

/// Maximum number of values sampled from a repeated RPC argument for tracing.
const TRACE_SAMPLE_SIZE: usize = 10;

fn trace_sample<T>(values: &[T]) -> &[T] {
    &values[..values.len().min(TRACE_SAMPLE_SIZE)]
}

const NETWORK_TX_AUTH_HEADER_NAME: &str = "x-miden-network-tx-auth";

// RPC SERVICE
// ================================================================================================

pub struct RpcService {
    limits: get_limits::RpcLimits,
    sync_account: SyncAccountConfig,
    state: Arc<State>,
    backend: RpcBackend,
    ntx_builder: Option<NtxBuilderClient>,
    network_tx_auth: Option<NetworkTxAuth>,
    genesis_commitment: Option<Word>,
    block_header_cache: LruCache<BlockNumber, BlockHeader>,
    encryption_key_cache: get_transaction_encryption_key::cache::EncryptionKeyCache,
    upstream_status: status::UpstreamStatusCache,
    transaction_log_requests: Semaphore,
}

impl RpcService {
    pub(crate) fn new(
        state: Arc<State>,
        backend: RpcBackend,
        ntx_builder: Option<NtxBuilderClient>,
        commitment_cache_capacity: NonZeroUsize,
        network_tx_auth: Option<NetworkTxAuth>,
        sync_account: SyncAccountConfig,
    ) -> Self {
        Self {
            transaction_log_requests: Semaphore::new(get_transaction_logs::MAX_ACTIVE_REQUESTS),
            limits: get_limits::RpcLimits::new(sync_account.limit),
            sync_account,
            state,
            backend,
            ntx_builder,
            network_tx_auth,
            genesis_commitment: None,
            block_header_cache: LruCache::new(commitment_cache_capacity),
            encryption_key_cache: EncryptionKeyCache::default(),
            upstream_status: status::UpstreamStatusCache::default(),
        }
    }

    pub(super) fn configure_encryption_key_cache(
        &mut self,
        interval: std::time::Duration,
        timeout: std::time::Duration,
    ) {
        self.encryption_key_cache =
            get_transaction_encryption_key::cache::EncryptionKeyCache::new(interval, timeout);
    }

    /// Sets the genesis commitment, returning an error if it is already set.
    ///
    /// Required since the genesis header is fetched through the store state after `RpcService`
    /// construction.
    pub fn set_genesis_commitment(&mut self, commitment: Word) -> anyhow::Result<()> {
        if self.genesis_commitment.is_some() {
            return Err(anyhow::anyhow!("genesis commitment already set"));
        }
        self.genesis_commitment = Some(commitment);
        Ok(())
    }

    /// Reads the genesis block header from the local store.
    pub async fn get_genesis_header(&self) -> anyhow::Result<BlockHeader> {
        self.state
            .read(|view| view.select_block_header(BlockNumber::GENESIS))
            .await
            .context("failed to read genesis block header")?
            .context("genesis block header is missing")
    }

    /// Returns the given block's onchain header.
    ///
    /// This is retrieved from the local LRU cache, or otherwise from the store on cache miss.
    #[instrument(
        name = "get_block_header",
        fields(
            block.number = block,
        ),
    )]
    async fn get_block_header(&self, block: BlockNumber) -> Result<BlockHeader, HeaderReadError> {
        if let Some(header) = self.block_header_cache.get(&block) {
            return Ok(header);
        }

        let header = self
            .state
            .read(move |view| view.select_block_header(block))
            .await
            .map_err(|err| HeaderReadError::Database(Arc::new(err)))?
            .ok_or(HeaderReadError::Unknown(block))?;

        self.block_header_cache.put(block, header.clone());

        Ok(header)
    }

    /// Returns the reference block header, or an error if its commitment is not on chain.
    async fn verify_reference_commitment(
        &self,
        block: BlockNumber,
        commitment: Word,
    ) -> Result<BlockHeader, SubmissionError> {
        let header = self.get_block_header(block).await?;
        let onchain = header.commitment();

        if onchain != commitment {
            return Err(SubmissionError::ReferenceMismatch { block, commitment, onchain });
        }

        Ok(header)
    }

    /// Errors if any of `candidate_ids` is classified as a network account by the store. Callers
    /// should pre-filter to post-deployment, public-account ids; `Ok(())` on empty.
    async fn reject_if_any_network_accounts(
        &self,
        candidate_ids: impl IntoIterator<Item = AccountId>,
    ) -> Result<(), SubmissionError> {
        let account_ids: Vec<AccountId> = candidate_ids.into_iter().collect();
        if account_ids.is_empty() {
            return Ok(());
        }

        let network_accounts =
            self.state.read(move |view| view.filter_network_accounts(&account_ids)).await?;

        if !network_accounts.is_empty() {
            return Err(SubmissionError::NetworkAccount);
        }

        Ok(())
    }

    fn is_authorized_network_tx(&self, metadata: &MetadataMap) -> bool {
        let Some(auth) = &self.network_tx_auth else {
            return false;
        };

        metadata.get(NETWORK_TX_AUTH_HEADER_NAME).is_some_and(|value| value == auth.0)
    }
}

// INTERNAL SEQUENCER SERVICE
// ================================================================================================

#[derive(Clone)]
pub(crate) struct SequencerInternalService {
    pub(crate) state: Arc<State>,
    pub(crate) block_producer: BlockProducerApi,
    pub(crate) account_admission: AccountAdmission,
}

impl SequencerInternalService {
    /// The trusted replica checked quorum for this exact validator set and threshold.
    fn check_admission_config(&self, commitment: &[u8]) -> Result<(), SubmissionError> {
        if self.state.validator_config().to_commitment().as_bytes() != commitment {
            return Err(SubmissionError::Validator(Status::unavailable(
                "Replica admission used a different validator configuration",
            )));
        }
        Ok(())
    }
}

// HELPERS
// ================================================================================================

/// Failures when reading state, opening witnesses or streaming history.
#[derive(Debug, thiserror::Error)]
pub enum SyncError {
    #[error("missing or invalid field {0}")]
    InvalidRequest(&'static str),
    #[error("missing target block")]
    MissingTarget,
    #[error(transparent)]
    InvalidRange(#[from] InvalidSyncRange),
    #[error("expected 16-bit nullifier prefixes, got {0}")]
    InvalidPrefixLength(u32),
    #[error("{field} contains {count} entries, limit is {limit}")]
    LimitExceeded {
        field: &'static str,
        count: usize,
        limit: usize,
    },
    #[error("account {0} is not public")]
    AccountNotPublic(AccountId),
    #[error("account has {count} entries, limit is {limit}")]
    AccountTooLarge { count: u64, limit: u32 },
    #[error(transparent)]
    Database(#[from] DatabaseError),
    #[error(transparent)]
    Account(#[from] get_account::GetAccountError),
    #[error(transparent)]
    Note(#[from] NoteSyncError),
    #[error(transparent)]
    Asset(#[from] AssetError),
    #[error(transparent)]
    CodePatch(#[from] miden_protocol::errors::CodePatchError),
    #[error(transparent)]
    CodeRegistry(#[from] CodeRegistryError),
    #[error(transparent)]
    Merkle(#[from] MerkleError),
    #[error("missing requested storage map proof")]
    MissingStorageMapProof,
    #[error("missing requested vault proof")]
    MissingVaultProof,
    #[error("stored transaction exceeds protocol record limits")]
    InvalidTransactionRecord,
    #[error("stored transaction exceeds the stream message limit")]
    TransactionTooLarge,
    #[error("expected a nonempty page for a continuation cursor")]
    UnexpectedEmptyPage,
    #[error("timed out sending a synchronization update")]
    SendTimeout,
}

fn check_limit<Q: QueryParamLimiter>(field: &'static str, count: usize) -> Result<(), SyncError> {
    Q::check(count).map_err(|_| SyncError::LimitExceeded { field, count, limit: Q::LIMIT })
}

fn account_id(
    raw: Option<proto::account::AccountId>,
    field: &'static str,
) -> Result<AccountId, SyncError> {
    raw.ok_or(SyncError::InvalidRequest(field))?
        .decode_and_verify()
        .map_err(|_| SyncError::InvalidRequest(field))
}

fn sync_range(range: Option<proto::miden::node::v2::SyncRange>) -> Result<SyncRange, SyncError> {
    range
        .ok_or(SyncError::InvalidRequest("range"))?
        .decode_fields()
        .map_err(|_| SyncError::InvalidRequest("range"))?
        .verify()
        .map_err(Into::into)
}

/// Selects the upstream submission endpoint so forwarded responses retain their wire format.
#[derive(Clone, Copy)]
enum SubmissionApi {
    V1,
    V2,
}

/// Bound each key ID before a processor rejection can add it to the refresh cache.
fn validate_key_ids(
    inputs: &[proto::submission::SealedTransactionInputs],
) -> Result<(), SubmissionError> {
    for (index, input) in inputs.iter().enumerate() {
        validate_key_id(&input.key_id, "key ID")
            .map_err(|source| SubmissionError::InvalidKeyId { index, source })?;
    }
    Ok(())
}

#[derive(Clone, Debug, thiserror::Error)]
pub enum HeaderReadError {
    #[error(transparent)]
    Database(Arc<DatabaseError>),
    #[error("unknown block {0}")]
    Unknown(BlockNumber),
}

/// Failures shared by public submissions and the internal sequencer.
#[derive(Debug, thiserror::Error)]
pub enum SubmissionError {
    #[error(transparent)]
    Mempool(#[from] MempoolSubmissionError),
    #[error(transparent)]
    Database(#[from] DatabaseError),
    #[error(transparent)]
    Header(#[from] HeaderReadError),
    #[error(
        "reference block's commitment {commitment} at block {block} does not match the chain's commitment of {onchain}"
    )]
    ReferenceMismatch {
        block: BlockNumber,
        commitment: Word,
        onchain: Word,
    },
    #[error("Network transactions may not be submitted by users yet")]
    NetworkAccount,
    #[error("account {0} is not registered")]
    Unregistered(AccountId),
    #[error("account admission failed")]
    Admission(#[source] DatabaseError),
    #[error("{message}")]
    Invalid { field: &'static str, message: String },
    #[error("{source}")]
    Decode {
        field: &'static str,
        source: ConversionError,
    },
    #[error("missing or empty sealed inputs")]
    InvalidSealedInputs,
    #[error("sealed input {index} {source}")]
    InvalidKeyId {
        index: usize,
        source: TransactionEncryptionKeyError,
    },
    #[error("{0}")]
    InvalidProof(String),
    #[error(transparent)]
    ProofDecode(ConversionError),
    #[error("{kind} proof verification task failed: {source}")]
    VerificationTask {
        kind: &'static str,
        source: tokio::task::JoinError,
    },
    #[error("validator rejected submission")]
    Validator(#[source] Status),
    #[error("upstream submission failed")]
    Forwarded(#[source] Status),
}

/// An error from reading a block header together with its inclusion proof.
#[derive(Debug, thiserror::Error)]
pub enum GetBlockHeaderError {
    #[error("database error")]
    DatabaseError(#[from] DatabaseError),
    #[error("error retrieving the merkle proof for the block")]
    MmrError(#[from] MmrError),
}

impl IntoV1Status for GetBlockHeaderError {
    fn into_v1_status(self) -> Status {
        match self {
            Self::DatabaseError(err) => database_error_to_status(&err),
            Self::MmrError(err) => log_internal_error(&err),
        }
    }
}

impl IntoV2Status for GetBlockHeaderError {
    fn into_v2_status(self) -> Status {
        match self {
            Self::DatabaseError(err) => v2_error::database(&err),
            Self::MmrError(err) => v2_error::log_internal(&err),
        }
        .into_v2_status()
    }
}

fn database_error_to_status(err: &DatabaseError) -> Status {
    let message = err.to_string();
    match err {
        DatabaseError::ReadSnapshotUnavailable => Status::unavailable(message),
        DatabaseError::AccountNotFoundInDb(_)
        | DatabaseError::AccountsNotFoundInDb(_)
        | DatabaseError::AccountNotPublic(_) => Status::not_found(message),
        DatabaseError::TransactionPageExceedsPayloadLimit { .. }
        | DatabaseError::BlockExceedsPageLimit { .. } => Status::out_of_range(message),
        DatabaseError::RangeBelowRetention(_) | DatabaseError::InvalidBlockRange { .. } => {
            SyncErrorCode::InvalidBlockRange.invalid_argument(message)
        },
        DatabaseError::RangeBeyondTip(_) => Status::invalid_argument(message),
        _ => log_internal_error(err),
    }
}

fn invalid_block_range_to_status(err: InvalidBlockRange) -> Status {
    SyncErrorCode::InvalidBlockRange.invalid_argument(err)
}

/// Loads the configuration committed to by a stored header.
async fn load_protocol_config(
    state: &State,
    header: &BlockHeader,
) -> Result<ProtocolConfig, DatabaseError> {
    let commitment = header.protocol_config_commitment();
    state.read(move |view| require_protocol_config(&view, commitment)).await
}

/// Returns the stored configuration with `commitment`.
///
/// Every stored header commits to a stored configuration, so a missing configuration means the
/// database is inconsistent.
fn require_protocol_config(
    tx: &ReadTransaction<'_>,
    commitment: Word,
) -> Result<ProtocolConfig, DatabaseError> {
    tx.select_protocol_config(commitment)?
        .ok_or(DatabaseError::ProtocolConfigNotFound(commitment))
}

// LIMIT HELPERS
// ================================================================================================

/// Formats an "Out of range" error
fn out_of_range_error<E: core::fmt::Display>(err: E) -> Status {
    Status::out_of_range(err.to_string())
}

/// Check, but don't repeat ourselves mapping the error
fn check<Q: QueryParamLimiter>(n: usize) -> Result<(), Status> {
    <Q as QueryParamLimiter>::check(n).map_err(out_of_range_error)
}

#[cfg(test)]
mod tests {
    use miden_node_proto::generated::server::miden_node_v1_node_service::GetLimits;
    use miden_protocol::block::BlockNumber;

    use super::*;

    #[test]
    fn get_limits_decodes_empty_request() {
        assert_eq!(RpcService::decode(proto::miden::node::v1::GetLimitsRequest {}).unwrap(), ());
    }

    #[test]
    fn endpoint_requests_reject_missing_payloads() {
        use proto::server::{miden_node_v1_node_service, miden_sequencer_v1_sequencer_service};

        let errors = [
            <RpcService as miden_node_v1_node_service::SubmitProvenTx>::decode(proto::miden::node::v1::SubmitProvenTxRequest {
                submission: None,
            })
            .expect_err("submission is required").into_v1_status(),
            <RpcService as miden_node_v1_node_service::SubmitProvenTxBatch>::decode(
                proto::miden::node::v1::SubmitProvenTxBatchRequest { submission: None },
            )
            .expect_err("submission is required").into_v1_status(),
            <SequencerInternalService as miden_sequencer_v1_sequencer_service::SubmitAuthenticatedTx>::decode(
                proto::miden::sequencer::v1::SubmitAuthenticatedTxRequest { transaction: None, ..Default::default() },
            )
            .expect_err("transaction is required").into_v1_status(),
            <SequencerInternalService as miden_sequencer_v1_sequencer_service::SubmitAuthenticatedTxBatch>::decode(
                proto::miden::sequencer::v1::SubmitAuthenticatedTxBatchRequest { batch: None, ..Default::default() },
            )
            .expect_err("batch is required").into_v1_status(),
            <RpcService as miden_node_v1_node_service::GetNetworkNoteStatus>::decode(
                proto::miden::node::v1::GetNetworkNoteStatusRequest { note_id: None },
            )
            .expect_err("note ID is required").into_v1_status(),
        ];
        for error in errors {
            assert_eq!(error.code(), tonic::Code::InvalidArgument);
        }
    }

    #[test]
    fn snapshot_acquisition_failure_is_retryable() {
        let status = GetBlockHeaderError::DatabaseError(DatabaseError::ReadSnapshotUnavailable)
            .into_v1_status();
        assert_eq!(status.code(), tonic::Code::Unavailable);
        assert!(miden_node_utils::retry::is_retryable_grpc_error(&status));
    }

    #[test]
    fn internal_store_errors_include_error_code() {
        let error = DatabaseError::DataCorrupted("invalid stored value".into());
        let status = database_error_to_status(&error);
        assert_eq!(status.code(), tonic::Code::Internal);
        assert_eq!(status.details(), &[0]);

        let status = GetBlockHeaderError::DatabaseError(error).into_v1_status();
        assert_eq!(status.code(), tonic::Code::Internal);
        assert_eq!(status.details(), &[0]);
    }

    #[test]
    fn range_below_retention_is_an_invalid_block_range() {
        let error = DatabaseError::from(miden_node_store::RangeBelowRetention {
            oldest_retained: BlockNumber::from(50),
            block_to: BlockNumber::from(49),
        });
        let status = database_error_to_status(&error);
        assert_eq!(status.code(), tonic::Code::InvalidArgument);
        assert_eq!(status.details(), &[SyncErrorCode::InvalidBlockRange as u8]);
    }
}
