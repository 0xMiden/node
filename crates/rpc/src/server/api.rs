use std::num::NonZeroUsize;
use std::sync::{Arc, LazyLock};

use anyhow::Context as AnyhowContext;
use futures::FutureExt;
use miden_node_block_producer::BlockProducerApi;
use miden_node_proto::clients::NtxBuilderClient;
use miden_node_proto::domain::block::InvalidBlockRange;
use miden_node_proto::generated::miden::node::v1::MempoolStats as ProtoMempoolStats;
use miden_node_proto::generated::{self as proto};
use miden_node_store::state::State;
use miden_node_store::{DatabaseError, GetBlockHeaderError};
use miden_node_tracing::{debug, instrument, warn};
use miden_node_utils::limiter::{
    QueryParamAccountIdLimit,
    QueryParamLimiter,
    QueryParamNoteIdLimit,
    QueryParamNoteTagLimit,
    QueryParamNullifierPrefixLimit,
    QueryParamStorageMapKeyTotalLimit,
    QueryParamStorageMapSlotLimit,
    QueryParamVaultAssetLimit,
};
use miden_node_utils::lru_cache::LruCache;
use miden_protocol::Word;
use miden_protocol::account::AccountId;
use miden_protocol::block::{BlockHeader, BlockNumber};
use tonic::metadata::MetadataMap;
use tonic::{Request, Status};

pub(crate) use self::error_codes::log_internal_error;
use self::error_codes::{SyncErrorCode, internal_error};
use crate::server::api::get_transaction_encryption_key::cache::EncryptionKeyCache;
use crate::server::{AccountAdmission, NetworkTxAuth, RpcBackend, ValidatorClients};

// VALIDATOR FAN-OUT
// ================================================================================================

/// Submits a transaction to every validator and waits for every result. Admission requires
/// successful validation by at least `quorum` validators.
pub(crate) async fn submit_tx_to_validators(
    validators: &ValidatorClients,
    request: &proto::submission::ProvenTransactionSubmission,
    quorum: u16,
) -> tonic::Result<()> {
    let request_timeout = validators.transaction_request_timeout();
    let responses =
        futures::future::join_all(validators.as_slice().iter().map(async |validator| {
            validator
                .submit_transaction_submission(request, request_timeout)
                .inspect(|response| log_validator_response(validator.endpoint(), response))
                .await
        }))
        .await;
    check_validator_responses(quorum, &responses)
}

/// Submits a batch to every validator and waits for every result. At least `quorum` validators must
/// each validate the entire batch.
pub(crate) async fn submit_batch_to_validators(
    validators: &ValidatorClients,
    proposed_batch: &miden_protocol::batch::ProposedBatch,
    sealed_transaction_inputs: &[proto::submission::SealedTransactionInputs],
    quorum: u16,
) -> tonic::Result<()> {
    let request_timeout = validators.transaction_request_timeout();
    let responses =
        futures::future::join_all(validators.as_slice().iter().map(async |validator| {
            validator
                .submit_batch(proposed_batch, sealed_transaction_inputs, request_timeout)
                .inspect(|response| log_validator_response(validator.endpoint(), response))
                .await
        }))
        .await;
    check_validator_responses(quorum, &responses)
}

/// Logs a validator's response when its request completes.
fn log_validator_response(endpoint: &str, response: &tonic::Result<()>) {
    match response {
        Ok(()) => debug!(
            "Validator accepted submission",
            dependency.name = "validator",
            dependency.endpoint = endpoint
        ),
        Err(error) => warn!(
            error,
            "Validator did not accept submission",
            dependency.name = "validator",
            dependency.endpoint = endpoint
        ),
    }
}

/// Checks whether a quorum accepted the submission.
///
/// Input and precondition errors are preserved when their rejections prevent quorum even if
/// every other validator recovers. Otherwise, a missing quorum is reported as unavailable.
fn check_validator_responses(quorum: u16, responses: &[tonic::Result<()>]) -> tonic::Result<()> {
    let accepted = responses.iter().flatten().count();
    if accepted >= usize::from(quorum) {
        return Ok(());
    }
    warn!(
        "Transaction validation requires {quorum} validator acknowledgements, received {accepted}"
    );
    let rejections: Vec<_> = responses
        .iter()
        .filter_map(|response| response.as_ref().err())
        .filter(|error| {
            matches!(error.code(), tonic::Code::InvalidArgument | tonic::Code::FailedPrecondition)
        })
        .collect();
    if !rejections.is_empty() && responses.len() - rejections.len() < usize::from(quorum) {
        return Err(rejections[0].clone());
    }
    Err(Status::unavailable(format!(
        "transaction validation requires {quorum} validator acknowledgements, received {accepted}"
    )))
}

// ================================================================================================
// API METHODS
// ================================================================================================

#[cfg(test)]
mod validator_tests;

mod error_codes;
mod get_account;
mod get_block_by_number;
mod get_block_header_by_number;
mod get_limits;
mod get_network_note_status;
mod get_note_script_by_root;
mod get_notes_by_id;
mod get_transaction_encryption_key;
mod is_account_allowed;
mod is_invitation_code_valid;
mod register_account;
mod status;
mod submit_auth_tx;
mod submit_auth_tx_batch;
mod submit_proven_tx;
mod submit_proven_tx_batch;
mod subscription;
mod sync_account_storage_maps;
mod sync_account_vault;
mod sync_chain_mmr;
mod sync_notes;
mod sync_nullifiers;
mod sync_transactions;

// ================================================================================================

const NETWORK_TX_AUTH_HEADER_NAME: &str = "x-miden-network-tx-auth";

// RPC SERVICE
// ================================================================================================

pub struct RpcService {
    state: Arc<State>,
    backend: RpcBackend,
    ntx_builder: Option<NtxBuilderClient>,
    network_tx_auth: Option<NetworkTxAuth>,
    genesis_commitment: Option<Word>,
    block_header_cache: LruCache<BlockNumber, BlockHeader>,
    encryption_key_cache: get_transaction_encryption_key::cache::EncryptionKeyCache,
    upstream_status: status::UpstreamStatusCache,
}

impl RpcService {
    pub(crate) fn new(
        state: Arc<State>,
        backend: RpcBackend,
        ntx_builder: Option<NtxBuilderClient>,
        commitment_cache_capacity: NonZeroUsize,
        network_tx_auth: Option<NetworkTxAuth>,
    ) -> Self {
        Self {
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
        let (header, _) = self
            .state
            .view()
            .get_block_header(Some(BlockNumber::GENESIS), false)
            .await
            .context("failed to read genesis block header")?;
        header.context("genesis block header is missing")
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
    async fn get_block_header(&self, block: BlockNumber) -> Result<BlockHeader, Status> {
        if let Some(header) = self.block_header_cache.get(&block) {
            return Ok(header);
        }

        let header = self
            .state
            .view()
            .get_block_header(Some(block), false)
            .await
            .map_err(get_block_header_error_to_status)?
            .0
            .ok_or_else(|| Status::invalid_argument(format!("unknown block {block}")))?;

        self.block_header_cache.put(block, header.clone());

        Ok(header)
    }

    /// Returns the reference block header, or an error if its commitment is not on chain.
    async fn verify_reference_commitment(
        &self,
        block: BlockNumber,
        commitment: Word,
    ) -> Result<BlockHeader, Status> {
        let header = self.get_block_header(block).await?;
        let onchain = header.commitment();

        if onchain != commitment {
            return Err(Status::invalid_argument(format!(
                "reference block's commitment {commitment} at block {block} does not match the chain's commitment of {onchain}",
            )));
        }

        Ok(header)
    }

    /// Errors if any of `candidate_ids` is classified as a network account by the store. Callers
    /// should pre-filter to post-deployment, public-account ids; `Ok(())` on empty.
    async fn reject_if_any_network_accounts(
        &self,
        candidate_ids: impl IntoIterator<Item = AccountId>,
    ) -> Result<(), Status> {
        let account_ids: Vec<AccountId> = candidate_ids.into_iter().collect();
        if account_ids.is_empty() {
            return Ok(());
        }

        let network_accounts = self
            .state
            .view()
            .filter_network_accounts(&account_ids)
            .await
            .map_err(|err| log_internal_error(&err))?;

        if !network_accounts.is_empty() {
            return Err(Status::invalid_argument(
                "Network transactions may not be submitted by users yet",
            ));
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

pub(crate) struct SequencerInternalService {
    pub(crate) state: Arc<State>,
    pub(crate) block_producer: BlockProducerApi,
    pub(crate) account_admission: AccountAdmission,
}

// HELPERS
// ================================================================================================

fn get_block_header_error_to_status(err: GetBlockHeaderError) -> Status {
    match err {
        GetBlockHeaderError::DatabaseError(err) => database_error_to_status(&err),
        GetBlockHeaderError::MmrError(err) => log_internal_error(&err),
    }
}

fn database_error_to_status(err: &DatabaseError) -> Status {
    let message = err.to_string();
    match err {
        DatabaseError::AccountNotFoundInDb(_)
        | DatabaseError::AccountsNotFoundInDb(_)
        | DatabaseError::AccountNotPublic(_) => Status::not_found(message),
        DatabaseError::TransactionPageExceedsPayloadLimit { .. }
        | DatabaseError::BlockExceedsPageLimit { .. } => Status::out_of_range(message),
        DatabaseError::RangeBelowRetention(_) | DatabaseError::InvalidBlockRange { .. } => {
            SyncErrorCode::InvalidBlockRange.invalid_argument(message)
        },
        _ => log_internal_error(err),
    }
}

fn invalid_block_range_to_status(err: InvalidBlockRange) -> Status {
    SyncErrorCode::InvalidBlockRange.invalid_argument(err)
}

/// Loads the configuration committed to by a stored header.
async fn load_protocol_config(
    view: &miden_node_store::state::StateView,
    header: &BlockHeader,
) -> tonic::Result<miden_protocol::protocol_config::ProtocolConfig> {
    let commitment = header.protocol_config_commitment();
    view.get_protocol_config(commitment)
        .await
        .map_err(|err| log_internal_error(&err))?
        .ok_or_else(|| internal_error(format!("protocol config {commitment} is missing")))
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

/// Helper to build an [`EndpointLimits`](proto::miden::node::v1::EndpointLimits) from (name, limit)
/// pairs.
fn endpoint_limits(params: &[(&str, usize)]) -> proto::miden::node::v1::EndpointLimits {
    proto::miden::node::v1::EndpointLimits {
        parameters: params.iter().map(|(k, v)| ((*k).to_string(), *v as u32)).collect(),
    }
}

/// Cached RPC query parameter limits.
static RPC_LIMITS: LazyLock<proto::miden::node::v1::GetLimitsResponse> = LazyLock::new(|| {
    use QueryParamAccountIdLimit as AccountId;
    use QueryParamNoteIdLimit as NoteId;
    use QueryParamNoteTagLimit as NoteTag;
    use QueryParamNullifierPrefixLimit as NullifierPrefix;
    use QueryParamStorageMapKeyTotalLimit as StorageMapKeyTotal;
    use QueryParamStorageMapSlotLimit as StorageMapSlot;
    use QueryParamVaultAssetLimit as VaultAsset;

    proto::miden::node::v1::GetLimitsResponse {
        endpoints: std::collections::HashMap::from([
            (
                "SyncNullifiers".into(),
                endpoint_limits(&[(NullifierPrefix::PARAM_NAME, NullifierPrefix::LIMIT)]),
            ),
            (
                "SyncTransactions".into(),
                endpoint_limits(&[(AccountId::PARAM_NAME, AccountId::LIMIT)]),
            ),
            ("SyncNotes".into(), endpoint_limits(&[(NoteTag::PARAM_NAME, NoteTag::LIMIT)])),
            ("GetNotesById".into(), endpoint_limits(&[(NoteId::PARAM_NAME, NoteId::LIMIT)])),
            (
                "GetAccount".into(),
                endpoint_limits(&[
                    (StorageMapKeyTotal::PARAM_NAME, StorageMapKeyTotal::LIMIT),
                    (StorageMapSlot::PARAM_NAME, StorageMapSlot::LIMIT),
                    (VaultAsset::PARAM_NAME, VaultAsset::LIMIT),
                ]),
            ),
        ]),
    }
});

#[cfg(test)]
mod tests {
    use miden_node_proto::generated::server::miden_node_v1_node_service::GetLimits;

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
            .expect_err("submission is required"),
            <RpcService as miden_node_v1_node_service::SubmitProvenTxBatch>::decode(
                proto::miden::node::v1::SubmitProvenTxBatchRequest { submission: None },
            )
            .expect_err("submission is required"),
            <SequencerInternalService as miden_sequencer_v1_sequencer_service::SubmitAuthenticatedTx>::decode(
                proto::miden::sequencer::v1::SubmitAuthenticatedTxRequest { transaction: None },
            )
            .expect_err("transaction is required"),
            <SequencerInternalService as miden_sequencer_v1_sequencer_service::SubmitAuthenticatedTxBatch>::decode(
                proto::miden::sequencer::v1::SubmitAuthenticatedTxBatchRequest { batch: None },
            )
            .expect_err("batch is required"),
            <RpcService as miden_node_v1_node_service::GetNetworkNoteStatus>::decode(
                proto::miden::node::v1::GetNetworkNoteStatusRequest { note_id: None },
            )
            .expect_err("note ID is required"),
        ];
        for error in errors {
            assert_eq!(error.code(), tonic::Code::InvalidArgument);
        }
    }

    #[test]
    fn internal_store_errors_include_error_code() {
        let error = DatabaseError::DataCorrupted("invalid stored value".into());
        let status = database_error_to_status(&error);
        assert_eq!(status.code(), tonic::Code::Internal);
        assert_eq!(status.details(), &[0]);

        let status = get_block_header_error_to_status(GetBlockHeaderError::DatabaseError(error));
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
