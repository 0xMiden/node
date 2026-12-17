use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::Context;
use backon::ExponentialBuilder;
use futures::stream::{BoxStream, TryStreamExt};
use futures::StreamExt;
use miden_node_proto::clients::{Builder, RpcClient as RpcV1Client, RpcV2Client};
use miden_node_proto::domain::account::{
    AccountDetails,
    AccountVaultDetails,
    GetAccountResponse,
    StorageMapEntries,
};
use miden_node_proto::domain::encryption::{
    TransactionInputsSealer,
    TrustedTransactionEncryptionState,
};
use miden_node_proto::domain::protocol_config::ensure_protocol_config_is_present_and_matches_header;
use miden_node_proto::errors::ConversionError;
use miden_node_proto::generated::miden::node::v1::get_account_request::account_detail_request::{
    StorageMapDetailRequest,
    StorageMapDetailRequests,
    StorageRequest,
    VaultAssetIds,
    VaultRequest,
    storage_map_detail_request,
};
use miden_node_proto::generated::miden::node::v1::get_account_request::account_detail_request::storage_map_detail_request::MapKeys;
use miden_node_proto::generated::miden::node::v2::{
    BlockSubscriptionRequest,
    ErrorReason,
    GetBlockHeaderByNumberRequest,
    GetBlockHeaderByNumberResponse,
    GetNoteScriptByRootRequest,
    GetTransactionEncryptionKeyRequest,
    SubmitProvenTxRequest,
};
use miden_node_proto::generated::{self as proto};
use miden_node_proto::{DecodeMessageExt, VerifyWith};
use miden_node_tracing::{ErrorReport, info, instrument, warn};
use miden_node_utils::retry::{self, Retryable};
use miden_protocol::Word;
use miden_protocol::account::{
    AccountCode,
    AccountId,
    PartialAccount,
    PartialStorage,
    StorageMapKey,
    StorageMapWitness,
    StorageSlotName,
};
use miden_protocol::asset::{AssetId, AssetWitness, PartialVault};
use miden_protocol::block::{BlockNumber, SignedBlock};
use miden_protocol::crypto::dsa::ecdsa_k256_keccak::PublicKey as ValidatorPublicKey;
use miden_protocol::note::NoteScript;
use miden_protocol::protocol_config::ProtocolConfig;
use miden_protocol::transaction::{AccountInputs, ProvenTransaction, TransactionInputs};
use thiserror::Error;
use tokio::sync::RwLock;
use tonic::metadata::AsciiMetadataValue;
use tonic::{Code, Status};
use url::Url;

#[cfg(test)]
#[path = "rpc/key_tests.rs"]
mod key_tests;
#[cfg(test)]
#[path = "rpc/vault_tests.rs"]
mod vault_tests;

// RPC CLIENT
// ================================================================================================

/// A signed block paired with its stream metadata.
pub(crate) type BlockSubscriptionEvent = (SignedBlock, BlockNumber, Option<ProtocolConfig>);

/// A decoded block-subscription event.
type BlockSubscriptionItem = Result<BlockSubscriptionEvent, RpcError>;

/// Tracks the active configuration within one block-subscription connection.
///
/// The node sends a baseline with the first response. It then omits the configuration until its
/// commitment changes. A new connection creates a new tracker and requires a new baseline.
#[derive(Default)]
struct ProtocolConfigTracker {
    current: Option<ProtocolConfig>,
}

impl ProtocolConfigTracker {
    fn validate(
        &mut self,
        header: &miden_protocol::block::BlockHeader,
        config: Option<&ProtocolConfig>,
    ) -> Result<(), RpcError> {
        if let Some(config) = config {
            if config.to_commitment() != header.protocol_config_commitment() {
                return Err(RpcError::InvalidResponse(
                    "block protocol config commitment does not match its header".into(),
                ));
            }
            self.current = Some(config.clone());
            return Ok(());
        }

        let current = self.current.as_ref().ok_or_else(|| {
            RpcError::InvalidResponse(
                "first block subscription response is missing protocol config".into(),
            )
        })?;
        if current.to_commitment() != header.protocol_config_commitment() {
            return Err(RpcError::InvalidResponse(
                "block subscription omitted a changed protocol config".into(),
            ));
        }

        Ok(())
    }
}

/// Thin wrapper around the node RPC gRPC services that the ntx-builder uses to follow committed
/// blocks, load execution inputs, and submit transactions.
#[derive(Clone, Debug)]
pub struct RpcClient {
    /// Client for the v1 service, used only for account reads.
    v1: RpcV1Client,
    /// Client for all other requests, sharing the v1 client's channel and request settings.
    v2: RpcV2Client,
    /// Backoff schedule for startup and block subscription retries.
    backoff: ExponentialBuilder,
    /// Genesis commitment of the network being submitted to, bound into the associated data of
    /// sealed transaction inputs.
    genesis_commitment: Word,
    /// Cached sealer for transaction inputs, fetched on first submission.
    sealer: Arc<RwLock<Option<TransactionInputsSealer>>>,
    /// Validator signing keys read from the genesis block at bootstrap.
    trusted_validator_signing_keys: Arc<[ValidatorPublicKey]>,
}

impl RpcClient {
    /// Creates a new client with a lazy connection to the node RPC endpoint.
    ///
    /// `request_timeout` bounds each gRPC request, including establishment of the long-lived block
    /// subscription but not the lifetime of its response stream.
    ///
    /// `backoff_initial` / `backoff_max` configure the exponential backoff schedule for startup
    /// and block subscription retries.
    pub fn new(
        rpc_url: Url,
        genesis_commitment: Word,
        trusted_validator_signing_keys: Vec<ValidatorPublicKey>,
        request_timeout: Duration,
        backoff_initial: Duration,
        backoff_max: Duration,
        max_decoding_message_size: usize,
    ) -> anyhow::Result<Self> {
        Self::new_with_auth(
            rpc_url,
            None,
            genesis_commitment,
            trusted_validator_signing_keys,
            request_timeout,
            (backoff_initial, backoff_max),
            max_decoding_message_size,
        )
    }

    /// Creates a new client with an optional metadata header for internal RPC authentication.
    ///
    /// `genesis_commitment` is sent as the `genesis` parameter of the `Accept` header so that the
    /// node accepts write RPCs such as `SubmitProvenTx`, which require a matching genesis.
    pub fn new_with_auth(
        rpc_url: Url,
        rpc_auth_header_value: Option<AsciiMetadataValue>,
        genesis_commitment: Word,
        trusted_validator_signing_keys: Vec<ValidatorPublicKey>,
        request_timeout: Duration,
        backoff: (Duration, Duration),
        max_decoding_message_size: usize,
    ) -> anyhow::Result<Self> {
        info!(
            "Initializing RPC client",
            dependency.name = "rpc",
            dependency.endpoint = rpc_url.to_string()
        );

        let builder = Builder::new(rpc_url)
            .max_decoding_message_size(max_decoding_message_size)
            .with_tls()?
            .with_timeout(request_timeout)
            .without_metadata_version()
            .with_metadata_genesis(genesis_commitment);
        let builder = match rpc_auth_header_value {
            Some(value) => builder.with_auth_header_value(value),
            None => builder.without_auth_header(),
        };
        let v1 = builder.with_otel_context_injection().connect_lazy::<RpcV1Client>();
        let v2 = v1.v2();

        let backoff = retry::exponential(backoff.0, backoff.1);

        Ok(Self {
            v1,
            v2,
            backoff,
            genesis_commitment,
            sealer: Arc::new(RwLock::new(None)),
            trusted_validator_signing_keys: trusted_validator_signing_keys.into(),
        })
    }

    /// Initializes the sealer before serving, allowing time for validators to become available.
    pub(crate) async fn initialize_sealer(&self) -> anyhow::Result<()> {
        let lookup = (|| self.sealer())
            .retry(self.backoff)
            .when(|status| status.code() == Code::Unavailable)
            .notify(|err, dur| {
                warn!(
                    err,
                    "Transaction encryption key unavailable at startup, retrying",
                    retry.delay_ms = dur
                );
            });
        tokio::time::timeout(Duration::from_secs(600), lookup)
            .await
            .context("transaction encryption key lookup timed out after 10 minutes")??;
        Ok(())
    }

    /// Returns a sealer for transaction inputs, fetching the encryption key if the cache is empty.
    pub(crate) async fn sealer(&self) -> Result<TransactionInputsSealer, Status> {
        if let Some(sealer) = self.sealer.read().await.clone() {
            return Ok(sealer);
        }

        let key = self
            .v2
            .clone()
            .get_transaction_encryption_key(GetTransactionEncryptionKeyRequest {})
            .await?
            .into_inner()
            .key
            .ok_or_else(|| tonic::Status::internal("missing transaction encryption key"))?;
        let verified = key
            .verify_with(TrustedTransactionEncryptionState::new(
                self.genesis_commitment,
                &self.trusted_validator_signing_keys,
            ))
            .map_err(|err| {
                Status::failed_precondition(
                    err.as_report_context("Untrusted transaction encryption key"),
                )
            })?;
        let sealer = TransactionInputsSealer::new(verified);

        let mut cached = self.sealer.write().await;
        if let Some(sealer) = cached.clone() {
            return Ok(sealer);
        }
        *cached = Some(sealer.clone());
        Ok(sealer)
    }

    /// Loads and verifies the active configuration for a persisted local header.
    pub(crate) async fn protocol_config_for_header(
        &self,
        expected_header: &miden_protocol::block::BlockHeader,
    ) -> Result<ProtocolConfig, RpcError> {
        (|| async {
            let response = self
                .v2
                .clone()
                .get_block_header_by_number(startup_header_request(expected_header.block_num()))
                .await
                .map_err(RpcError::GrpcClientError)?
                .into_inner();
            decode_startup_header_response(response, expected_header)
        })
        .retry(self.backoff)
        .when(|err| matches!(err, RpcError::GrpcClientError(_)))
        .notify(|err, dur| {
            warn!(
                err,
                "RPC request failed while verifying the persisted chain tip, retrying",
                retry.delay_ms = dur
            );
        })
        .await
    }

    /// Opens a committed-block subscription starting at `block_from`, retrying indefinitely with
    /// the client's configured exponential backoff while the initial connection attempt fails.
    ///
    /// Returns a stream that decodes each [`proto::miden::node::v2::BlockSubscriptionResponse`] into a block, the committed
    /// chain tip, and an optional protocol configuration. The configuration is present for the
    /// first response and for each transition. The committed chain tip is the latest block the node
    /// believes is committed when it emits the response.
    #[instrument(
        name = "block_subscription_with_retry",
        fields(
            block.from = block_from,
        ),
        err,
    )]
    pub async fn block_subscription_with_retry(
        &self,
        block_from: BlockNumber,
    ) -> Result<BoxStream<'static, BlockSubscriptionItem>, RpcError> {
        (|| async move {
            let request =
                tonic::Request::new(BlockSubscriptionRequest { block_from: block_from.as_u32() });
            let stream = self
                .v2
                .clone()
                .block_subscription(request)
                .await
                .map_err(RpcError::GrpcClientError)?
                .into_inner();

            // Box the stream so its type is named and explicitly `'static` (it owns the cloned
            // client, borrowing nothing from `self`). This keeps the return type from capturing
            // `&self`, so the block follower can retain it independently of this borrow.
            let decoded = stream
                .map_err(RpcError::GrpcClientError)
                .and_then(|response| async move {
                    response
                        // SAFETY: The builder verifies the block against its trusted parent before
                        // it writes block effects or notifies account actors.
                        .decode_and_build_unchecked()
                        .map_err(RpcError::Conversion)
                })
                .scan(ProtocolConfigTracker::default(), |tracker, item| {
                    let item = item.and_then(|event| {
                        tracker.validate(event.0.header(), event.2.as_ref())?;
                        Ok(event)
                    });
                    std::future::ready(Some(item))
                });

            Ok(decoded.boxed())
        })
        .retry(self.backoff)
        .notify(|err: &RpcError, dur| {
            warn!(
                err,
                "RPC connection failed while opening block subscription, retrying",
                retry.delay_ms = dur
            );
        })
        .await
    }

    #[instrument(name = "submit_proven_tx", err)]
    pub async fn submit_proven_tx(
        &self,
        proven_tx: &ProvenTransaction,
        tx_inputs: &TransactionInputs,
    ) -> Result<(), Status> {
        let transaction: proto::transaction::ProvenTransaction = proven_tx.into();
        let transaction_inputs = tx_inputs.clone();
        let tx_id = proven_tx.id();
        let stale_key = AtomicBool::new(false);

        (|| {
            let mut client = self.v2.clone();
            let transaction = transaction.clone();
            let transaction_inputs = transaction_inputs.clone();
            let stale_key = &stale_key;
            async move {
                if stale_key.swap(false, Ordering::Relaxed) {
                    *self.sealer.write().await = None;
                }

                let sealer = self.sealer().await?;
                let sealed = sealer.seal(tx_id, &transaction_inputs).map_err(|err| {
                    Status::failed_precondition(
                        err.as_report_context("Failed to seal the transaction inputs"),
                    )
                })?;
                client
                    .submit_proven_tx(SubmitProvenTxRequest {
                        submission: Some(proto::submission::ProvenTransactionSubmission {
                            transaction: Some(transaction),
                            sealed_transaction_inputs: Some(sealed),
                        }),
                    })
                    .await
            }
        })
        .retry(retry::constant(Duration::ZERO, Some(1)))
        .when(is_stale_encryption_key)
        .notify(|status: &Status, _| {
            stale_key.store(true, Ordering::Relaxed);
            warn!(
                status,
                "Transaction inputs rejected as stale, refreshing the encryption key and retrying",
                transaction.id = tx_id
            );
        })
        .await
        .map(|_| ())
    }
}

/// Returns `true` when the node rejected the sealed inputs because they were not sealed with its
/// current transaction encryption key.
fn is_stale_encryption_key(status: &Status) -> bool {
    ErrorReason::from_status(status) == Some(ErrorReason::TransactionEncryptionKeyUnavailable)
}

fn startup_header_request(block_num: BlockNumber) -> GetBlockHeaderByNumberRequest {
    GetBlockHeaderByNumberRequest {
        block_num: Some(block_num.as_u32()),
        include_mmr_proof: None,
        include_protocol_config: Some(true),
    }
}

fn decode_startup_header_response(
    response: GetBlockHeaderByNumberResponse,
    expected_header: &miden_protocol::block::BlockHeader,
) -> Result<ProtocolConfig, RpcError> {
    let header: miden_protocol::block::BlockHeader = response
        .block_header
        .ok_or_else(|| RpcError::InvalidResponse("header response is missing block header".into()))?
        // SAFETY: The commitment check below binds this header to the persisted local header.
        .decode_and_build_unchecked()
        .map_err(RpcError::Conversion)?;
    if header.commitment() != expected_header.commitment() {
        return Err(RpcError::InvalidResponse(
            "remote header does not match the persisted local header".into(),
        ));
    }

    ensure_protocol_config_is_present_and_matches_header(response.protocol_config, &header)
        .map_err(RpcError::Conversion)
}

// ACTOR-PATH METHODS
// ================================================================================================
//
// Required endpoint implementations for the NTX `DataStore` implementation
impl RpcClient {
    /// Fetches the transaction inputs for a specific account.
    ///
    /// These inputs reference a specific `block_num`, and include a minimal partial account,
    /// plus its witness.
    ///
    /// `known_code` is the caller's cached code for the account. Its commitment is sent with the
    /// request, so the RPC service only returns the code when the account's code differs from it.
    pub async fn get_account_inputs(
        &self,
        account_id: AccountId,
        block_num: BlockNumber,
        known_code: Option<&AccountCode>,
    ) -> Result<AccountInputs, RpcError> {
        // Request only the account code, and only if it differs from the known code.
        let code_commitment = known_code.map_or_else(Word::default, AccountCode::commitment);
        let request = proto::miden::node::v1::GetAccountRequest {
            account_id: Some(account_id.into()),
            block_num: Some(block_num.into()),
            details: Some(proto::miden::node::v1::get_account_request::AccountDetailRequest {
                code_commitment: Some(code_commitment.into()),
                vault_request: None,
                storage_request: None,
            }),
        };

        let response = self.get_account(request).await?;
        let details = response.details.as_ref().expect("requested account details were verified");
        let partial_account = build_minimal_partial_account(details, known_code)?;

        Ok(AccountInputs::new(partial_account, response.witness))
    }

    /// Fetches asset vault witnesses for the given keys at the reference block.
    pub async fn get_vault_asset_witnesses(
        &self,
        account_id: AccountId,
        vault_root: Word,
        vault_keys: BTreeSet<AssetId>,
        block_num: BlockNumber,
    ) -> Result<Vec<AssetWitness>, RpcError> {
        if vault_keys.is_empty() {
            return Ok(Vec::new());
        }

        let mut witnesses = Vec::with_capacity(vault_keys.len());
        let vault_keys = vault_keys.into_iter().collect::<Vec<_>>();
        for keys in vault_keys.chunks(AccountVaultDetails::MAX_PROOF_ENTRIES) {
            let request = proto::miden::node::v1::GetAccountRequest {
                account_id: Some(account_id.into()),
                block_num: Some(block_num.into()),
                details: Some(proto::miden::node::v1::get_account_request::AccountDetailRequest {
                    code_commitment: None,
                    vault_request: Some(VaultRequest::AssetIds(VaultAssetIds {
                        asset_ids: keys.iter().copied().map(Into::into).collect(),
                    })),
                    storage_request: None,
                }),
            };

            let response = self.get_account(request).await?;
            let AccountVaultDetails::Partial { vault, .. } =
                response.details.expect("requested account details were verified").vault_details
            else {
                unreachable!("requested partial vault was verified")
            };
            if vault.root() != vault_root {
                return Err(RpcError::InvalidResponse(
                    "partial vault root does not match the expected vault root".into(),
                ));
            }
            for key in keys {
                witnesses.push(
                    vault.open(*key).map_err(|err| RpcError::InvalidResponse(err.as_report()))?,
                );
            }
        }
        Ok(witnesses)
    }

    /// Fetches a storage map witness for a single key at the reference block.
    pub async fn get_storage_map_witness(
        &self,
        account_id: AccountId,
        slot_name: StorageSlotName,
        map_key: StorageMapKey,
        block_num: Option<BlockNumber>,
    ) -> Result<StorageMapWitness, RpcError> {
        let request = proto::miden::node::v1::GetAccountRequest {
            account_id: Some(account_id.into()),
            block_num: block_num.map(Into::into),
            details: Some(proto::miden::node::v1::get_account_request::AccountDetailRequest {
                code_commitment: None,
                vault_request: None,
                storage_request: Some(StorageRequest::StorageMaps(StorageMapDetailRequests {
                    storage_maps: vec![StorageMapDetailRequest {
                        slot_name: slot_name.to_string(),
                        slot_data: Some(storage_map_detail_request::SlotData::MapKeys(MapKeys {
                            map_keys: vec![map_key.as_word().into()],
                        })),
                    }],
                })),
            }),
        };

        let response = self.get_account(request).await?;
        let details = response.details.as_ref().expect("requested account details were verified");

        let map_details = details
            .storage_details
            .map_details
            .iter()
            .find(|detail| detail.slot_name == slot_name)
            .ok_or_else(|| {
                RpcError::InvalidResponse(format!(
                    "response is missing storage map details for slot {slot_name}"
                ))
            })?;

        let StorageMapEntries::PartialMap { map_keys, partial_smt } = &map_details.entries else {
            return Err(RpcError::InvalidResponse(
                "response did not include a partial storage map".into(),
            ));
        };

        if !map_keys.contains(&map_key) {
            return Err(RpcError::InvalidResponse(
                "response partial storage map did not include the requested key".into(),
            ));
        }

        let proof = partial_smt.open(&map_key.hash().as_word()).map_err(|err| {
            RpcError::InvalidResponse(format!(
                "response did not track the requested storage map key: {err}"
            ))
        })?;

        StorageMapWitness::new(proof, [map_key])
            .map_err(|err| RpcError::InvalidResponse(err.as_report()))
    }

    /// Fetches a note script by its root, returning `None` if the node does not know it.
    #[instrument(name = "get_note_script_by_root", err)]
    pub async fn get_note_script_by_root(
        &self,
        script_root: Word,
    ) -> Result<Option<NoteScript>, RpcError> {
        let request = GetNoteScriptByRootRequest { root: Some(script_root.into()) };

        self.v2
            .clone()
            .get_note_script_by_root(request)
            .await
            .map_err(RpcError::GrpcClientError)?
            .into_inner()
            .decode_and_verify()
            .map_err(RpcError::Conversion)
    }

    /// Issues a `GetAccount` request and verifies the response against the requested account and
    /// block.
    async fn get_account(
        &self,
        request: proto::miden::node::v1::GetAccountRequest,
    ) -> Result<GetAccountResponse, RpcError> {
        let expected = request.clone().decode_and_verify().map_err(RpcError::Conversion)?;
        let response = self
            .v1
            .clone()
            .get_account(request)
            .await
            .map_err(RpcError::GrpcClientError)?
            .into_inner();

        response.decode_and_verify_with(&expected).map_err(RpcError::Conversion)
    }
}

/// Builds a minimal partial account from account details.
///
/// The RPC service omits the code when it matches the requester's known code, in which case
/// `known_code` is used.
fn build_minimal_partial_account(
    details: &AccountDetails,
    known_code: Option<&AccountCode>,
) -> Result<PartialAccount, RpcError> {
    let account_code =
        details.account_code.clone().or_else(|| known_code.cloned()).ok_or_else(|| {
            RpcError::InvalidResponse("response did not include account code".into())
        })?;

    let partial_storage = PartialStorage::new(details.storage_details.header.clone(), [])
        .map_err(|err| RpcError::InvalidResponse(err.as_report()))?;

    let partial_vault = PartialVault::new(details.account_header.vault_root());

    PartialAccount::new(
        details.account_header.id(),
        details.account_header.nonce(),
        account_code,
        partial_storage,
        partial_vault,
        None,
    )
    .map_err(|err| RpcError::InvalidResponse(err.as_report()))
}

// RPC ERROR
// ================================================================================================

#[derive(Debug, Error)]
pub enum RpcError {
    #[error("RPC gRPC call failed")]
    GrpcClientError(#[source] tonic::Status),
    #[error("failed to convert RPC response")]
    Conversion(#[source] ConversionError),
    #[error("invalid RPC response: {0}")]
    InvalidResponse(String),
}

#[cfg(test)]
mod protocol_config_tests {
    use miden_node_proto::generated::miden::node::v2::{
        BlockSubscriptionResponse,
        GetBlockHeaderByNumberResponse,
    };
    use miden_node_proto::generated::protocol_config::ProtocolConfig as ProtoProtocolConfig;
    use miden_node_proto::{BuildUnchecked, DecodeMessage};
    use miden_node_store::genesis::GenesisState;
    use miden_node_utils::fee::{test_fee_params, test_protocol_config};
    use miden_protocol::Word;
    use miden_protocol::block::code_tree::CodeTree;
    use miden_protocol::block::{BlockHeader, BlockNumber, FeeParameters};
    use miden_protocol::crypto::merkle::smt::Smt;
    use miden_protocol::protocol_config::ProtocolConfig;

    use super::{ProtocolConfigTracker, decode_startup_header_response, startup_header_request};
    use crate::test_utils::mock_genesis_block;

    fn valid_genesis_block() -> miden_protocol::block::SignedBlock {
        GenesisState::new(
            Vec::new(),
            test_fee_params(),
            0,
            mock_genesis_block().header().validator_config().clone(),
            test_protocol_config(),
        )
        .into_block()
        .expect("test genesis block must build")
        .inner()
        .clone()
    }

    fn header_for_config(block_num: u32, config: &ProtocolConfig) -> BlockHeader {
        let fixture = mock_genesis_block();
        BlockHeader::new(
            Word::empty(),
            BlockNumber::from(block_num),
            Word::empty(),
            Word::empty(),
            Word::empty(),
            CodeTree::<Smt>::default().root(),
            Word::empty(),
            Word::empty(),
            fixture.header().validator_config().clone(),
            FeeParameters::new(0),
            config.to_commitment(),
            None,
            block_num,
        )
    }

    fn other_protocol_config() -> ProtocolConfig {
        use miden_protocol::asset::AssetId;
        use miden_protocol::testing::account_id::ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET_1;

        ProtocolConfig::current(AssetId::new_fungible(
            ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET_1.try_into().unwrap(),
        ))
        .unwrap()
    }

    /// A malformed configuration must stop the stream item before the builder can apply its block.
    #[test]
    fn subscription_decoder_rejects_malformed_protocol_config() {
        let block = valid_genesis_block();
        let response = BlockSubscriptionResponse {
            block: Some(block.into()),
            committed_chain_tip: 0,
            protocol_config: Some(ProtoProtocolConfig::default()),
        };

        let error = response
            .decode_fields()
            .and_then(BuildUnchecked::build_unchecked)
            .expect_err("a malformed protocol config must be rejected");

        assert!(error.to_string().contains("protocol_config"), "unexpected error: {error}");
    }

    /// A valid streamed configuration must remain attached to its decoded block event.
    #[test]
    fn subscription_decoder_preserves_optional_protocol_config() {
        let block = valid_genesis_block();
        for config in [None, Some(test_protocol_config())] {
            let response = BlockSubscriptionResponse {
                block: Some((&block).into()),
                committed_chain_tip: 0,
                protocol_config: config.as_ref().map(Into::into),
            };
            let (_, _, decoded_config) =
                response.decode_fields().and_then(BuildUnchecked::build_unchecked).unwrap();
            assert_eq!(decoded_config, config);
        }
    }

    #[test]
    fn subscription_decoder_rejects_mismatched_protocol_config() {
        let response = BlockSubscriptionResponse {
            block: Some(valid_genesis_block().into()),
            committed_chain_tip: 0,
            protocol_config: Some(other_protocol_config().into()),
        };
        let error = response.decode_fields().and_then(BuildUnchecked::build_unchecked).unwrap_err();
        assert!(error.to_string().contains("does not match header commitment"));
    }

    /// Startup must explicitly request the active configuration for the persisted tip.
    #[test]
    fn startup_header_request_includes_protocol_config() {
        let request = startup_header_request(BlockNumber::from(42));

        assert_eq!(request.block_num, Some(42));
        assert_eq!(request.include_protocol_config, Some(true));
    }

    /// Startup must reject a response without the requested configuration.
    #[test]
    fn startup_decoder_rejects_missing_protocol_config() {
        let config = test_protocol_config();
        let header = header_for_config(42, &config);
        let response = GetBlockHeaderByNumberResponse {
            block_header: Some((&header).into()),
            chain_length: None,
            mmr_path: None,
            protocol_config: None,
        };

        assert!(decode_startup_header_response(response, &header).is_err());
    }

    /// Startup must reject a configuration that does not match the persisted header commitment.
    #[test]
    fn startup_decoder_rejects_protocol_config_mismatch() {
        let config = test_protocol_config();
        let other = other_protocol_config();
        let header = header_for_config(42, &config);
        let response = GetBlockHeaderByNumberResponse {
            block_header: Some((&header).into()),
            chain_length: None,
            mmr_path: None,
            protocol_config: Some((&other).into()),
        };

        assert!(decode_startup_header_response(response, &header).is_err());
    }

    /// Startup must reject a valid remote bundle when its header is not the persisted local tip.
    #[test]
    fn startup_decoder_rejects_remote_header_mismatch() {
        let config = test_protocol_config();
        let local = header_for_config(42, &config);
        let remote = header_for_config(43, &config);
        let response = GetBlockHeaderByNumberResponse {
            block_header: Some((&remote).into()),
            chain_length: None,
            mmr_path: None,
            protocol_config: Some((&config).into()),
        };

        assert!(decode_startup_header_response(response, &local).is_err());
    }

    /// A stream accepts omission only after a baseline and only while the commitment is unchanged.
    #[test]
    fn subscription_tracker_validates_baseline_and_transitions() {
        let first = test_protocol_config();
        let second = other_protocol_config();
        let first_header = header_for_config(1, &first);
        let second_header = header_for_config(2, &second);
        let mut tracker = ProtocolConfigTracker::default();

        assert!(tracker.validate(&first_header, None).is_err());
        tracker.validate(&first_header, Some(&first)).unwrap();
        tracker.validate(&first_header, None).unwrap();
        assert!(tracker.validate(&second_header, None).is_err());
        tracker.validate(&first_header, None).unwrap();
        tracker.validate(&second_header, Some(&second)).unwrap();
        tracker.validate(&second_header, None).unwrap();
    }

    /// Every reconnect starts a new stream and therefore requires a new baseline configuration.
    #[test]
    fn subscription_tracker_requires_baseline_after_reconnect() {
        let config = test_protocol_config();
        let header = header_for_config(1, &config);
        let mut connected = ProtocolConfigTracker::default();
        connected.validate(&header, Some(&config)).unwrap();
        connected.validate(&header, None).unwrap();

        let mut reconnected = ProtocolConfigTracker::default();
        assert!(reconnected.validate(&header, None).is_err());
    }
}

#[cfg(test)]
mod submission_tests {
    use miden_node_proto::generated::miden::node::v2::ErrorReason;
    use rstest::rstest;
    use tonic::{Code, Status};

    use super::is_stale_encryption_key;
    use crate::test_utils::mock_v2_error;

    /// Only a rejection of the sealed inputs for a stale key refreshes the key and resubmits.
    #[rstest]
    #[case::stale_key(
        mock_v2_error(Code::FailedPrecondition, ErrorReason::TransactionEncryptionKeyUnavailable),
        true
    )]
    #[case::expired(
        mock_v2_error(Code::FailedPrecondition, ErrorReason::TransactionExpired),
        false
    )]
    #[case::local_seal_failure(Status::failed_precondition("failed to seal the inputs"), false)]
    fn only_a_stale_key_refreshes_the_key(#[case] status: Status, #[case] expected: bool) {
        assert_eq!(is_stale_encryption_key(&status), expected);
    }
}
