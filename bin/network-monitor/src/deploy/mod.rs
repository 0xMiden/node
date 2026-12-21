//! Account deployment module.
//!
//! This module contains functionality for deploying Miden accounts to the network.

use std::collections::{BTreeSet, HashMap};
use std::num::NonZeroU64;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, Result};
use backon::{ConstantBuilder, ExponentialBuilder, Retryable};
use miden_node_proto::clients::{Builder, ForeignAccount, RpcClient, UsdcxFaucet};
use miden_node_proto::domain::account::{AccountVaultDetails, StorageMapEntries};
use miden_node_proto::domain::encryption::{
    TransactionInputsSealer,
    TrustedTransactionEncryptionState,
};
use miden_node_proto::domain::protocol_config::ensure_protocol_config_is_present_and_matches_header;
use miden_node_proto::generated::miden::node::v1::get_account_request::account_detail_request::VaultRequest;
use miden_node_proto::generated::miden::node::v1::{
    FinalityLevel,
    GetAccountRequest as ProtoAccountRequest,
    GetBlockHeaderByNumberRequest,
    SyncChainMmrRequest,
    SyncChainMmrResponse,
};
use miden_node_proto::generated::submission::ProvenTransactionSubmission as ProtoProvenTransaction;
use miden_node_proto::{DecodeMessageExt, VerifyWith};
use miden_node_tracing::spawn::spawn_blocking_in_current_span;
use miden_node_tracing::{debug, info, instrument, warn};
use miden_node_utils::retry;
use miden_node_utils::usdcx_p2id::UsdcxP2Id;
use miden_protocol::account::auth::AuthSecretKey;
use miden_protocol::account::{
    Account,
    AccountId,
    AccountStorage,
    PartialAccount,
    StorageMap,
    StorageMapKey,
    StorageMapWitness,
    StorageSlot,
    StorageSlotContent,
    StorageSlotType,
};
use miden_protocol::asset::{AssetId, AssetWitness};
use miden_protocol::block::account_tree::AccountWitness;
use miden_protocol::block::code_tree::{CodeTreeRoot, CodeWitness};
use miden_protocol::block::{BlockHeader, BlockNumber};
use miden_protocol::code::ProcedureRoot;
use miden_protocol::crypto::dsa::ecdsa_k256_keccak::PublicKey as ValidatorPublicKey;
use miden_protocol::crypto::dsa::falcon512_eidos::SecretKey;
use miden_protocol::crypto::merkle::mmr::{Forest, MmrDelta, MmrPeaks, PartialMmr};
use miden_protocol::crypto::rand::EidosRandomCoin;
use miden_protocol::note::{Note, NoteAssets, NoteType, PartialNote, PartialNoteMetadata};
use miden_protocol::protocol_config::ProtocolConfig;
use miden_protocol::transaction::{
    AccountInputs,
    InputNote,
    InputNotes,
    PartialBlockchain,
    ProvableTransaction,
    ProvenTransaction,
    TransactionArgs,
};
use miden_protocol::vm::FutureMaybeSend;
use miden_protocol::{MastForest, Word};
use miden_standards::note::P2idNoteStorage;
use miden_standards::tx_script::SendNotesTransactionScript;
use miden_tx::auth::BasicAuthenticator;
use miden_tx::{
    DataStore,
    DataStoreError,
    LoadedMastForest,
    LocalTransactionProver,
    MastForestStore,
    TransactionExecutor,
    TransactionMastStore,
};
use tokio::sync::Mutex;
use url::Url;

use crate::deploy::counter::create_counter_account;
use crate::deploy::wallet::{create_wallet_account, fee_conversion_auth_args};
use crate::funding::{
    FeeFunder,
    FundingClient,
    FundingWait,
    PendingFunding,
    counter_funding_amount,
};
use crate::registration::{MonitorAccountPair, RegistrationPool};
use crate::status::{ServiceDetails, ServiceStatus};

mod code_witnesses;
pub(crate) use code_witnesses::CodeWitnessCache;
pub mod counter;
pub mod wallet;

/// Bounds on the retries of a transaction whose unauthenticated note the node does not know yet.
const UNKNOWN_NOTE_RETRY_MIN_DELAY: Duration = Duration::from_millis(500);
const UNKNOWN_NOTE_RETRY_MAX_DELAY: Duration = Duration::from_secs(5);
const UNKNOWN_NOTE_RETRY_MAX_TIMES: usize = 5;

/// Monitor accounts and signing key created as one deployment unit.
///
/// Both accounts are on chain when the unit is returned.
pub struct DeployedMonitorAccounts {
    /// The wallet as committed by its creation transaction.
    pub wallet: Account,
    pub secret_key: SecretKey,
    pub counter: Account,
    pub counter_anchor: CounterAnchor,
}

/// Message of the transaction cards while the accounts' creation transactions have not committed.
const ACCOUNT_DEPLOYMENT_WAIT: &str = "waiting for the account deployments to be committed";

/// A wait which holds back the deployment of the monitor accounts, reported as the status of the
/// transaction checks.
#[derive(Clone, Debug)]
pub enum DeploymentWait {
    /// A funding note which pays for an account's creation has not committed yet.
    Funding(FundingWait),
    /// The transactions which create the accounts have not committed yet.
    AccountDeployment,
}

impl DeploymentWait {
    /// Builds the status of a service which waits for the deployment.
    ///
    /// The wait for the accounts' deployment stays unknown: it is bounded, and exceeding the bound
    /// fails the deployment, which is reported as unhealthy.
    pub fn status(&self, name: &str, details: ServiceDetails) -> ServiceStatus {
        match self {
            Self::Funding(wait) => wait.status(name, details),
            Self::AccountDeployment => {
                let mut status = ServiceStatus::unknown(name, details);
                status.error = Some(ACCOUNT_DEPLOYMENT_WAIT.to_string());
                status
            },
        }
    }
}

/// RPC client and verified transaction-input sealer shared by monitor submission workflows.
#[derive(Clone)]
pub struct TransactionSubmissionClient {
    rpc_client: RpcClient,
    genesis_commitment: Word,
    trusted_validator_signing_keys: Arc<[ValidatorPublicKey]>,
    sealer: Arc<Mutex<Option<TransactionInputsSealer>>>,
}

impl TransactionSubmissionClient {
    /// The commitment of the genesis block the node serves. It identifies the chain.
    pub fn genesis_commitment(&self) -> Word {
        self.genesis_commitment
    }

    /// Connects to RPC and pins the validator keys trusted for encryption-key attestations.
    pub async fn connect(
        rpc_url: &Url,
        timeout: Duration,
        trusted_validator_signing_keys: Vec<ValidatorPublicKey>,
        max_decoding_message_size: usize,
    ) -> Result<Self> {
        let (rpc_client, genesis_commitment) =
            create_genesis_aware_rpc_client(rpc_url, timeout, max_decoding_message_size).await?;
        let client = Self {
            rpc_client,
            genesis_commitment,
            trusted_validator_signing_keys: Arc::from(trusted_validator_signing_keys),
            sealer: Arc::new(Mutex::new(None)),
        };
        client.sealer().await?;
        Ok(client)
    }

    /// Returns a clone of the underlying RPC client for read operations.
    pub fn rpc_client(&self) -> RpcClient {
        self.rpc_client.clone()
    }

    /// Returns the cached verified sealer, fetching and checking the attested key on first use.
    async fn sealer(&self) -> Result<TransactionInputsSealer> {
        if let Some(sealer) = self.sealer.lock().await.clone() {
            return Ok(sealer);
        }

        let key = self
            .rpc_client
            .clone()
            .get_transaction_encryption_key(
                miden_node_proto::generated::miden::node::v1::GetTransactionEncryptionKeyRequest {},
            )
            .await
            .context("Failed to fetch the transaction encryption key")?
            .into_inner()
            .key
            .ok_or_else(|| tonic::Status::internal("missing transaction encryption key"))?;
        let verified = key
            .verify_with(TrustedTransactionEncryptionState::new(
                self.genesis_commitment,
                &self.trusted_validator_signing_keys,
            ))
            .context("Untrusted transaction encryption key")?;
        let sealer = TransactionInputsSealer::new(verified);

        let mut cached = self.sealer.lock().await;
        if let Some(sealer) = cached.clone() {
            return Ok(sealer);
        }
        *cached = Some(sealer.clone());
        Ok(sealer)
    }

    /// Seals and submits one proven transaction.
    ///
    /// A transaction which consumes an unauthenticated note is retried while the node does not know
    /// that note yet.
    pub async fn submit(
        &self,
        proven_tx: &ProvenTransaction,
        transaction_inputs: &miden_protocol::transaction::TransactionInputs,
    ) -> Result<BlockNumber> {
        let tx_id = proven_tx.id();

        let block_num = (|| self.submit_once(proven_tx, transaction_inputs))
            .retry(retry::exponential_bounded(
                UNKNOWN_NOTE_RETRY_MIN_DELAY,
                UNKNOWN_NOTE_RETRY_MAX_DELAY,
                UNKNOWN_NOTE_RETRY_MAX_TIMES,
            ))
            .when(is_unknown_unauthenticated_note)
            .notify(|err: &anyhow::Error, delay: Duration| {
                warn!(
                    err,
                    "An unauthenticated input note is unknown to the node; retrying after backoff",
                    transaction.id = tx_id,
                    retry.delay_ms = delay
                );
            })
            .await?;

        Ok(block_num)
    }

    /// Seals and submits one proven transaction, retrying once with a fresh key when needed.
    async fn submit_once(
        &self,
        proven_tx: &ProvenTransaction,
        transaction_inputs: &miden_protocol::transaction::TransactionInputs,
    ) -> Result<BlockNumber> {
        let transaction: miden_node_proto::generated::transaction::ProvenTransaction =
            proven_tx.into();
        let tx_id = proven_tx.id();
        let stale_key = AtomicBool::new(false);

        let result = (|| {
            let transaction = transaction.clone();
            async {
                if stale_key.swap(false, Ordering::Relaxed) {
                    *self.sealer.lock().await = None;
                }

                let sealed = self
                    .sealer()
                    .await?
                    .seal(tx_id, transaction_inputs)
                    .context("Failed to seal the transaction inputs")?;
                self.rpc_client
                    .clone()
                    .submit_proven_tx(
                        miden_node_proto::generated::miden::node::v1::SubmitProvenTxRequest {
                            submission: Some(ProtoProvenTransaction {
                                transaction: Some(transaction),
                                sealed_transaction_inputs: Some(sealed),
                            }),
                        },
                    )
                    .await
                    .context("Failed to submit proven transaction to RPC")
            }
        })
        .retry(retry::constant(Duration::ZERO, Some(1)))
        .when(|err: &anyhow::Error| {
            err.downcast_ref::<tonic::Status>()
                .is_some_and(|status| status.code() == tonic::Code::FailedPrecondition)
        })
        .notify(|status: &anyhow::Error, _| {
            stale_key.store(true, Ordering::Relaxed);
            warn!(
                status,
                "Transaction inputs rejected as stale, refreshing the encryption key and retrying",
                transaction.id = tx_id
            );
        })
        .await;

        Ok(result?.into_inner().block_num.into())
    }
}

/// Reports whether the node rejected the transaction because it does not know one of its
/// unauthenticated input notes.
fn is_unknown_unauthenticated_note(err: &anyhow::Error) -> bool {
    err.downcast_ref::<tonic::Status>()
        .is_some_and(|status| status.message().contains("unauthenticated input notes are unknown"))
}

/// Backoff schedule applied to the genesis-discovery RPC handshake.
///
/// At startup the monitor may come up before the node's RPC endpoint is accepting connections, so
/// the eager `connect()` (and the follow-up `get_block_header_by_number` request) is retried with
/// exponential backoff instead of failing on the first refused connection. The schedule is bounded
/// so a single handshake attempt returns within a few minutes; callers that must survive a
/// genuinely unreachable endpoint (e.g. the NTX bootstrap in `monitor::tasks`) wrap it in their
/// own unbounded retry loop.
const GENESIS_DISCOVERY_BACKOFF_INITIAL: Duration = Duration::from_secs(1);
const GENESIS_DISCOVERY_BACKOFF_MAX: Duration = Duration::from_secs(30);
const GENESIS_DISCOVERY_MAX_RETRIES: usize = 10;

/// Builds the [`ExponentialBuilder`] used to back off retries on transient genesis-discovery
/// failures.
fn genesis_discovery_backoff() -> ExponentialBuilder {
    ExponentialBuilder::default()
        .with_min_delay(GENESIS_DISCOVERY_BACKOFF_INITIAL)
        .with_max_delay(GENESIS_DISCOVERY_BACKOFF_MAX)
        .with_factor(2.0)
        .with_max_times(GENESIS_DISCOVERY_MAX_RETRIES)
        .with_jitter()
}

/// Create an RPC client configured with the correct genesis metadata in the `Accept` header so that
/// write RPCs such as `SubmitProvenTx` are accepted by the node.
///
/// The full handshake (genesis discovery plus the genesis-aware reconnect) is retried with
/// [`genesis_discovery_backoff`] so a node that is still starting up does not abort the monitor.
pub async fn create_genesis_aware_rpc_client(
    rpc_url: &Url,
    timeout: Duration,
    max_decoding_message_size: usize,
) -> Result<(RpcClient, Word)> {
    (|| async {
        // First, create a temporary client without genesis metadata to discover the genesis block
        // header and its commitment.
        let mut rpc: RpcClient = Builder::new(rpc_url.clone())
            .max_decoding_message_size(max_decoding_message_size)
            .with_tls()
            .context("Failed to configure TLS for RPC client")?
            .with_timeout(timeout)
            .without_metadata_version()
            .without_metadata_genesis()
            .without_otel_context_injection()
            .connect()
            .await
            .context("Failed to create RPC client for genesis discovery")?;

        let block_header_request = GetBlockHeaderByNumberRequest {
            block_num: Some(BlockNumber::GENESIS.as_u32()),
            include_mmr_proof: None,
            include_protocol_config: None,
        };

        let response = rpc
            .get_block_header_by_number(block_header_request)
            .await
            .context("Failed to get genesis block header from RPC")?
            .into_inner();

        let genesis_block_header = response
            .block_header
            .ok_or_else(|| anyhow::anyhow!("No block header in response"))?;

        let genesis_header: BlockHeader = genesis_block_header
            // SAFETY: Genesis has no parent. Deployment trusts the configured RPC for genesis.
            .decode_and_build_unchecked()
            .context("failed to build block header")?;
        let genesis_commitment = genesis_header.commitment();
        // Rebuild the client, this time including the required genesis metadata so that write RPCs
        // like SubmitProvenTx are accepted by the node.
        let rpc_client = Builder::new(rpc_url.clone())
            .max_decoding_message_size(max_decoding_message_size)
            .with_tls()
            .context("Failed to configure TLS for RPC client")?
            .with_timeout(timeout)
            .without_metadata_version()
            .with_metadata_genesis(genesis_commitment)
            .without_otel_context_injection()
            .connect()
            .await
            .context("Failed to connect to RPC server with genesis metadata")?;

        Ok((rpc_client, genesis_commitment))
    })
    .retry(genesis_discovery_backoff())
    .notify(|err: &anyhow::Error, sleep: Duration| {
        warn!(
            err,
            "RPC genesis discovery failed; retrying after backoff",
            retry.delay_ms = sleep
        );
    })
    .await
}

/// Prepare an in-memory wallet/counter pair and deploy both accounts to the network.
///
/// Used at startup. The accounts are never persisted to disk; the monitor re-creates them on every
/// restart. When a registration pool is provided, unresolved registrations reuse their existing
/// accounts and codes. On a fee-charging chain the wallet receives `wallet_funding_amount` base
/// units of the fee asset, and the accounts are deployed only once their funding notes have
/// committed. `on_wait` receives each unsuccessful check of those notes, and then the wait for the
/// deployments to commit.
///
/// Each account is created by its own transaction, and both are on chain when this returns, so the
/// monitoring services never observe a missing account.
pub async fn create_and_deploy_accounts(
    submission_client: &TransactionSubmissionClient,
    prover: &LocalTransactionProver,
    funding: Option<&FundingClient>,
    wallet_funding_amount: NonZeroU64,
    registration: Option<&mut RegistrationPool>,
    on_wait: &(impl Fn(DeploymentWait) + Sync),
) -> Result<DeployedMonitorAccounts> {
    info!("Preparing monitor accounts");

    let mut rpc_client = submission_client.rpc_client();

    let funding_anchor =
        fetch_tip_chain_state(&mut rpc_client, submission_client.genesis_commitment).await?;
    let fee_faucet_id = funding_anchor.protocol_config.fee_asset_id().faucet_id();
    let mut funder = active_fee_funder(&funding_anchor.block_header, funding, fee_faucet_id)?;
    let verification_base_fee =
        funding_anchor.block_header.fee_parameters().verification_base_fee();

    let create = || {
        let (wallet, secret_key) = create_wallet_account()?;
        let counter = create_counter_account(wallet.id(), fee_faucet_id, verification_base_fee)?;
        Ok(MonitorAccountPair { wallet, secret_key, counter })
    };
    let MonitorAccountPair {
        wallet: wallet_account,
        secret_key,
        counter: counter_account,
    } = match registration {
        Some(pool) => pool.register_accounts(&mut rpc_client, create).await?,
        None => create()?,
    };

    // Both vaults start empty, so each account's creation transaction pays its fee from a funding
    // note consumed in that same transaction.
    let funding_notes = match funder.as_mut() {
        Some(funder) => {
            let counter_note = funder
                .fund(counter_account.id(), counter_funding_amount(verification_base_fee))
                .await
                .context("failed to fund the counter account")?;
            let wallet_note = funder
                .fund(wallet_account.id(), wallet_funding_amount.get())
                .await
                .context("failed to fund the wallet account")?;

            let on_funding_wait =
                |wait: &FundingWait| on_wait(DeploymentWait::Funding(wait.clone()));
            let counter_note = PendingFunding::new(counter_note)
                .wait_until_committed(&mut rpc_client, &on_funding_wait)
                .await;
            let wallet_note = PendingFunding::new(wallet_note)
                .wait_until_committed(&mut rpc_client, &on_funding_wait)
                .await;
            Some((counter_note, wallet_note))
        },
        None => None,
    };
    let (counter_funding_note, wallet_funding_note) = funding_notes.unzip();

    let (creation_anchor, creation_fee_faucet) = fetch_creation_anchor(
        &mut rpc_client,
        submission_client.genesis_commitment,
        funder.is_some(),
    )
    .await?;

    // The two creation transactions are independent, so they are proven and submitted together.
    let (committed_counter, ()) = tokio::try_join!(
        Box::pin(deploy_counter_account(
            &counter_account,
            creation_anchor.block_header.clone(),
            creation_anchor.protocol_config.clone(),
            creation_anchor.blockchain.clone(),
            counter_funding_note,
            creation_fee_faucet.clone(),
            submission_client,
            prover,
        )),
        Box::pin(deploy_wallet_account(
            &wallet_account,
            &secret_key,
            creation_anchor.block_header,
            creation_anchor.protocol_config,
            creation_anchor.blockchain,
            wallet_funding_note,
            creation_fee_faucet.clone(),
            submission_client,
            prover,
        )),
    )?;
    on_wait(DeploymentWait::AccountDeployment);
    let counter_anchor = resolve_counter_anchor(
        &mut rpc_client,
        &committed_counter,
        submission_client.genesis_commitment,
        creation_fee_faucet.as_ref(),
    )
    .await?;
    let wallet_account = load_deployed_wallet(
        &rpc_client,
        wallet_account.id(),
        submission_client.genesis_commitment,
    )
    .await?;

    info!("Successfully created and deployed accounts");

    Ok(DeployedMonitorAccounts {
        wallet: wallet_account,
        secret_key,
        counter: counter_account,
        counter_anchor,
    })
}

/// Fetches the chain tip the creation transactions are anchored at, together with the fee faucet as
/// committed in that block when the chain charges fees.
async fn fetch_creation_anchor(
    rpc_client: &mut RpcClient,
    genesis_commitment: Word,
    charges_fees: bool,
) -> Result<(ChainState, Option<UsdcxFaucet>)> {
    let anchor = fetch_tip_chain_state(rpc_client, genesis_commitment).await?;
    let fee_faucet = if charges_fees {
        let fee_faucet_id = anchor.protocol_config.fee_asset_id().faucet_id();
        let fee_faucet = UsdcxFaucet::load_at(
            &mut rpc_client.clone(),
            fee_faucet_id,
            anchor.block_header.block_num(),
        )
        .await
        .context("failed to fetch the fee faucet's state at the reference block")?;
        Some(fee_faucet)
    } else {
        None
    };

    Ok((anchor, fee_faucet))
}

/// A fee-charging chain without a configured funding service. Permanent, so the NTX bootstrap
/// aborts the monitor instead of retrying (see `run_ntx`).
#[derive(Debug)]
pub struct UnsupportedChainError;

impl std::fmt::Display for UnsupportedChainError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "this chain charges transaction fees: configure --funding-service-url so the \
             monitor can fund its accounts",
        )
    }
}

/// Returns the funding service client on fee-charging chains, `None` on zero-fee chains.
///
/// The fee parameters belong to `reference_header`, so the caller decides which block answers
/// whether the chain charges fees.
pub fn active_fee_funding<'a>(
    reference_header: &BlockHeader,
    funding: Option<&'a FundingClient>,
) -> Result<Option<&'a FundingClient>> {
    if reference_header.fee_parameters().verification_base_fee() == 0 {
        return Ok(None);
    }
    funding.map(Some).context(UnsupportedChainError)
}

/// Returns a [`FeeFunder`] on fee-charging chains, `None` on zero-fee chains.
///
/// The funder binds the funding service client to the chain's active fee faucet ID.
pub fn active_fee_funder(
    reference_header: &BlockHeader,
    funding: Option<&FundingClient>,
    fee_faucet_id: AccountId,
) -> Result<Option<FeeFunder>> {
    let funder = active_fee_funding(reference_header, funding)?
        .map(|client| FeeFunder::new(client.clone(), fee_faucet_id));
    Ok(funder)
}

/// Fetches a public account in full (code, vault, storage with maps) plus its account-tree
/// witness at the given block.
///
/// Used for the monitor's wallet and counter accounts, whose complete state is needed to apply
/// transaction patches locally.
pub(crate) async fn fetch_public_account(
    rpc_client: &mut RpcClient,
    account_id: AccountId,
    block_num: BlockNumber,
) -> Result<(Account, AccountWitness)> {
    use miden_node_proto::generated::miden::node::v1::get_account_request::AccountDetailRequest;
    use miden_node_proto::generated::miden::node::v1::get_account_request::account_detail_request::StorageRequest;

    // Dummy commitments force the server to include code and vault data in the response.
    let dummy: miden_node_proto::generated::primitives::Word = Word::default().into();
    let request = ProtoAccountRequest {
        account_id: Some(account_id.into()),
        block_num: Some(block_num.into()),
        details: Some(AccountDetailRequest {
            code_commitment: Some(dummy.clone()),
            vault_request: Some(VaultRequest::AssetVaultCommitment(dummy)),
            storage_request: Some(StorageRequest::AllStorageMaps(true)),
        }),
    };

    let response = rpc_client
        .get_account(request)
        .await
        .with_context(|| format!("failed to fetch account {account_id}"))?
        .into_inner();
    let response =
        response.decode_and_verify().context("failed to convert the account response")?;

    let witness = response.witness;
    anyhow::ensure!(
        witness.id() == account_id,
        "account tree returned a witness for {} when {account_id} was requested",
        witness.id(),
    );

    let details = response
        .details
        .with_context(|| format!("no details returned for public account {account_id}"))?;

    let code = details.account_code.context("server did not return the account code")?;

    let vault = match details.vault_details {
        AccountVaultDetails::Assets(assets) => {
            miden_protocol::asset::AssetVault::new(&assets).context("failed to build the vault")?
        },
        AccountVaultDetails::Partial { .. } => {
            anyhow::bail!("server returned a partial vault when full contents were requested")
        },
        AccountVaultDetails::LimitExceeded => {
            anyhow::bail!("account {account_id} holds too many assets to fetch in full")
        },
    };

    // Value slots come from the header, map slots from the map details.
    let mut map_entries = HashMap::new();
    for map_detail in details.storage_details.map_details {
        let StorageMapEntries::AllEntries(entries) = map_detail.entries else {
            anyhow::bail!("storage map {} was not returned in full", map_detail.slot_name);
        };
        map_entries.insert(map_detail.slot_name, entries);
    }

    let mut slots = Vec::new();
    for slot in details.storage_details.header.slots() {
        match slot.slot_type() {
            StorageSlotType::Value => {
                slots.push(StorageSlot::with_value(slot.name().clone(), slot.value()));
            },
            StorageSlotType::Map => {
                let entries = map_entries.remove(slot.name()).with_context(|| {
                    format!("no map entries returned for storage slot {}", slot.name())
                })?;
                let map =
                    StorageMap::with_entries(entries).context("failed to build the storage map")?;
                anyhow::ensure!(
                    map.root() == slot.value(),
                    "storage map root for slot {} does not match the storage header",
                    slot.name()
                );
                slots.push(StorageSlot::with_map(slot.name().clone(), map));
            },
        }
    }
    let storage = AccountStorage::new(slots).context("failed to build the account storage")?;

    let account =
        Account::new(account_id, vault, storage, code, details.account_header.nonce(), None)
            .context("failed to build the account")?;

    // Witness and details come from one response, so a mismatch means a bad reconstruction.
    anyhow::ensure!(
        account.to_commitment() == witness.state_commitment(),
        "reconstructed account {account_id} does not match its witness at block {block_num}",
    );

    Ok((account, witness))
}

/// The immutable chain state that counter-increment transactions are anchored at.
///
/// Every increment transaction emits a note targeted at the counter account, which makes the
/// paying account's auth procedure invoke the counter account's `estimate_note_fee` through FPI.
/// The kernel authenticates the foreign account against the reference block's account root, so the
/// transaction must reference a block that already contains the counter account, and the counter
/// state fed to the executor must be the state committed in that block.
///
/// A foreign call lowers the transaction's expiration delta, so a transaction which references an
/// old block expires before the node accepts it. The anchor is therefore rebuilt at the chain tip
/// before every increment. See [`refresh_counter_anchor`].
pub struct CounterAnchor {
    /// Header of the block the increment transactions reference.
    pub block_header: BlockHeader,
    /// Chain MMR whose peaks hash to `block_header.chain_commitment()`.
    pub blockchain: PartialBlockchain,
    /// Protocol configuration committed by `block_header`.
    pub protocol_config: ProtocolConfig,
    /// The counter account exactly as committed in `block_header`.
    pub counter_account: Account,
    /// Witness proving `counter_account`'s inclusion in `block_header`'s account tree.
    pub witness: AccountWitness,
    /// The fee faucet as committed in `block_header`, with its witness. Every transaction moving
    /// the callback-enabled fee asset loads the faucet, so increments need it. `None` on zero-fee
    /// chains.
    pub fee_faucet: Option<UsdcxFaucet>,
}

/// Number of checks for a deployed account at the chain tip before giving up.
const DEPLOYMENT_CHECK_ATTEMPTS: usize = 30;

/// Delay between the checks for a deployed account.
const DEPLOYMENT_CHECK_DELAY: Duration = Duration::from_secs(1);

/// Resolve the [`CounterAnchor`] for a freshly deployed counter account.
///
/// Retries until the chain tip contains the counter account in the state `committed_counter`
/// describes, since the deployment transaction needs a block to land in first.
async fn resolve_counter_anchor(
    rpc_client: &mut RpcClient,
    committed_counter: &Account,
    genesis_commitment: Word,
    fee_faucet: Option<&UsdcxFaucet>,
) -> Result<CounterAnchor> {
    let expected_state = committed_counter.to_commitment();
    let mut last_error = None;

    for attempt in 1..=DEPLOYMENT_CHECK_ATTEMPTS {
        if attempt > 1 {
            tokio::time::sleep(DEPLOYMENT_CHECK_DELAY).await;
        }

        match try_resolve_counter_anchor(
            rpc_client,
            committed_counter,
            expected_state,
            genesis_commitment,
            fee_faucet,
        )
        .await
        {
            Ok(Some(anchor)) => {
                info!(
                    "Resolved counter FPI anchor",
                    account.id = committed_counter.id(),
                    block.number = anchor.block_header.block_num()
                );
                return Ok(anchor);
            },
            Ok(None) => debug!(
                "Counter account not yet committed in the expected state; retrying",
                account.id = committed_counter.id(),
                retry.attempt = attempt
            ),
            Err(err) => {
                debug!(
                    &err,
                    "Counter anchor resolution attempt failed; retrying",
                    account.id = committed_counter.id(),
                    retry.attempt = attempt
                );
                last_error = Some(err);
            },
        }
    }

    let reason = last_error.map_or_else(
        || "the account was never committed in the expected state".to_string(),
        |err| format!("{err:#}"),
    );
    anyhow::bail!(
        "could not resolve the FPI anchor for counter account {} within {} attempts: {reason}",
        committed_counter.id(),
        DEPLOYMENT_CHECK_ATTEMPTS
    )
}

/// Loads the wallet account from the chain once its creation transaction has committed.
///
/// Retries while the RPC does not serve the account, since the creation transaction needs a block
/// to land in first.
///
/// The wallet is read from the RPC instead of being derived from its creation patch. The patch of
/// a new public account carries the code without its procedure bodies, while the node serves the
/// executable code, and every increment calls the wallet's own procedures.
async fn load_deployed_wallet(
    rpc_client: &RpcClient,
    wallet_id: AccountId,
    genesis_commitment: Word,
) -> Result<Account> {
    (|| async {
        let mut rpc_client = rpc_client.clone();
        fetch_account_at_tip(&mut rpc_client, wallet_id, genesis_commitment).await
    })
    .retry(
        ConstantBuilder::default()
            .with_delay(DEPLOYMENT_CHECK_DELAY)
            .with_max_times(DEPLOYMENT_CHECK_ATTEMPTS - 1),
    )
    .notify(|err: &anyhow::Error, _delay: Duration| {
        debug!(err, "Wallet account not yet committed; retrying", account.id = wallet_id);
    })
    .await
    .with_context(|| {
        format!(
            "wallet account {wallet_id} was not committed within {DEPLOYMENT_CHECK_ATTEMPTS} \
             attempts"
        )
    })
}

/// Reads a public account as committed at the current chain tip.
pub async fn fetch_account_at_tip(
    rpc_client: &mut RpcClient,
    account_id: AccountId,
    genesis_commitment: Word,
) -> Result<Account> {
    let tip = fetch_tip_chain_state(rpc_client, genesis_commitment).await?;
    let (account, _witness) =
        fetch_public_account(rpc_client, account_id, tip.block_header.block_num()).await?;

    Ok(account)
}

/// Rebuilds the [`CounterAnchor`] from the state committed at the current chain tip.
pub async fn refresh_counter_anchor(
    rpc_client: &mut RpcClient,
    previous: &CounterAnchor,
    genesis_commitment: Word,
) -> Result<CounterAnchor> {
    let tip = fetch_tip_chain_state(rpc_client, genesis_commitment).await?;
    let block_num = tip.block_header.block_num();

    let (counter_account, witness) =
        fetch_public_account(rpc_client, previous.counter_account.id(), block_num).await?;

    // The kernel authenticates the faucet against the anchor block's account root, so fetch it
    // exactly as committed there.
    let fee_faucet = sync_fee_faucet(
        rpc_client,
        previous.fee_faucet.as_ref(),
        &tip.block_header,
        &tip.protocol_config,
    )
    .await?;

    Ok(CounterAnchor {
        block_header: tip.block_header,
        blockchain: tip.blockchain,
        protocol_config: tip.protocol_config,
        counter_account,
        witness,
        fee_faucet,
    })
}

/// Loads the fee faucet when needed, or syncs a copy of the previous snapshot to the new anchor.
async fn sync_fee_faucet(
    rpc_client: &mut RpcClient,
    previous: Option<&UsdcxFaucet>,
    block_header: &BlockHeader,
    protocol_config: &ProtocolConfig,
) -> Result<Option<UsdcxFaucet>> {
    if block_header.fee_parameters().verification_base_fee() == 0 {
        return Ok(None);
    }
    let faucet_id = protocol_config.fee_asset_id().faucet_id();
    let block_num = block_header.block_num();
    if let Some(previous) = previous.filter(|faucet| faucet.account_id() == faucet_id) {
        let mut faucet = previous.clone();
        faucet.sync_to(rpc_client, block_num).await?;
        Ok(Some(faucet))
    } else {
        UsdcxFaucet::load_at(rpc_client, faucet_id, block_num).await.map(Some)
    }
}

/// One [`resolve_counter_anchor`] attempt.
///
/// Returns `Ok(None)` when the chain is reachable but does not yet hold the counter account in the
/// expected state, which is the normal case while the deployment transaction is still in flight.
async fn try_resolve_counter_anchor(
    rpc_client: &mut RpcClient,
    committed_counter: &Account,
    expected_state: Word,
    genesis_commitment: Word,
    fee_faucet: Option<&UsdcxFaucet>,
) -> Result<Option<CounterAnchor>> {
    let anchor = fetch_tip_chain_state(rpc_client, genesis_commitment).await?;
    let block_header = anchor.block_header;
    let block_num = block_header.block_num();

    let witness = fetch_account_witness(rpc_client, committed_counter.id(), block_num).await?;

    // An account absent from the tree yields a witness for the requested ID whose commitment is the
    // empty word, so a plain state comparison covers "not committed yet" as well. Pin the ID too:
    // an account-ID prefix collision makes the tree return a witness for the *other* account, and
    // `MonitorDataStore` keys witnesses by the account they prove.
    if witness.id() != committed_counter.id() {
        anyhow::bail!(
            "account tree returned a witness for {} when {} was requested",
            witness.id(),
            committed_counter.id()
        );
    }

    if witness.state_commitment() != expected_state {
        return Ok(None);
    }

    // The kernel authenticates the faucet against the anchor block's account root, so fetch it
    // exactly as committed there.
    let fee_faucet =
        sync_fee_faucet(rpc_client, fee_faucet, &block_header, &anchor.protocol_config).await?;

    Ok(Some(CounterAnchor {
        block_header,
        blockchain: anchor.blockchain,
        protocol_config: anchor.protocol_config,
        counter_account: committed_counter.clone(),
        witness,
        fee_faucet,
    }))
}

/// Ensures that a transaction anchor and its protocol configuration describe the same state.
fn ensure_anchor_protocol_config_matches(
    block_header: &BlockHeader,
    protocol_config: &ProtocolConfig,
) -> Result<()> {
    let provided_commitment = protocol_config.to_commitment();
    let expected_commitment = block_header.protocol_config_commitment();
    anyhow::ensure!(
        provided_commitment == expected_commitment,
        "protocol configuration commitment {provided_commitment} does not match anchor block {} \
         commitment {expected_commitment}",
        block_header.block_num(),
    );
    Ok(())
}

/// A verified transaction anchor for one chain state.
struct ChainState {
    block_header: BlockHeader,
    protocol_config: ProtocolConfig,
    blockchain: PartialBlockchain,
}

/// Fetches the chain tip header, protocol configuration, and partial blockchain.
async fn fetch_tip_chain_state(
    rpc_client: &mut RpcClient,
    genesis_commitment: Word,
) -> Result<ChainState> {
    let response = rpc_client
        .sync_chain_mmr(SyncChainMmrRequest {
            // The MMR is seeded with the genesis block below, so the delta starts at block 1.
            current_client_block_height: BlockNumber::GENESIS.as_u32(),
            finality_level: FinalityLevel::Committed.into(),
        })
        .await
        .context("failed to sync the chain MMR")?
        .into_inner();

    decode_chain_state(response, genesis_commitment)
}

fn decode_chain_state(
    response: SyncChainMmrResponse,
    genesis_commitment: Word,
) -> Result<ChainState> {
    let tip_header: BlockHeader = response
        .block_header
        .context("sync_chain_mmr response did not include a block header")?
        // SAFETY: Deployment trusts the configured RPC for chain state. The MMR root is checked
        // against this header below. That consistency check does not authenticate the RPC.
        .decode_and_build_unchecked()
        .context("failed to build the sync target block header")?;

    let protocol_config =
        ensure_protocol_config_is_present_and_matches_header(response.protocol_config, &tip_header)
            .context("sync_chain_mmr response did not include a valid protocol configuration")?;

    let delta: MmrDelta = response
        .mmr_delta
        .context("sync_chain_mmr response did not include an MMR delta")?
        .decode_and_verify()
        .context("failed to verify the MMR delta")?;

    let mut mmr = PartialMmr::from_peaks(
        MmrPeaks::new(Forest::new(0).context("empty forest should be valid")?, Vec::new())
            .context("empty MMR peaks should be valid")?,
    );

    if tip_header.block_num() != BlockNumber::GENESIS {
        mmr.add(genesis_commitment, false)
            .context("failed to seed the MMR with the genesis block")?;
        mmr.apply(delta).context("failed to apply the MMR delta")?;
    }

    anyhow::ensure!(
        mmr.peaks().hash_peaks() == tip_header.chain_commitment(),
        "synced MMR peaks do not match the chain commitment of block {}",
        tip_header.block_num()
    );

    let blockchain = PartialBlockchain::new(mmr, Vec::new())
        .context("failed to build the partial blockchain")?;

    Ok(ChainState {
        block_header: tip_header,
        protocol_config,
        blockchain,
    })
}

/// Fetch the account-tree witness proving an account's state in the given block.
async fn fetch_account_witness(
    rpc_client: &mut RpcClient,
    account_id: AccountId,
    block_num: BlockNumber,
) -> Result<AccountWitness> {
    let request = ProtoAccountRequest {
        account_id: Some(account_id.into()),
        block_num: Some(block_num.into()),
        details: None,
    };

    let response = rpc_client
        .get_account(request)
        .await
        .context("failed to fetch the account witness")?
        .into_inner();

    let response =
        response.decode_and_verify().context("failed to convert the account response")?;

    Ok(response.witness)
}

/// Execute the counter account's genesis (creation) transaction in-memory.
///
/// Builds a [`MonitorDataStore`] over the given reference block and executes the creation
/// transaction. Does not prove or submit.
///
/// On a fee-charging chain the transaction consumes `funding_note` to pay its fee: a new
/// account's vault is empty at the prologue, and the fee is withdrawn in the epilogue, after the
/// note's assets land. The note is consumed unauthenticated; the node authenticates it at
/// submission.
pub(crate) async fn execute_counter_genesis_tx(
    counter_account: &Account,
    reference_header: BlockHeader,
    protocol_config: ProtocolConfig,
    blockchain: PartialBlockchain,
    funding_note: Option<UsdcxP2Id>,
    fee_faucet: Option<UsdcxFaucet>,
    rpc_client: RpcClient,
) -> Result<ProvableTransaction> {
    let reference_block = reference_header.block_num();
    let mut data_store = MonitorDataStore::new(
        reference_header,
        protocol_config,
        blockchain,
        rpc_client,
        CodeWitnessCache::default(),
    );
    data_store.add_account(counter_account.clone());
    // Paying the fee moves the callback-enabled asset, which loads the issuing faucet.
    if let Some(faucet) = fee_faucet {
        data_store.add_foreign_account(faucet.into_foreign_account());
    }

    let executor: TransactionExecutor<'_, '_, _, BasicAuthenticator> =
        TransactionExecutor::new(&data_store);

    // Protocol 0.17 requires every network-account transaction to have an effect before fee
    // payment. A funding note supplies this effect on fee-charging chains. Emit an empty private
    // note when the chain has no fees so that account creation also satisfies this rule.
    let tx_args = match funding_note.as_ref() {
        Some(_) => TransactionArgs::default(),
        None => counter_creation_tx_args(counter_account)?,
    };

    let input_notes = match funding_note {
        Some(note) => InputNotes::new(vec![InputNote::unauthenticated(note.into_note())])
            .context("failed to build the creation transaction's input notes")?,
        None => InputNotes::default(),
    };

    let executed_tx = executor
        .execute_provable_transaction(counter_account.id(), reference_block, input_notes, tx_args)
        .await
        .context("Failed to execute transaction")?;

    Ok(executed_tx)
}

fn counter_creation_tx_args(counter_account: &Account) -> Result<TransactionArgs> {
    let recipient = P2idNoteStorage::new(counter_account.id()).into_recipient(Word::default());
    let note = Note::new(
        NoteAssets::default(),
        PartialNoteMetadata::new(counter_account.id(), NoteType::Private),
        recipient.clone(),
    );
    let partial_note = PartialNote::from(note);
    let script = SendNotesTransactionScript::new(
        &counter_account.code_interface(),
        std::slice::from_ref(&partial_note),
    )
    .context("failed to build the counter creation transaction script")?;

    let mut tx_args = TransactionArgs::default()
        .with_tx_script_and_args(script.tx_script().clone(), script.tx_script_args());
    tx_args.add_output_note_recipient(recipient);
    Ok(tx_args)
}

/// Build a valid set of transaction inputs for a throwaway counter genesis transaction.
///
/// Used as the static payload for the remote-prover probe: it produces a real, self-consistent
/// transaction the remote prover can re-execute and prove, without depending on the network
/// transaction service or any pre-existing on-chain account. The only network access is the RPC
/// handshake plus one chain synchronization request, which supplies the complete transaction
/// anchor. Nothing is proven or submitted here.
///
/// On a fee-charging chain a faucet note is claimed and consumed to pay the fee. The transaction
/// is never submitted, so the note is never spent on-chain: one claim serves every probe run.
pub async fn build_probe_transaction_inputs(
    rpc_url: &Url,
    max_decoding_message_size: usize,
    funding: Option<&FundingClient>,
) -> Result<miden_protocol::transaction::TransactionWitness> {
    let (wallet_account, _secret_key) = create_wallet_account()?;

    let (mut rpc_client, genesis_commitment) = create_genesis_aware_rpc_client(
        rpc_url,
        Duration::from_secs(10),
        max_decoding_message_size,
    )
    .await?;
    let anchor = fetch_tip_chain_state(&mut rpc_client, genesis_commitment).await?;
    let fee_faucet_id = anchor.protocol_config.fee_asset_id().faucet_id();
    let mut funder = active_fee_funder(&anchor.block_header, funding, fee_faucet_id)?;
    let verification_base_fee = anchor.block_header.fee_parameters().verification_base_fee();
    let counter_account =
        create_counter_account(wallet_account.id(), fee_faucet_id, verification_base_fee)?;

    let funding_note = match funder.as_mut() {
        Some(funder) => {
            let note = funder
                .fund(counter_account.id(), counter_funding_amount(verification_base_fee))
                .await
                .context("failed to fund the probe's counter account")?;
            Some(note)
        },
        None => None,
    };

    let execution_anchor = fetch_tip_chain_state(&mut rpc_client, genesis_commitment).await?;
    let anchor_fee_faucet_id = execution_anchor.protocol_config.fee_asset_id().faucet_id();
    let fee_faucet = if funder.is_some() {
        Some(
            UsdcxFaucet::load_at(
                &mut rpc_client.clone(),
                anchor_fee_faucet_id,
                execution_anchor.block_header.block_num(),
            )
            .await
            .context("failed to fetch the fee faucet's state at the reference block")?,
        )
    } else {
        None
    };

    let executed_tx = Box::pin(execute_counter_genesis_tx(
        &counter_account,
        execution_anchor.block_header,
        execution_anchor.protocol_config,
        execution_anchor.blockchain,
        funding_note,
        fee_faucet,
        rpc_client,
    ))
    .await?;

    Ok(executed_tx.into())
}

/// Deploy a counter account to the network by submitting its genesis transaction via RPC.
#[expect(
    clippy::too_many_arguments,
    reason = "the arguments describe the account, its complete transaction anchor, and submission"
)]
#[instrument(name = "deploy-counter-account")]
pub async fn deploy_counter_account(
    counter_account: &Account,
    reference_header: BlockHeader,
    protocol_config: ProtocolConfig,
    blockchain: PartialBlockchain,
    funding_note: Option<UsdcxP2Id>,
    fee_faucet: Option<UsdcxFaucet>,
    submission_client: &TransactionSubmissionClient,
    prover: &LocalTransactionProver,
) -> Result<Account> {
    let executed_tx = Box::pin(execute_counter_genesis_tx(
        counter_account,
        reference_header,
        protocol_config,
        blockchain,
        funding_note,
        fee_faucet,
        submission_client.rpc_client(),
    ))
    .await?;

    let transaction_inputs = executed_tx.executed_transaction().tx_inputs().clone();

    let mut committed_counter = counter_account.clone();
    committed_counter
        .apply_patch(executed_tx.executed_transaction().account_patch())
        .context("counter creation patch should apply to the counter account")?;

    let prover = prover.clone();
    let proven_tx = spawn_blocking_in_current_span(move || prover.prove(executed_tx))
        .await
        .context("prover task panicked")?
        .context("Failed to prove transaction")?;

    submission_client.submit(&proven_tx, &transaction_inputs).await?;

    Ok(committed_counter)
}

/// Execute the wallet account's creation transaction in-memory.
///
/// Builds a [`MonitorDataStore`] over the given reference block and executes the creation
/// transaction. Does not prove or submit.
///
/// The transaction has no script. On a fee-charging chain it consumes `funding_note`, which pays
/// its fee. On a zero-fee chain it only creates the account, which is enough of an effect: the
/// wallet's signature authentication increments the nonce in every transaction.
#[expect(
    clippy::too_many_arguments,
    reason = "the arguments describe the account, its key, and its complete transaction anchor"
)]
pub(crate) async fn execute_wallet_creation_tx(
    wallet_account: &Account,
    secret_key: &SecretKey,
    reference_header: BlockHeader,
    protocol_config: ProtocolConfig,
    blockchain: PartialBlockchain,
    funding_note: Option<UsdcxP2Id>,
    fee_faucet: Option<UsdcxFaucet>,
    rpc_client: RpcClient,
) -> Result<ProvableTransaction> {
    let reference_block = reference_header.block_num();
    let fee_faucet_id = protocol_config.fee_asset_id().faucet_id();
    let mut data_store = MonitorDataStore::new(
        reference_header,
        protocol_config,
        blockchain,
        rpc_client,
        CodeWitnessCache::default(),
    );
    data_store.add_account(wallet_account.clone());
    // Paying the fee moves the callback-enabled asset, which loads the issuing faucet.
    if let Some(faucet) = fee_faucet {
        data_store.add_foreign_account(faucet.into_foreign_account());
    }

    let authenticator =
        BasicAuthenticator::new(&[AuthSecretKey::Falcon512Eidos(secret_key.clone())]);
    let executor = TransactionExecutor::new(&data_store).with_authenticator(&authenticator);

    let mut rng = EidosRandomCoin::new(Word::from(rand::random::<[u32; 4]>()));
    let (auth_args, conversion_info_preimage) = fee_conversion_auth_args(fee_faucet_id, &mut rng);
    let mut tx_args = TransactionArgs::default().with_auth_args(auth_args);
    tx_args.extend_advice_map([(auth_args, conversion_info_preimage)]);

    let input_notes = match funding_note {
        Some(note) => InputNotes::new(vec![InputNote::unauthenticated(note.into_note())])
            .context("failed to build the creation transaction's input notes")?,
        None => InputNotes::default(),
    };

    let executed_tx = executor
        .execute_provable_transaction(wallet_account.id(), reference_block, input_notes, tx_args)
        .await
        .context("Failed to execute transaction")?;

    Ok(executed_tx)
}

/// Deploy the wallet account to the network by submitting its creation transaction via RPC.
#[expect(
    clippy::too_many_arguments,
    reason = "the arguments describe the account, its complete transaction anchor, and submission"
)]
#[instrument(name = "deploy-wallet-account")]
pub async fn deploy_wallet_account(
    wallet_account: &Account,
    secret_key: &SecretKey,
    reference_header: BlockHeader,
    protocol_config: ProtocolConfig,
    blockchain: PartialBlockchain,
    funding_note: Option<UsdcxP2Id>,
    fee_faucet: Option<UsdcxFaucet>,
    submission_client: &TransactionSubmissionClient,
    prover: &LocalTransactionProver,
) -> Result<()> {
    let executed_tx = Box::pin(execute_wallet_creation_tx(
        wallet_account,
        secret_key,
        reference_header,
        protocol_config,
        blockchain,
        funding_note,
        fee_faucet,
        submission_client.rpc_client(),
    ))
    .await?;

    let transaction_inputs = executed_tx.executed_transaction().tx_inputs().clone();

    let prover = prover.clone();
    let proven_tx = spawn_blocking_in_current_span(move || prover.prove(executed_tx))
        .await
        .context("prover task panicked")?
        .context("Failed to prove transaction")?;

    submission_client.submit(&proven_tx, &transaction_inputs).await?;

    Ok(())
}

// MONITOR DATA STORE
// ================================================================================================

/// A [`DataStore`] implementation for the network monitor.
pub struct MonitorDataStore {
    accounts: HashMap<AccountId, Account>,
    foreign_accounts: HashMap<AccountId, ForeignAccount>,
    code_witnesses: CodeWitnessCache,
    rpc_client: RpcClient,
    block_header: BlockHeader,
    protocol_config: ProtocolConfig,
    partial_block_chain: PartialBlockchain,
    mast_store: TransactionMastStore,
}

impl MonitorDataStore {
    pub fn new(
        block_header: BlockHeader,
        protocol_config: ProtocolConfig,
        partial_block_chain: PartialBlockchain,
        rpc_client: RpcClient,
        code_witnesses: CodeWitnessCache,
    ) -> Self {
        Self {
            code_witnesses,
            accounts: HashMap::new(),
            foreign_accounts: HashMap::new(),
            rpc_client,
            block_header,
            protocol_config,
            partial_block_chain,
            mast_store: TransactionMastStore::new(),
        }
    }

    /// Add or replace an account in the store and load its code into the MAST store.
    pub fn add_account(&mut self, account: Account) {
        self.mast_store.load_account_code(account.code());
        self.accounts.insert(account.id(), account);
    }

    /// Register an account the transaction reaches through a foreign procedure invocation, together
    /// with the account-tree witness proving its state in the store's reference block.
    pub fn add_foreign_account(&mut self, account: ForeignAccount) {
        self.mast_store.load_account_code(account.inputs().account().code());
        self.foreign_accounts.insert(account.inputs().account().id(), account);
    }

    /// Returns a reference to the account or a standardized "unknown account" error.
    fn get_account(&self, account_id: AccountId) -> Result<&Account, DataStoreError> {
        self.accounts.get(&account_id).ok_or_else(|| DataStoreError::Other {
            error_msg: "unknown account".into(),
            source: None,
        })
    }
}

impl DataStore for MonitorDataStore {
    fn get_transaction_inputs(
        &self,
        account_id: AccountId,
        mut _block_refs: BTreeSet<BlockNumber>,
    ) -> impl FutureMaybeSend<
        Result<(PartialAccount, BlockHeader, ProtocolConfig, PartialBlockchain), DataStoreError>,
    > {
        async move {
            ensure_anchor_protocol_config_matches(&self.block_header, &self.protocol_config)
                .map_err(|err| DataStoreError::Other {
                    error_msg: err.to_string().into(),
                    source: None,
                })?;
            let account = self.get_account(account_id)?;
            let partial_account = PartialAccount::from(account);

            Ok((
                partial_account,
                self.block_header.clone(),
                self.protocol_config.clone(),
                self.partial_block_chain.clone(),
            ))
        }
    }

    fn get_storage_map_witness(
        &self,
        account_id: AccountId,
        map_root: Word,
        map_key: StorageMapKey,
    ) -> impl FutureMaybeSend<Result<StorageMapWitness, DataStoreError>> {
        async move {
            if let Some(account) = self.foreign_accounts.get(&account_id) {
                if let Some(map) =
                    account.inputs().account().storage().maps().find(|map| map.root() == map_root)
                    && let Ok(witness) = map.open(&map_key)
                {
                    return Ok(witness);
                }
                let mut rpc = self.rpc_client.clone();
                return account
                    .storage_map_witness(&mut rpc, self.block_header.block_num(), map_root, map_key)
                    .await
                    .map_err(|err| DataStoreError::Other {
                        error_msg: "failed to load foreign account storage proof".into(),
                        source: Some(err.into()),
                    });
            }
            let account = self.get_account(account_id)?;

            account
                .storage()
                .slots()
                .iter()
                .filter_map(|slot| match slot.content() {
                    StorageSlotContent::Map(map) => Some(map),
                    StorageSlotContent::Value(_) => None,
                })
                .find(|map| map.root() == map_root)
                .map(|map| map.open(&map_key))
                .ok_or_else(|| DataStoreError::Other {
                    error_msg: format!(
                        "no storage map with the requested root in account {account_id}"
                    )
                    .into(),
                    source: None,
                })
        }
    }

    fn get_foreign_account_inputs(
        &self,
        foreign_account_id: AccountId,
        _ref_block: BlockNumber,
    ) -> impl FutureMaybeSend<Result<AccountInputs, DataStoreError>> {
        async move {
            self.foreign_accounts
                .get(&foreign_account_id)
                .map(|account| account.inputs().clone())
                .ok_or_else(|| DataStoreError::Other {
                    error_msg: format!(
                        "no account witness for foreign account {foreign_account_id}"
                    )
                    .into(),
                    source: None,
                })
        }
    }

    fn get_vault_asset_witnesses(
        &self,
        account_id: AccountId,
        vault_root: Word,
        vault_keys: BTreeSet<AssetId>,
    ) -> impl FutureMaybeSend<Result<Vec<AssetWitness>, DataStoreError>> {
        async move {
            let account = self.get_account(account_id)?;

            if account.vault().root() != vault_root {
                return Err(DataStoreError::Other {
                    error_msg: "vault root mismatch".into(),
                    source: None,
                });
            }

            vault_keys
                .into_iter()
                .map(|vault_key| {
                    AssetWitness::new(account.vault().open(vault_key).into(), [vault_key]).map_err(
                        |err| DataStoreError::Other {
                            error_msg: "failed to open vault asset tree".into(),
                            source: Some(Box::new(err)),
                        },
                    )
                })
                .collect::<Result<Vec<_>, _>>()
        }
    }

    fn get_code_witnesses(
        &self,
        code_tree_root: CodeTreeRoot,
        procedure_roots: Vec<ProcedureRoot>,
    ) -> impl FutureMaybeSend<Result<Vec<CodeWitness>, DataStoreError>> {
        async move {
            self.code_witnesses
                .get_or_fetch(code_tree_root, &procedure_roots, async |missing| {
                    self.rpc_client.fetch_code_witnesses(code_tree_root, missing).await
                })
                .await
                .map_err(|err| DataStoreError::Other {
                    error_msg: "failed to fetch code witnesses".into(),
                    source: Some(err.into()),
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

    fn get_mast_forest(
        &self,
        procedure_root: ProcedureRoot,
    ) -> impl FutureMaybeSend<Result<Option<LoadedMastForest>, DataStoreError>> {
        async move { Ok(self.mast_store.get(&procedure_root.as_word())) }
    }
}

// TESTS
// ================================================================================================

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::time::Duration;

    use miden_node_proto::clients::Builder;
    use miden_node_proto::generated::miden::node::v1::SyncChainMmrResponse;
    use miden_protocol::Word;
    use miden_protocol::asset::{AssetId, FungibleAsset};
    use miden_protocol::crypto::merkle::mmr::{Forest, MmrDelta, MmrPeaks, PartialMmr};
    use miden_protocol::protocol_config::ProtocolConfig;
    use miden_protocol::transaction::PartialBlockchain;
    use miden_testing::MockChain;

    use super::{
        ACCOUNT_DEPLOYMENT_WAIT,
        DataStore,
        DeploymentWait,
        FundingClient,
        MonitorDataStore,
        active_fee_funding,
        decode_chain_state,
        ensure_protocol_config_is_present_and_matches_header,
    };
    use crate::deploy::wallet::create_wallet_account;
    use crate::status::{IncrementDetails, ServiceDetails, Status};

    /// The wait for the accounts' deployment is bounded, so the transaction checks report it
    /// without turning unhealthy.
    #[test]
    fn account_deployment_wait_is_reported_as_unknown() {
        let status = DeploymentWait::AccountDeployment.status(
            "Local Transactions",
            ServiceDetails::NtxIncrement(IncrementDetails::default()),
        );

        assert_eq!(status.status, Status::Unknown);
        assert_eq!(status.error.as_deref(), Some(ACCOUNT_DEPLOYMENT_WAIT));
    }

    /// A fee-charging chain without the funding service must fail at startup; a zero-fee chain must
    /// not fund even when the service is configured.
    #[tokio::test]
    async fn fee_funding_is_required_exactly_on_fee_charging_chains() {
        let funding = FundingClient::new(
            url::Url::parse("http://funding.invalid").expect("static URL is valid"),
            Duration::from_secs(1),
        );

        let zero_fee_chain = MockChain::builder().build().expect("chain should build");
        let active = active_fee_funding(&zero_fee_chain.genesis_block_header(), Some(&funding))
            .expect("a zero base fee needs no funding");
        assert!(active.is_none(), "no funding must happen on a zero-fee chain");

        let fee_charging_chain = MockChain::builder()
            .verification_base_fee(500)
            .build()
            .expect("chain should build");
        let genesis_header = fee_charging_chain.genesis_block_header();

        let active = active_fee_funding(&genesis_header, Some(&funding))
            .expect("a fee-charging chain with the funding service is supported");
        assert!(active.is_some(), "funding must be active on a fee-charging chain");

        let err = active_fee_funding(&genesis_header, None)
            .expect_err("a fee-charging chain without the funding service must be rejected");
        assert!(
            format!("{err:#}").contains("--funding-service-url"),
            "the error should point at the missing configuration, got: {err:#}"
        );
        // The bootstrap retry loop keys on this downcast to abort instead of retrying.
        assert!(
            err.downcast_ref::<super::UnsupportedChainError>().is_some(),
            "the missing-funding error must be typed as permanent"
        );
    }

    #[test]
    fn rpc_protocol_config_is_accepted_for_its_header() {
        let chain = MockChain::builder().build().expect("chain should build");
        let header = chain.genesis_block_header();
        let expected = chain.protocol_config().clone();

        let decoded =
            ensure_protocol_config_is_present_and_matches_header(Some((&expected).into()), &header)
                .expect("the RPC configuration matches its header");

        assert_eq!(decoded, expected);
    }

    #[test]
    fn chain_state_response_requires_protocol_config() {
        let chain = MockChain::builder().build().expect("chain should build");
        let response = SyncChainMmrResponse {
            block_range: None,
            mmr_delta: Some(
                MmrDelta {
                    forest: Forest::new(0).expect("zero is a valid forest"),
                    data: Vec::new(),
                }
                .into(),
            ),
            block_header: Some(chain.genesis_block_header().into()),
            block_signatures: Vec::new(),
            protocol_config: None,
        };

        let error = decode_chain_state(response, Word::empty())
            .err()
            .expect("a transaction anchor requires its protocol configuration");

        assert!(format!("{error:#}").contains("protocol config is missing"));
    }

    #[test]
    fn chain_state_response_rejects_an_mmr_mismatch() {
        let chain = MockChain::builder().build().expect("chain should build");
        let base = chain.genesis_block_header();
        let header = miden_protocol::block::BlockHeader::new(
            base.prev_block_commitment(),
            base.block_num(),
            Word::new([1_u32.into(), 0_u32.into(), 0_u32.into(), 0_u32.into()]),
            base.account_root(),
            base.nullifier_root(),
            base.code_tree_root(),
            base.note_root(),
            base.transactions_commitment(),
            base.validator_config().clone(),
            base.fee_parameters().clone(),
            base.protocol_config_commitment(),
            base.next_protocol_config().cloned(),
            base.timestamp(),
        );
        let response = SyncChainMmrResponse {
            block_range: None,
            mmr_delta: Some(
                MmrDelta {
                    forest: Forest::new(0).expect("zero is a valid forest"),
                    data: Vec::new(),
                }
                .into(),
            ),
            block_header: Some(header.into()),
            block_signatures: Vec::new(),
            protocol_config: Some(chain.protocol_config().into()),
        };

        let error = decode_chain_state(response, Word::empty())
            .err()
            .expect("the response MMR must match the target header");

        assert!(error.to_string().contains("synced MMR peaks do not match"));
    }

    #[tokio::test]
    async fn data_store_rejects_a_protocol_config_mismatched_with_its_anchor_header() {
        let chain = MockChain::builder().build().expect("chain should build");
        let mismatched_fee_faucet = FungibleAsset::mock_issuer();
        assert_ne!(mismatched_fee_faucet, chain.fee_faucet_id());
        let mismatched_protocol_config =
            ProtocolConfig::current(AssetId::new_fungible(mismatched_fee_faucet))
                .expect("protocol config should build");
        let anchor_header = chain.genesis_block_header();
        assert_ne!(
            mismatched_protocol_config.to_commitment(),
            anchor_header.protocol_config_commitment(),
        );

        let blockchain =
            PartialBlockchain::new(PartialMmr::from_peaks(MmrPeaks::default()), Vec::new())
                .expect("empty genesis blockchain should build");
        let (account, _) = create_wallet_account().expect("wallet should build");
        let rpc_client = Builder::new("http://127.0.0.1:0".parse().unwrap())
            .without_tls()
            .with_timeout(std::time::Duration::from_millis(100))
            .without_metadata_version()
            .without_metadata_genesis()
            .without_auth_header()
            .without_otel_context_injection()
            .connect_lazy();
        let mut data_store = MonitorDataStore::new(
            anchor_header,
            mismatched_protocol_config,
            blockchain,
            rpc_client,
            super::CodeWitnessCache::default(),
        );
        data_store.add_account(account.clone());

        let error = data_store
            .get_transaction_inputs(account.id(), BTreeSet::new())
            .await
            .expect_err("an inconsistent header/config pair must not be served");
        assert!(error.to_string().contains("protocol configuration commitment"));
    }
}
