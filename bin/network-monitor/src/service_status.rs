//! Service status types and constructors for the network monitor.
//!
//! This module defines the data model for service health reporting: the [`ServiceStatus`] struct
//! with its builder methods, the [`ServiceDetails`] enum covering all monitored service types,
//! and the corresponding detail structs.

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use miden_node_proto::generated as proto;
use miden_node_proto::generated::miden::node::v1::{BlockProducerStatus, StatusResponse};
use miden_node_tracing::warn;
use miden_protocol::Word;
use serde::{Deserialize, Serialize};

use crate::faucet::FaucetTestDetails;
use crate::funding_service::FundingStatusResponse;
use crate::remote_prover::{ProofType, ProverTestDetails};

// STATUS
// ================================================================================================

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub enum Status {
    Healthy,
    Unhealthy,
    #[default]
    Unknown,
}

impl From<String> for Status {
    fn from(value: String) -> Self {
        match value.as_str() {
            "HEALTHY" | "connected" => Status::Healthy,
            "UNHEALTHY" | "disconnected" => Status::Unhealthy,
            _ => Status::Unknown,
        }
    }
}

impl From<proto::miden::remote_prover::v1::WorkerHealthStatus> for Status {
    fn from(value: proto::miden::remote_prover::v1::WorkerHealthStatus) -> Self {
        match value {
            proto::miden::remote_prover::v1::WorkerHealthStatus::Unknown => Status::Unknown,
            proto::miden::remote_prover::v1::WorkerHealthStatus::Healthy => Status::Healthy,
            proto::miden::remote_prover::v1::WorkerHealthStatus::Unhealthy => Status::Unhealthy,
        }
    }
}

// SERVICE STATUS
// ================================================================================================

/// Status of a service.
///
/// This struct contains the status of a service, the last time it was checked, and any errors that
/// occurred. It also contains the details of the service, which is a union of the details of the
/// service.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceStatus {
    pub name: String,
    pub status: Status,
    pub last_checked: u64,
    pub error: Option<String>,
    pub details: ServiceDetails,
}

impl ServiceStatus {
    /// Creates a healthy service status with the current timestamp.
    pub fn healthy(name: impl Into<String>, details: ServiceDetails) -> Self {
        Self {
            name: name.into(),
            status: Status::Healthy,
            last_checked: current_unix_timestamp_secs(),
            error: None,
            details,
        }
    }

    /// Creates an unhealthy service status with the current timestamp and an error message.
    #[expect(clippy::needless_pass_by_value)]
    pub fn unhealthy(
        name: impl Into<String>,
        error: impl ToString,
        details: ServiceDetails,
    ) -> Self {
        Self {
            name: name.into(),
            status: Status::Unhealthy,
            last_checked: current_unix_timestamp_secs(),
            error: Some(error.to_string()),
            details,
        }
    }

    /// Creates an unknown service status with the current timestamp.
    pub fn unknown(name: impl Into<String>, details: ServiceDetails) -> Self {
        Self {
            name: name.into(),
            status: Status::Unknown,
            last_checked: current_unix_timestamp_secs(),
            error: None,
            details,
        }
    }

    /// Creates an unhealthy service status with [`ServiceDetails::Error`] details.
    #[expect(clippy::needless_pass_by_value)]
    pub fn error(name: impl Into<String>, error: impl ToString) -> Self {
        Self {
            name: name.into(),
            status: Status::Unhealthy,
            last_checked: current_unix_timestamp_secs(),
            error: Some(error.to_string()),
            details: ServiceDetails::Error,
        }
    }

    /// Overrides the `last_checked` timestamp on an existing status.
    ///
    /// Useful when composing a new status from pre-existing data where we want to preserve the
    /// original check timestamp instead of using the moment of construction.
    #[must_use]
    pub fn with_last_checked(mut self, ts: u64) -> Self {
        self.last_checked = ts;
        self
    }
}

// SERVICE DETAILS
// ================================================================================================

/// Details of a service.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ServiceDetails {
    RpcStatus(RpcStatusDetails),
    RemoteProverStatus(RemoteProverDetails),
    FaucetTest(FaucetTestDetails),
    FundingStatus(FundingStatusDetails),
    NtxIncrement(IncrementDetails),
    NtxTracking(CounterTrackingDetails),
    ExplorerStatus(ExplorerStatusDetails),
    NoteTransportStatus(NoteTransportStatusDetails),
    ValidatorStatus(ValidatorStatusDetails),
    AgglayerStatus(AgglayerStatusDetails),
    UsdcxBridge(UsdcxBridgeDetails),
    AgglayerTokens(AgglayerTokensDetails),
    Error,
}

/// Remote prover status combined with its most recent test result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteProverDetails {
    pub status: RemoteProverStatusDetails,
    pub test: Option<ProverTestOutcome>,
}

/// Most recent outcome of a remote prover test task.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProverTestOutcome {
    pub details: ProverTestDetails,
    pub status: Status,
    /// Error message from the most recent test attempt; `None` when the last attempt succeeded.
    pub error: Option<String>,
}

/// Details of the increment service.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct IncrementDetails {
    /// Number of successful counter increments.
    pub success_count: u64,
    /// Number of failed counter increments.
    pub failure_count: u64,
    /// Last transaction ID (if available).
    pub last_tx_id: Option<String>,
    /// Last measured latency in blocks from submission to state update.
    pub last_latency_blocks: Option<u32>,
    /// The wallet's fee-asset balance in base units; `None` on zero-fee chains.
    pub fee_balance: Option<u64>,
    /// Error from the most recent faucet top-up attempt; `None` when it succeeded or none was
    /// needed.
    pub fee_topup_error: Option<String>,
}

/// Details about an in-flight latency measurement.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PendingLatencyDetails {
    /// Block height returned when the transaction was submitted.
    pub submit_height: u32,
    /// Counter value we expect to see once the transaction is applied.
    pub target_value: u64,
}

/// Details of the counter tracking service.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CounterTrackingDetails {
    /// Current counter value observed on-chain (if available).
    pub current_value: Option<u64>,
    /// Expected counter value based on successful increments sent.
    pub expected_value: Option<u64>,
    /// Last time the counter value was successfully updated.
    pub last_updated: Option<u64>,
    /// Number of pending increments (expected - current).
    pub pending_increments: Option<u64>,
}

/// Details of the explorer service.
///
/// The `total_*` counters are network-wide totals sourced from the explorer's `overviewStats`
/// query, not per-block counts. `block_number`, `timestamp` and the commitments are still
/// taken from the latest block so that tip-drift against the RPC can be detected.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ExplorerStatusDetails {
    pub block_number: u64,
    pub timestamp: u64,
    pub total_transactions: u64,
    pub total_nullifiers: u64,
    pub total_notes: u64,
    pub total_account_updates: u64,
    pub block_commitment: String,
    pub chain_commitment: String,
    pub proof_commitment: String,
}

/// Details of the note transport service.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct NoteTransportStatusDetails {
    pub url: String,
}

/// Details of the validator service.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ValidatorStatusDetails {
    pub url: String,
    pub version: String,
    pub chain_tip: u32,
    pub validated_transactions_count: u64,
    pub signed_blocks_count: u64,
}

/// The funding endpoint and its latest successful response, if the current check succeeded.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FundingStatusDetails {
    pub url: String,
    pub status: Option<FundingStatusResponse>,
}

/// Details of the Agglayer bridge, as reported by the agglayer-monitor status endpoint.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AgglayerStatusDetails {
    pub url: String,
    /// Reason for the overall status. The agglayer-monitor sets no reason when it is healthy.
    pub reason_code: Option<String>,
    pub runner_status: String,
    pub heartbeat_at: u64,
    /// Bridge-in route, from L1 to Miden.
    pub inbound: AgglayerDirectionDetails,
    /// Bridge-out route, from Miden to L1.
    pub outbound: AgglayerDirectionDetails,
}

/// Latest E2E test results for one bridge direction.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AgglayerDirectionDetails {
    pub status: Status,
    pub reason_code: Option<String>,
    pub last_success_at: Option<u64>,
    pub last_success_duration_ms: Option<u64>,
    pub last_failure_at: Option<u64>,
    pub last_failure_code: Option<String>,
    /// Phase of the run that is in progress, if there is one.
    pub current_phase: Option<String>,
    pub success_count: u64,
    pub failure_count: u64,
}

// USDCX BRIDGE DETAILS
// ================================================================================================

/// State of the `USDCx` bridge, read from the Miden faucet and from the xReserve contract.
///
/// Each section holds what the latest check could read, so an unhealthy card still shows the
/// sources that answered.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct UsdcxBridgeDetails {
    /// Address of the xReserve contract.
    pub xreserve_address: String,
    pub faucet: Option<UsdcxFaucetDetails>,
    pub xreserve: Option<XReserveDetails>,
    pub activity: Option<UsdcxActivityDetails>,
    /// Error from the latest activity sync.
    ///
    /// Activity is informational, so this error does not change the card status.
    pub activity_error: Option<String>,
}

/// `USDCx` faucet state at a Miden block.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UsdcxFaucetDetails {
    pub faucet_id: String,
    /// Block at which the faucet state was read.
    pub block_num: u32,
    pub symbol: String,
    pub decimals: u8,
    /// Amount the faucet has minted and not burned, in base units.
    pub circulating_supply: u64,
    /// Whether the faucet is paused, which stops both mints and burns.
    pub paused: bool,
    /// Circle domain that identifies this network in xReserve.
    pub circle_domain: u32,
}

/// xReserve state for the faucet's Circle domain.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct XReserveDetails {
    pub chain_id: u64,
    /// Collateral held for the domain, in base units of the collateral token.
    pub collateral: u64,
    pub collateral_decimals: u8,
    /// Whether the whole contract is paused, which stops deposits and withdrawals for every domain.
    pub paused: bool,
    pub deposits_paused: bool,
    pub withdrawals_paused: bool,
}

/// Bridge transactions of the `USDCx` faucet in the last 24 hours of chain time.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UsdcxActivityDetails {
    pub deposits_24h: u64,
    pub withdrawals_24h: u64,
    /// Most recent bridge event seen, kept after it leaves the 24-hour window.
    pub latest: Option<UsdcxBridgeEvent>,
    /// Last block included in the counts.
    pub synced_to: u32,
    /// Chain tip when the counts were last updated.
    pub chain_tip: u32,
}

/// A deposit or withdrawal processed by the `USDCx` faucet.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UsdcxBridgeEvent {
    pub kind: UsdcxBridgeEventKind,
    pub block_num: u32,
    pub timestamp: u64,
    pub transaction_id: String,
}

/// Direction of a `USDCx` bridge event, from the point of view of Miden.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum UsdcxBridgeEventKind {
    /// A deposit on the xReserve chain was minted on Miden.
    Deposit,
    /// `USDCx` was burned on Miden to withdraw on the xReserve chain.
    Withdrawal,
}

// AGGLAYER TOKENS DETAILS
// ================================================================================================

/// Tokens bridged through the Agglayer, read from the faucets registered in the Miden bridge account
/// and from the bridge contract on L1.
///
/// The card keeps what the latest check could read, so an unhealthy card still shows the tokens
/// that answered.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AgglayerTokensDetails {
    pub bridge_account_id: String,
    /// Network ID stored in the Miden bridge account.
    pub agglayer_network_id: Option<u32>,
    pub l1_bridge_address: String,
    /// Block at which the bridge registry was read, or `None` if it could not be read.
    pub block_num: Option<u32>,
    pub l1_chain_id: Option<u64>,
    /// Names published by the rollup contracts registered with the Agglayer Manager.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub origin_network_names: BTreeMap<u32, String>,
    /// Faucets registered in the bridge, ordered by faucet ID.
    pub tokens: Vec<AgglayerTokenDetails>,
}

/// A faucet registered in the Agglayer bridge and the amounts of its token on Miden and L1.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgglayerTokenDetails {
    pub faucet_id: String,
    pub origin: AgglayerTokenOrigin,
    /// Address of the token on its origin network.
    pub origin_token_address: String,
    /// Faucet metadata and supply, or `None` if the faucet could not be read.
    pub supply: Option<AgglayerTokenSupply>,
    /// Balance of the token held by the L1 bridge contract, in base units of the faucet.
    ///
    /// Only tokens that come from L1 have one. It is `None` for them if it could not be read.
    pub l1_balance: Option<u128>,
}

/// Network a bridged token comes from.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum AgglayerTokenOrigin {
    L1,
    /// The token is native to Miden and the bridge locks it instead of burning it.
    Miden,
    /// Another network connected to the Agglayer, identified by its Agglayer network ID.
    Network(u32),
}

/// Metadata and supply of an Agglayer faucet at a Miden block.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgglayerTokenSupply {
    pub symbol: String,
    pub decimals: u8,
    /// Amount the faucet has minted and not burned, in base units.
    pub amount: u64,
}

// RPC STATUS DETAILS
// ================================================================================================

/// Details of an RPC service.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcStatusDetails {
    /// The URL of the RPC service (used by the frontend for gRPC-Web probing).
    pub url: String,
    pub version: String,
    pub genesis_commitment: Option<String>,
    pub chain_tip: u32,
    pub block_producer_status: Option<BlockProducerStatusDetails>,
}

/// Details of a store service.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoreStatusDetails {
    pub version: String,
    pub status: Status,
    pub chain_tip: u32,
}

/// Details of a block producer service.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockProducerStatusDetails {
    pub version: String,
    pub status: Status,
    /// The block producer's current view of the chain tip height.
    pub chain_tip: u32,
    /// Mempool statistics for this block producer; `None` when the node did not report them.
    pub mempool: Option<MempoolStatusDetails>,
}

/// Details about the block producer's mempool.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MempoolStatusDetails {
    /// Number of transactions that have not yet been committed.
    pub uncommitted_transactions: u64,
    /// Number of transactions currently in the mempool waiting to be batched.
    pub unbatched_transactions: u64,
    /// Number of batches currently being proven.
    pub proposed_batches: u64,
    /// Number of proven batches waiting for block inclusion.
    pub proven_batches: u64,
}

// REMOTE PROVER STATUS DETAILS
// ================================================================================================

/// Details of a remote prover service.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteProverStatusDetails {
    pub url: String,
    pub version: String,
    pub supported_proof_type: ProofType,
    pub workers: Vec<WorkerStatusDetails>,
}

/// Details of a worker service.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerStatusDetails {
    pub name: String,
    pub version: String,
    pub status: Status,
}

// NETWORK STATUS
// ================================================================================================

/// Status of the entire network, aggregating all service statuses.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkStatus {
    pub services: Vec<ServiceStatus>,
    pub last_updated: u64,
    pub monitor_version: String,
    pub network_name: String,
}

// FROM IMPLEMENTATIONS
// ================================================================================================

impl From<BlockProducerStatus> for BlockProducerStatusDetails {
    fn from(value: BlockProducerStatus) -> Self {
        // Mempool statistics are a message field, hence optional on the wire; a node version that
        // omits them must not bring the checker down.
        let mempool = value.mempool_stats.map(|stats| MempoolStatusDetails {
            uncommitted_transactions: stats.uncommitted_transactions,
            unbatched_transactions: stats.unbatched_transactions,
            proposed_batches: stats.proposed_batches,
            proven_batches: stats.proven_batches,
        });

        Self {
            version: value.version,
            status: value.status.into(),
            chain_tip: value.chain_tip,
            mempool,
        }
    }
}

impl From<proto::miden::remote_prover::v1::ProxyWorkerStatus> for WorkerStatusDetails {
    fn from(value: proto::miden::remote_prover::v1::ProxyWorkerStatus) -> Self {
        // An out-of-range discriminant (e.g. from a newer prover version) degrades to Unknown
        // instead of panicking the checker task.
        let status = proto::miden::remote_prover::v1::WorkerHealthStatus::try_from(value.status)
            .map_or_else(
                |_| {
                    warn!(
                        "Unknown worker health status discriminant",
                        worker.status.raw = value.status,
                        worker.name = value.name.as_str()
                    );
                    Status::Unknown
                },
                Status::from,
            );

        Self {
            name: value.name,
            version: value.version,
            status,
        }
    }
}

impl RemoteProverStatusDetails {
    pub fn from_proxy_status(
        status: proto::miden::remote_prover::v1::ProxyStatusResponse,
        url: String,
    ) -> Self {
        // An out-of-range discriminant (e.g. from a newer prover version) degrades to Unknown
        // instead of panicking the checker task.
        let proof_type =
            proto::miden::remote_prover::v1::ProofType::try_from(status.supported_proof_type)
                .map_or_else(
                    |_| {
                        warn!(
                            "Unknown supported proof type discriminant",
                            prover.proof_type.raw = status.supported_proof_type
                        );
                        ProofType::Unknown
                    },
                    ProofType::from,
                );

        let workers: Vec<WorkerStatusDetails> =
            status.workers.into_iter().map(WorkerStatusDetails::from).collect();

        Self {
            url,
            version: status.version,
            supported_proof_type: proof_type,
            workers,
        }
    }
}

impl RpcStatusDetails {
    /// Creates `RpcStatusDetails` from a gRPC `StatusResponse` and the configured URL.
    pub fn from_rpc_status(status: StatusResponse, url: String) -> Self {
        let genesis_commitment = status.genesis_commitment.as_ref().and_then(|genesis| {
            Word::try_from(genesis)
                .inspect_err(|err| {
                    warn!(err, "Invalid genesis commitment in RPC status");
                })
                .ok()
                .map(|genesis| genesis.to_hex())
        });

        Self {
            url,
            version: status.version,
            genesis_commitment,
            chain_tip: status.chain_tip,
            block_producer_status: status.block_producer.map(BlockProducerStatusDetails::from),
        }
    }
}

// UTILITIES
// ================================================================================================

/// Gets the current Unix timestamp in seconds.
///
/// This function is infallible - if the system time is somehow before Unix epoch
/// (extremely unlikely), it returns 0.
pub fn current_unix_timestamp_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_else(|_| Duration::from_secs(0))
        .as_secs()
}

// TESTS
// ================================================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn block_producer_status_without_mempool_stats_does_not_panic() {
        let proto_status = BlockProducerStatus {
            version: "1.0.0".to_string(),
            status: "HEALTHY".to_string(),
            chain_tip: 7,
            mempool_stats: None,
        };
        let details = BlockProducerStatusDetails::from(proto_status);
        assert!(details.mempool.is_none());
        assert_eq!(details.status, Status::Healthy);
        assert_eq!(details.chain_tip, 7);
    }

    #[test]
    fn worker_status_with_unknown_discriminant_degrades_to_unknown() {
        let proto_status = proto::miden::remote_prover::v1::ProxyWorkerStatus {
            name: "worker-1".to_string(),
            version: "1.0".to_string(),
            status: 99,
        };
        let details = WorkerStatusDetails::from(proto_status);
        assert_eq!(details.status, Status::Unknown);
        assert_eq!(details.name, "worker-1");
    }

    #[test]
    fn proxy_status_with_unknown_proof_type_degrades_to_unknown() {
        let proto_status = proto::miden::remote_prover::v1::ProxyStatusResponse {
            version: "1.0".to_string(),
            supported_proof_type: 99,
            workers: vec![proto::miden::remote_prover::v1::ProxyWorkerStatus {
                name: "worker-1".to_string(),
                version: "1.0".to_string(),
                status: proto::miden::remote_prover::v1::WorkerHealthStatus::Healthy.into(),
            }],
        };
        let details = RemoteProverStatusDetails::from_proxy_status(proto_status, "url".to_string());
        assert!(matches!(details.supported_proof_type, ProofType::Unknown));
        assert_eq!(details.workers.len(), 1);
        assert_eq!(details.workers[0].status, Status::Healthy);
    }

    #[test]
    fn rpc_status_genesis_commitment_is_hex_encoded() {
        let genesis = Word::from([1, 2, 3, 4u32]);
        let proto_status = StatusResponse {
            version: "1.0".to_string(),
            genesis_commitment: Some(genesis.into()),
            chain_tip: 7,
            block_producer: None,
        };
        let details = RpcStatusDetails::from_rpc_status(proto_status, "url".to_string());
        assert_eq!(details.genesis_commitment, Some(genesis.to_hex()));
    }

    #[test]
    fn rpc_status_with_malformed_genesis_commitment_omits_it() {
        let proto_status = StatusResponse {
            version: "1.0".to_string(),
            genesis_commitment: Some(proto::primitives::Word { encoded: vec![1, 2, 3] }),
            chain_tip: 7,
            block_producer: None,
        };
        let details = RpcStatusDetails::from_rpc_status(proto_status, "url".to_string());
        assert!(details.genesis_commitment.is_none());
    }
}
