//! Network monitor configuration.
//!
//! This module contains the configuration structures and constants for the network monitor.
//! Configuration for the monitor.

use std::num::NonZeroU64;
use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

use alloy_primitives::{Address, address};
use anyhow::{Context, Result};
use clap::Parser;
use miden_protocol::account::AccountId;
use miden_protocol::crypto::dsa::ecdsa_k256_keccak::PublicKey as ValidatorPublicKey;
use url::Url;

// MONITOR CONFIGURATION CONSTANTS
// ================================================================================================

const DEFAULT_RPC_URL: &str = "http://0.0.0.0:57291";
const DEFAULT_PORT: u16 = 3000;
/// Amount of tokens, in base units, requested by each faucet check by default.
const DEFAULT_FAUCET_MINT_AMOUNT: u64 = 1_000;
/// Amount of the fee asset, in base units, requested by each wallet funding request by default.
const DEFAULT_WALLET_FUNDING_AMOUNT: NonZeroU64 = NonZeroU64::new(1_000_000).unwrap();
/// USDC on Arc mainnet and testnet, the token xReserve holds as collateral for `USDCx`.
const DEFAULT_XRESERVE_LOCAL_TOKEN: Address =
    address!("0x3600000000000000000000000000000000000000");

/// Configuration for the monitor.
///
/// This struct contains the configuration for the monitor.
#[derive(Debug, Clone, Parser)]
pub struct MonitorConfig {
    #[command(flatten)]
    pub admin: miden_node_utils::admin::AdminOptions,
    #[command(flatten)]
    pub grpc: miden_node_utils::clap::GrpcMessageSizeOptions,
    /// The URL of the RPC service.
    #[arg(
        long = "rpc-url",
        env = "MIDEN_MONITOR_RPC_URL",
        default_value = DEFAULT_RPC_URL,
        help = "The URL of the RPC service"
    )]
    pub rpc_url: Url,

    /// JSON file containing a finite pool of invitation codes for monitor accounts.
    #[arg(long = "registration-codes-file", env = "MIDEN_MONITOR_REGISTRATION_CODES_FILE")]
    pub registration_codes_file: Option<PathBuf>,

    /// The display name of the network (e.g., "Testnet", "Devnet").
    #[arg(
        long = "network-name",
        env = "MIDEN_MONITOR_NETWORK_NAME",
        default_value = "Localhost",
        help = "The display name of the network (e.g., Testnet, Devnet)"
    )]
    pub network_name: String,

    /// The URLs of the remote provers for status checking (comma-separated).
    #[arg(
        long = "remote-prover-urls",
        env = "MIDEN_MONITOR_REMOTE_PROVER_URLS",
        value_delimiter = ',',
        help = "The URLs of the remote provers for status checking (comma-separated)"
    )]
    pub remote_prover_urls: Vec<Url>,

    /// The URL of the faucet service for testing (optional).
    #[arg(
        long = "faucet-url",
        env = "MIDEN_MONITOR_FAUCET_URL",
        help = "The URL of the faucet service for testing (optional)"
    )]
    pub faucet_url: Option<Url>,

    /// The URL of the funding service (optional).
    #[arg(
        long = "funding-service-url",
        env = "MIDEN_MONITOR_FUNDING_SERVICE_URL",
        help = "The URL of the funding service (optional)"
    )]
    pub funding_service_url: Option<Url>,

    /// Timeout for a funding request to the funding service.
    #[arg(
        long = "funding-request-timeout",
        env = "MIDEN_MONITOR_FUNDING_REQUEST_TIMEOUT",
        default_value = "2m",
        value_parser = humantime::parse_duration,
        help = "Timeout for a funding request to the funding service"
    )]
    pub funding_request_timeout: Duration,

    /// Amount of the fee asset, in base units, that each wallet funding request asks for.
    #[arg(
        long = "wallet-funding-amount",
        env = "MIDEN_MONITOR_WALLET_FUNDING_AMOUNT",
        default_value_t = DEFAULT_WALLET_FUNDING_AMOUNT,
        help = "Amount of the fee asset, in base units, that each wallet funding request asks for. \
                It must not exceed the funding service's maximum request amount"
    )]
    pub wallet_funding_amount: NonZeroU64,

    /// How long a funding request may wait for delivery before the funding service card is marked
    /// unhealthy.
    ///
    /// The default matches how long the transaction cards wait for a funding note before they turn
    /// unhealthy, so the funding service card reports the cause at the same time.
    #[arg(
        long = "funding-backlog-unhealthy-after",
        env = "MIDEN_MONITOR_FUNDING_BACKLOG_UNHEALTHY_AFTER",
        default_value = "5m",
        value_parser = parse_positive_duration,
        help = "Mark the funding service unhealthy when a funding request waits for delivery longer \
                than this"
    )]
    pub funding_backlog_unhealthy_after: Duration,

    /// The interval at which to test the remote provers services.
    #[arg(
        long = "remote-prover-test-interval",
        env = "MIDEN_MONITOR_REMOTE_PROVER_TEST_INTERVAL",
        default_value = "2m",
        value_parser = parse_positive_duration,
        help = "The interval at which to test the remote provers services"
    )]
    pub remote_prover_test_interval: Duration,

    /// The interval at which to test the faucet services.
    #[arg(
        long = "faucet-test-interval",
        env = "MIDEN_MONITOR_FAUCET_TEST_INTERVAL",
        default_value = "2m",
        value_parser = parse_positive_duration,
        help = "The interval at which to test the faucet services"
    )]
    pub faucet_test_interval: Duration,

    /// Amount of tokens, in base units, that each faucet check requests.
    #[arg(
        long = "faucet-mint-amount",
        env = "MIDEN_MONITOR_FAUCET_MINT_AMOUNT",
        default_value_t = DEFAULT_FAUCET_MINT_AMOUNT,
        value_parser = clap::value_parser!(u64).range(1..),
        help = "Amount of tokens, in base units, that each faucet check requests. It must not \
                exceed the faucet's maximum claimable amount"
    )]
    pub faucet_mint_amount: u64,

    /// The interval at which to check the status of the services.
    #[arg(
        long = "status-check-interval",
        env = "MIDEN_MONITOR_STATUS_CHECK_INTERVAL",
        default_value = "3s",
        value_parser = parse_positive_duration,
        help = "The interval at which to check the status of the services"
    )]
    pub status_check_interval: Duration,

    /// The port of the monitor.
    #[arg(
        long = "port",
        short = 'p',
        env = "MIDEN_MONITOR_PORT",
        default_value_t = DEFAULT_PORT,
        help = "The port of the monitor"
    )]
    pub port: u16,

    /// Whether to disable the network transaction service checks (enabled by default). The network
    /// transaction service is a network account with a counter deployed at startup and incremented
    /// by sending a transaction to it.
    #[arg(
        long = "disable-ntx-service",
        env = "MIDEN_MONITOR_DISABLE_NTX_SERVICE",
        action = clap::ArgAction::SetTrue,
        default_value_t = false,
        help = "Whether to disable the network transaction service checks (enabled by default). The
        network transaction service is a network account with a counter deployed at startup and
        incremented by sending a transaction to it."
    )]
    pub disable_ntx_service: bool,

    /// `0x`-prefixed hex validator signing public keys trusted to attest the transaction encryption
    /// key.
    ///
    /// Accepts repeated arguments or a comma-separated list.
    /// Required when network transaction checks are enabled.
    #[arg(
        long = "validator-signing-public-key",
        env = "MIDEN_MONITOR_VALIDATOR_SIGNING_PUBLIC_KEY",
        value_delimiter = ',',
        value_name = "HEX"
    )]
    pub validator_signing_public_keys: Vec<String>,

    /// The interval at which to send the increment counter transaction.
    #[arg(
        long = "counter-increment-interval",
        env = "MIDEN_MONITOR_COUNTER_INCREMENT_INTERVAL",
        default_value = "30s",
        value_parser = parse_counter_increment_interval,
        help = "The interval at which to send the increment counter transaction (minimum 2ns)"
    )]
    pub counter_increment_interval: Duration,

    /// Maximum time to wait for the counter update after submitting a transaction.
    #[arg(
        long = "counter-latency-timeout",
        env = "MIDEN_MONITOR_COUNTER_LATENCY_TIMEOUT",
        default_value = "2m",
        value_parser = humantime::parse_duration,
        help = "Maximum time to wait for a counter update after submitting a transaction"
    )]
    pub counter_latency_timeout: Duration,

    /// Maximum allowed gap between the expected and observed counter values before the Network
    /// Transactions card is flipped to unhealthy. A small backlog while transactions are in flight
    /// is expected; this threshold guards against the network silently dropping notes.
    #[arg(
        long = "counter-pending-unhealthy-threshold",
        env = "MIDEN_MONITOR_COUNTER_PENDING_UNHEALTHY_THRESHOLD",
        default_value_t = 5,
        help = "Mark the counter card unhealthy when the gap between expected and observed values \
                stays above this threshold for several consecutive polls"
    )]
    pub counter_pending_unhealthy_threshold: u64,

    /// The timeout for the outgoing requests.
    #[arg(
        long = "request-timeout",
        env = "MIDEN_MONITOR_REQUEST_TIMEOUT",
        default_value = "10s",
        value_parser = humantime::parse_duration,
        help = "The timeout for the outgoing requests"
    )]
    pub request_timeout: Duration,

    /// The URL of the explorer service.
    #[arg(
        long = "explorer-url",
        env = "MIDEN_MONITOR_EXPLORER_URL",
        help = "The URL of the explorer service"
    )]
    pub explorer_url: Option<Url>,

    /// The URL of the note transport service.
    #[arg(
        long = "note-transport-url",
        env = "MIDEN_MONITOR_NOTE_TRANSPORT_URL",
        help = "The URL of the note transport service"
    )]
    pub note_transport_url: Option<Url>,

    /// Named validators, as repeated arguments or a comma-separated list of NAME=URL pairs.
    #[arg(
        long = "validators",
        env = "MIDEN_MONITOR_VALIDATORS",
        value_delimiter = ',',
        value_name = "NAME=URL",
        conflicts_with = "validator_url"
    )]
    pub validators: Vec<ValidatorConfig>,

    /// The URL of a single validator service. Use `--validators` to provide display names.
    #[arg(
        long = "validator-url",
        env = "MIDEN_MONITOR_VALIDATOR_URL",
        help = "The URL of the validator service"
    )]
    pub validator_url: Option<Url>,

    /// The base URL of the agglayer-monitor API.
    ///
    /// Setting it enables the Agglayer bridge E2E card, which reads `GET /v1/status` on this URL.
    #[arg(
        long = "agglayer-monitor-url",
        env = "MIDEN_MONITOR_AGGLAYER_MONITOR_URL",
        help = "The base URL of the agglayer-monitor API"
    )]
    pub agglayer_monitor_url: Option<Url>,

    /// The JSON-RPC URL of the chain that hosts the xReserve contract backing `USDCx` (Arc).
    ///
    /// Setting it together with `--xreserve-address` enables the `USDCx` bridge card. The URL is
    /// never displayed, so it may carry a provider API key.
    #[arg(
        long = "xreserve-rpc-url",
        env = "MIDEN_MONITOR_XRESERVE_RPC_URL",
        requires = "xreserve_address",
        help = "The JSON-RPC URL of the chain that hosts the xReserve contract backing USDCx (Arc)"
    )]
    pub xreserve_rpc_url: Option<Url>,

    /// The address of the xReserve contract that holds the collateral for `USDCx`.
    #[arg(
        long = "xreserve-address",
        env = "MIDEN_MONITOR_XRESERVE_ADDRESS",
        requires = "xreserve_rpc_url",
        help = "The address of the xReserve contract that holds the collateral for USDCx"
    )]
    pub xreserve_address: Option<Address>,

    /// The token that xReserve holds as collateral for `USDCx`.
    #[arg(
        long = "xreserve-local-token",
        env = "MIDEN_MONITOR_XRESERVE_LOCAL_TOKEN",
        default_value_t = DEFAULT_XRESERVE_LOCAL_TOKEN,
        help = "The token that xReserve holds as collateral for USDCx"
    )]
    pub xreserve_local_token: Address,

    /// The interval at which to check the `USDCx` bridge.
    ///
    /// It is longer than the status check interval because public RPC providers of the xReserve
    /// chain rate-limit their clients.
    #[arg(
        long = "usdcx-bridge-check-interval",
        env = "MIDEN_MONITOR_USDCX_BRIDGE_CHECK_INTERVAL",
        default_value = "30s",
        value_parser = parse_positive_duration,
        help = "The interval at which to check the USDCx bridge"
    )]
    pub usdcx_bridge_check_interval: Duration,

    /// The ID of the Agglayer bridge account on Miden, in hex.
    ///
    /// Setting it together with `--agglayer-l1-rpc-url` and `--agglayer-l1-bridge-address` enables
    /// the Agglayer bridge card.
    #[arg(
        long = "agglayer-bridge-account-id",
        env = "MIDEN_MONITOR_AGGLAYER_BRIDGE_ACCOUNT_ID",
        requires = "agglayer_l1_rpc_url",
        value_parser = AccountId::from_hex,
        help = "The ID of the Agglayer bridge account on Miden, in hex"
    )]
    pub agglayer_bridge_account_id: Option<AccountId>,

    /// The JSON-RPC URL of the L1 chain that hosts the Agglayer bridge contract.
    ///
    /// The URL is never displayed, so it may carry a provider API key.
    #[arg(
        long = "agglayer-l1-rpc-url",
        env = "MIDEN_MONITOR_AGGLAYER_L1_RPC_URL",
        requires = "agglayer_l1_bridge_address",
        hide_env_values = true,
        help = "The JSON-RPC URL of the L1 chain that hosts the Agglayer bridge contract"
    )]
    pub agglayer_l1_rpc_url: Option<Url>,

    /// The address of the Agglayer bridge contract on L1.
    ///
    /// The Agglayer bridge card shows the chain ID of `--agglayer-l1-rpc-url` and whether this
    /// contract is in emergency state.
    #[arg(
        long = "agglayer-l1-bridge-address",
        env = "MIDEN_MONITOR_AGGLAYER_L1_BRIDGE_ADDRESS",
        requires = "agglayer_bridge_account_id",
        help = "The address of the Agglayer bridge contract on L1"
    )]
    pub agglayer_l1_bridge_address: Option<Address>,

    /// The address of the Agglayer Manager contract on L1.
    ///
    /// When set, the Agglayer bridge card reads the names of the networks that tokens come from
    /// through `--agglayer-l1-rpc-url`.
    #[arg(
        long = "agglayer-manager-address",
        env = "MIDEN_MONITOR_AGGLAYER_MANAGER_ADDRESS",
        requires = "agglayer_bridge_account_id",
        help = "The address of the Agglayer Manager contract on L1"
    )]
    pub agglayer_manager_address: Option<Address>,

    /// The interval at which to check the Agglayer tokens.
    ///
    /// It is longer than the status check interval because each check reads the faucet of every
    /// bridged token from the Miden RPC.
    #[arg(
        long = "agglayer-tokens-check-interval",
        env = "MIDEN_MONITOR_AGGLAYER_TOKENS_CHECK_INTERVAL",
        default_value = "30s",
        value_parser = parse_positive_duration,
        help = "The interval at which to check the Agglayer tokens"
    )]
    pub agglayer_tokens_check_interval: Duration,

    /// Maximum time without a chain tip update before marking RPC as unhealthy.
    ///
    /// If the chain tip does not increment within this duration, the RPC service will be
    /// marked as unhealthy with a stale chain tip error.
    #[arg(
        long = "stale-chain-tip-threshold",
        env = "MIDEN_MONITOR_STALE_CHAIN_TIP_THRESHOLD",
        default_value = "1m",
        value_parser = humantime::parse_duration,
        help = "Maximum time without a chain tip update before marking RPC as unhealthy"
    )]
    pub stale_chain_tip_threshold: Duration,
}

fn parse_positive_duration(value: &str) -> Result<Duration> {
    let duration = humantime::parse_duration(value)?;
    anyhow::ensure!(!duration.is_zero(), "interval must be greater than zero");
    Ok(duration)
}

fn parse_counter_increment_interval(value: &str) -> Result<Duration> {
    let interval = parse_positive_duration(value)?;
    // The counter tracker polls at half the increment interval.
    anyhow::ensure!(
        interval >= Duration::from_nanos(2),
        "counter increment interval must be at least 2ns"
    );
    Ok(interval)
}

/// A validator endpoint identified by an operator-provided display name.
#[derive(Debug, Clone)]
pub struct ValidatorConfig {
    pub name: String,
    pub url: Url,
}

impl FromStr for ValidatorConfig {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        let (name, url) = value.split_once('=').context("expected a NAME=URL pair")?;
        let name = name.trim();
        anyhow::ensure!(!name.is_empty(), "validator name must not be empty");
        let url = Url::parse(url).context("invalid validator URL")?;
        anyhow::ensure!(
            matches!(url.scheme(), "http" | "https") && url.host_str().is_some(),
            "validator URL must use http or https and include a host"
        );
        Ok(Self { name: name.to_string(), url })
    }
}

impl MonitorConfig {
    /// Decodes the validator signing keys required by transaction submission checks.
    pub fn trusted_validator_signing_keys(&self) -> Result<Vec<ValidatorPublicKey>> {
        anyhow::ensure!(
            !self.validator_signing_public_keys.is_empty(),
            "--validator-signing-public-key is required when network transaction checks are enabled"
        );
        self.validator_signing_public_keys
            .iter()
            .map(|encoded| {
                ValidatorPublicKey::from_hex(encoded).with_context(|| {
                    format!("validator signing public key {encoded} is not a valid K256 public key")
                })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use miden_protocol::crypto::dsa::ecdsa_k256_keccak::SigningKey;
    use miden_protocol::utils::serde::Deserializable;

    use super::*;

    /// Operators can supply the registration pool through a file without exposing its codes in
    /// command-line arguments.
    #[test]
    fn accepts_registration_codes_file() {
        assert!(
            MonitorConfig::try_parse_from([
                "monitor",
                "--registration-codes-file",
                "/tmp/codes.json",
            ])
            .is_ok()
        );
    }

    /// Operators can choose how much of the fee asset the wallet requests, but not a zero amount,
    /// which would leave the wallet unable to pay fees.
    #[test]
    fn accepts_a_positive_wallet_funding_amount() {
        let config =
            MonitorConfig::try_parse_from(["monitor", "--wallet-funding-amount", "5000"]).unwrap();
        assert_eq!(config.wallet_funding_amount.get(), 5000);
        assert!(
            MonitorConfig::try_parse_from(["monitor", "--wallet-funding-amount", "0"]).is_err()
        );
    }

    /// The `USDCx` bridge card is off by default and needs both the endpoint and the contract.
    #[test]
    fn xreserve_endpoint_and_contract_are_required_together() {
        const XRESERVE: &str = "0x008888878f94C0d87defdf0B07f46B93C1934442";

        let config = MonitorConfig::try_parse_from(["monitor"]).unwrap();
        assert!(config.xreserve_rpc_url.is_none());
        assert!(config.xreserve_address.is_none());
        assert_eq!(config.xreserve_local_token, DEFAULT_XRESERVE_LOCAL_TOKEN);
        assert_eq!(config.usdcx_bridge_check_interval, Duration::from_secs(30));

        assert!(
            MonitorConfig::try_parse_from([
                "monitor",
                "--xreserve-rpc-url",
                "https://rpc.testnet.arc.io",
            ])
            .is_err()
        );
        assert!(
            MonitorConfig::try_parse_from(["monitor", "--xreserve-address", XRESERVE]).is_err()
        );

        let config = MonitorConfig::try_parse_from([
            "monitor",
            "--xreserve-rpc-url",
            "https://rpc.testnet.arc.io",
            "--xreserve-address",
            XRESERVE,
        ])
        .unwrap();
        assert_eq!(config.xreserve_address, Some(XRESERVE.parse().unwrap()));
    }

    const AGGLAYER_BRIDGE_ACCOUNT_ID: [&str; 2] =
        ["--agglayer-bridge-account-id", "0x187cabbc404359d16be94954ca9879"];
    const AGGLAYER_L1_RPC_URL: [&str; 2] =
        ["--agglayer-l1-rpc-url", "https://ethereum-sepolia-rpc.publicnode.com"];
    const AGGLAYER_L1_BRIDGE_ADDRESS: [&str; 2] =
        ["--agglayer-l1-bridge-address", "0x528e26b25a34a4a5d0dbda1d57d318153d2ed582"];
    const AGGLAYER_MANAGER_ADDRESS: [&str; 2] =
        ["--agglayer-manager-address", "0x0000000000000000000000000000000000000001"];

    /// The Agglayer bridge card is off by default.
    #[test]
    fn agglayer_tokens_card_is_off_by_default() {
        let config = MonitorConfig::try_parse_from(["monitor"]).unwrap();

        assert!(config.agglayer_bridge_account_id.is_none());
        assert!(config.agglayer_l1_rpc_url.is_none());
        assert!(config.agglayer_l1_bridge_address.is_none());
        assert!(config.agglayer_manager_address.is_none());
        assert_eq!(config.agglayer_tokens_check_interval, Duration::from_secs(30));
    }

    #[rstest::rstest]
    #[case("--remote-prover-test-interval", "1ns")]
    #[case("--faucet-test-interval", "1ns")]
    #[case("--status-check-interval", "1ns")]
    #[case("--counter-increment-interval", "2ns")]
    #[case("--usdcx-bridge-check-interval", "1ns")]
    #[case("--agglayer-tokens-check-interval", "1ns")]
    fn check_intervals_reject_zero_and_accept_the_minimum(
        #[case] flag: &str,
        #[case] minimum: &str,
    ) {
        let parse = |value| MonitorConfig::try_parse_from(["monitor", flag, value]);

        assert_eq!(parse("0s").unwrap_err().kind(), clap::error::ErrorKind::ValueValidation);
        parse(minimum).unwrap();
    }

    #[test]
    fn counter_increment_interval_rejects_one_nanosecond() {
        let err = MonitorConfig::try_parse_from(["monitor", "--counter-increment-interval", "1ns"])
            .unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::ValueValidation);
    }

    /// The Agglayer bridge card needs the bridge account, the L1 endpoint and the L1 contract.
    #[rstest::rstest]
    #[case::only_the_bridge_account(&[AGGLAYER_BRIDGE_ACCOUNT_ID])]
    #[case::only_the_l1_endpoint(&[AGGLAYER_L1_RPC_URL])]
    #[case::only_the_l1_contract(&[AGGLAYER_L1_BRIDGE_ADDRESS])]
    #[case::without_the_bridge_account(&[AGGLAYER_L1_RPC_URL, AGGLAYER_L1_BRIDGE_ADDRESS])]
    #[case::without_the_l1_endpoint(&[AGGLAYER_BRIDGE_ACCOUNT_ID, AGGLAYER_L1_BRIDGE_ADDRESS])]
    #[case::without_the_l1_contract(&[AGGLAYER_BRIDGE_ACCOUNT_ID, AGGLAYER_L1_RPC_URL])]
    #[case::only_the_manager(&[AGGLAYER_MANAGER_ADDRESS])]
    fn agglayer_tokens_settings_are_required_together(#[case] settings: &[[&str; 2]]) {
        let args = std::iter::once("monitor").chain(settings.iter().flatten().copied());

        assert!(MonitorConfig::try_parse_from(args).is_err());
    }

    /// The Agglayer Manager, which names the networks that tokens come from, is optional.
    #[rstest::rstest]
    #[case::without_the_manager(None)]
    #[case::with_the_manager(Some(AGGLAYER_MANAGER_ADDRESS))]
    fn accepts_the_agglayer_tokens_settings(#[case] manager: Option<[&str; 2]>) {
        let args = std::iter::once("monitor").chain(
            [AGGLAYER_BRIDGE_ACCOUNT_ID, AGGLAYER_L1_RPC_URL, AGGLAYER_L1_BRIDGE_ADDRESS]
                .into_iter()
                .chain(manager)
                .flatten(),
        );

        let config = MonitorConfig::try_parse_from(args).unwrap();

        assert_eq!(
            config.agglayer_bridge_account_id,
            Some(AccountId::from_hex(AGGLAYER_BRIDGE_ACCOUNT_ID[1]).unwrap())
        );
        assert_eq!(
            config.agglayer_l1_bridge_address,
            Some(AGGLAYER_L1_BRIDGE_ADDRESS[1].parse().unwrap())
        );
        assert_eq!(
            config.agglayer_manager_address,
            manager.map(|manager| manager[1].parse().unwrap())
        );
    }

    #[test]
    fn rejects_invalid_agglayer_bridge_account_ids() {
        let args = ["monitor", "--agglayer-bridge-account-id", "0x1234"]
            .into_iter()
            .chain(AGGLAYER_L1_RPC_URL)
            .chain(AGGLAYER_L1_BRIDGE_ADDRESS);

        assert!(MonitorConfig::try_parse_from(args).is_err());
    }

    #[test]
    fn rejects_invalid_xreserve_addresses() {
        for value in ["0x1234", "not-an-address"] {
            assert!(
                MonitorConfig::try_parse_from([
                    "monitor",
                    "--xreserve-rpc-url",
                    "https://rpc.testnet.arc.io",
                    "--xreserve-address",
                    value,
                ])
                .is_err()
            );
        }
    }

    #[test]
    fn accepts_named_validators_as_a_list_or_repeated_arguments() {
        for args in [
            vec!["--validators", "Miden=https://miden.example,Gateway=https://gateway.example"],
            vec![
                "--validators",
                "Miden=https://miden.example",
                "--validators",
                "Gateway=https://gateway.example",
            ],
        ] {
            let config =
                MonitorConfig::try_parse_from(["miden-network-monitor"].into_iter().chain(args))
                    .unwrap();
            assert_eq!(config.validators.len(), 2);
            assert_eq!(config.validators[0].name, "Miden");
            assert_eq!(config.validators[0].url.as_str(), "https://miden.example/");
            assert_eq!(config.validators[1].name, "Gateway");
            assert_eq!(config.validators[1].url.as_str(), "https://gateway.example/");
        }
    }

    #[test]
    fn rejects_invalid_named_validators() {
        for value in [
            "https://validator.example",
            "=https://validator.example",
            "  =https://validator.example",
            "Miden=",
            "Miden=invalid",
            "Miden=file:///tmp/validator",
        ] {
            assert!(MonitorConfig::try_parse_from(["monitor", "--validators", value]).is_err());
        }
    }

    #[test]
    fn legacy_validator_configuration_remains_supported() {
        let config = MonitorConfig::try_parse_from([
            "monitor",
            "--validator-url",
            "https://validator.example",
        ])
        .unwrap();
        assert_eq!(config.validator_url.unwrap().as_str(), "https://validator.example/");
        assert!(config.validators.is_empty());
        assert!(
            MonitorConfig::try_parse_from([
                "monitor",
                "--validator-url",
                "https://validator.example",
                "--validators",
                "Miden=https://miden.example",
            ])
            .is_err()
        );
    }

    #[test]
    fn accepts_all_configured_validator_keys() {
        let keys =
            [1, 3, 4].map(|seed| SigningKey::read_from_bytes(&[seed; 32]).unwrap().public_key());
        let encoded = keys.each_ref().map(ToString::to_string);
        for arguments in [
            vec!["--validator-signing-public-key".to_owned(), encoded.join(",")],
            encoded
                .iter()
                .flat_map(|key| ["--validator-signing-public-key".to_owned(), key.clone()])
                .collect(),
        ] {
            let config = MonitorConfig::parse_from(
                ["miden-network-monitor".to_owned()].into_iter().chain(arguments),
            );
            assert_eq!(config.trusted_validator_signing_keys().unwrap(), keys);
        }
    }

    #[test]
    fn rejects_missing_or_invalid_validator_keys() {
        let missing = MonitorConfig::parse_from(["miden-network-monitor"]);
        assert!(missing.trusted_validator_signing_keys().is_err());

        for key in ["not-hex", "00"] {
            let config = MonitorConfig::parse_from([
                "miden-network-monitor",
                "--validator-signing-public-key",
                key,
            ]);
            assert!(config.trusted_validator_signing_keys().is_err());
        }
    }
}
