//! Agglayer tokens checker.
//!
//! Each check reads the faucets registered in the Agglayer bridge account on Miden, the supply of
//! each faucet, and, for tokens that come from L1, the balance the bridge contract on L1 holds of
//! the token.
//!
//! A deposit or withdrawal can change either amount between reads. On an apparent deficit, the
//! monitor reads the supply at the latest Miden tip and the L1 bridge balance once more.

mod l1_bridge;
mod network_names;
mod registry;

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::time::Duration;

use alloy_primitives::Address;
use anyhow::{Context, Result};
use miden_node_proto::clients::{ForeignAccount, RpcClient};
use miden_node_proto::generated::miden::node::v1::GetBlockHeaderByNumberRequest;
use miden_node_tracing::Span;
use miden_protocol::account::AccountId;
use miden_protocol::block::BlockNumber;
use url::Url;

use self::l1_bridge::L1BridgeClient;
use self::network_names::NetworkNames;
use self::registry::{RegisteredToken, RegistryMaps};
use crate::config::MonitorConfig;
use crate::service::{Service, build_tls_client, check_span};
use crate::status::{
    AgglayerTokenDetails,
    AgglayerTokenOrigin,
    AgglayerTokenSupply,
    AgglayerTokensDetails,
    ServiceDetails,
    ServiceStatus,
};

/// Monitors the tokens bridged between L1 and Miden through the Agglayer.
pub struct AgglayerTokensService {
    rpc: RpcClient,
    l1_bridge: L1BridgeClient,
    network_names: Option<NetworkNames>,
    bridge_account_id: AccountId,
    interval: Duration,
    /// Copy of the bridge's faucet registry, synced on each check.
    registry: RegistryMaps,
    /// Faucet states from the previous check, synced to the tip to avoid downloading their code
    /// again.
    faucets: BTreeMap<AccountId, ForeignAccount>,
}

impl AgglayerTokensService {
    pub fn new(
        config: &MonitorConfig,
        bridge_account_id: AccountId,
        l1_rpc_url: Url,
        l1_bridge_address: Address,
    ) -> Self {
        Self {
            rpc: build_tls_client(
                config.rpc_url.clone(),
                config.request_timeout.into(),
                config.grpc.max_decoding_message_size.get(),
            ),
            network_names: config.agglayer_manager_address.map(|manager| {
                NetworkNames::new(l1_rpc_url.clone(), manager, config.request_timeout.into())
            }),
            l1_bridge: L1BridgeClient::new(
                l1_rpc_url,
                l1_bridge_address,
                config.request_timeout.into(),
            ),
            bridge_account_id,
            interval: config.agglayer_tokens_check_interval.into(),
            registry: RegistryMaps::default(),
            faucets: BTreeMap::new(),
        }
    }

    fn details(&self) -> AgglayerTokensDetails {
        AgglayerTokensDetails {
            bridge_account_id: self.bridge_account_id.to_hex(),
            l1_bridge_address: self.l1_bridge.address().to_string(),
            ..Default::default()
        }
    }

    /// Reads the faucet supply at a tip observed after the L1 balance read.
    async fn latest_supply(
        &mut self,
        faucet_id: AccountId,
        registry_block: BlockNumber,
    ) -> Result<AgglayerTokenSupply> {
        let tip = self
            .rpc
            .get_block_header_by_number(GetBlockHeaderByNumberRequest::default())
            .await
            .context("failed to get the latest Miden block")?
            .into_inner()
            .block_header
            .and_then(|header| header.block_num)
            .context("the node returned no tip height")?;
        let block = BlockNumber::from(tip.block_num);
        anyhow::ensure!(
            block >= registry_block,
            "Miden tip {block} is behind registry block {registry_block}"
        );
        self.read_supply(faucet_id, block).await
    }

    /// Reads the faucet's metadata and supply at `block`.
    async fn read_supply(
        &mut self,
        faucet_id: AccountId,
        block: BlockNumber,
    ) -> Result<AgglayerTokenSupply> {
        let faucet = match self.faucets.entry(faucet_id) {
            Entry::Occupied(entry) => {
                let faucet = entry.into_mut();
                faucet
                    .sync_to(&mut self.rpc, block)
                    .await
                    .context("failed to sync the faucet")?;
                faucet
            },
            Entry::Vacant(entry) => entry.insert(
                ForeignAccount::load_at(&mut self.rpc, faucet_id, block)
                    .await
                    .context("failed to load the faucet")?,
            ),
        };
        let metadata = faucet
            .fungible_faucet_metadata()
            .context("failed to read the faucet metadata")?;
        Ok(AgglayerTokenSupply {
            symbol: metadata.symbol().to_string(),
            decimals: metadata.decimals(),
            amount: metadata.token_supply().as_u64(),
        })
    }
}

impl Service for AgglayerTokensService {
    fn name(&self) -> &'static str {
        "Agglayer Tokens"
    }

    fn interval(&self) -> Duration {
        self.interval
    }

    fn initial_status(&self) -> ServiceStatus {
        ServiceStatus::unknown(self.name(), ServiceDetails::AgglayerTokens(self.details()))
    }

    fn check_span(&self) -> Span {
        check_span!(self.name(), self.l1_bridge.address())
    }

    async fn check(&mut self) -> ServiceStatus {
        let mut details = self.details();
        let registry = match self.registry.read(&mut self.rpc, self.bridge_account_id).await {
            Ok(registry) => registry,
            Err(err) => {
                return ServiceStatus::unhealthy(
                    self.name(),
                    format!("Miden bridge: {}", error_chain(&err)),
                    ServiceDetails::AgglayerTokens(details),
                );
            },
        };
        details.block_num = Some(registry.block_num.as_u32());
        details.agglayer_network_id = Some(registry.network_id);
        if let Some(names) = &mut self.network_names {
            let networks = registry
                .tokens
                .iter()
                .filter(|token| !token.is_native && !token.comes_from_l1())
                .map(|token| token.origin_network)
                .collect();
            details.origin_network_names = names.cached_names(networks);
        }
        self.faucets
            .retain(|id, _| registry.tokens.iter().any(|token| token.faucet_id == *id));

        let mut reads = Vec::with_capacity(registry.tokens.len());
        for token in registry.tokens {
            let supply = self
                .read_supply(token.faucet_id, registry.block_num)
                .await
                .map_err(|err| error_chain(&err));
            let l1_balance = if token.comes_from_l1() {
                Some(
                    self.l1_bridge
                        .balance(token.origin_token_address, token.scale)
                        .await
                        .map_err(|err| error_chain(&err)),
                )
            } else {
                None
            };
            let mut read = TokenRead { token, supply, l1_balance };
            read.confirm_deficit(async |token| {
                let supply = self.latest_supply(token.faucet_id, registry.block_num).await;
                let balance = self.l1_bridge.balance(token.origin_token_address, token.scale).await;
                (supply, balance)
            })
            .await;
            reads.push(read);
        }
        let chain_id = self.l1_bridge.chain_id().await.map_err(|err| error_chain(&err));

        tokens_status(self.name(), details, chain_id, reads)
    }
}

/// What one check read for a registered token.
struct TokenRead {
    token: RegisteredToken,
    supply: Result<AgglayerTokenSupply, String>,
    /// The L1 bridge balance, read only for tokens that come from L1.
    l1_balance: Option<Result<u128, String>>,
}

impl TokenRead {
    /// Rechecks both amounts once when the initial supply exceeds the L1 balance.
    async fn confirm_deficit(
        &mut self,
        reread: impl AsyncFnOnce(&RegisteredToken) -> (Result<AgglayerTokenSupply>, Result<u128>),
    ) {
        if let (Ok(supply), Some(Ok(balance))) = (&self.supply, &self.l1_balance)
            && u128::from(supply.amount) > *balance
        {
            let (supply, balance) = reread(&self.token).await;
            self.supply = supply
                .context("failed to confirm faucet supply")
                .map_err(|err| error_chain(&err));
            self.l1_balance =
                Some(balance.context("failed to confirm balance").map_err(|err| error_chain(&err)));
        }
    }
}

/// Builds the card status from the reads of one check.
///
/// The card is unhealthy when a read fails or when the supply of a token from L1 exceeds the
/// balance the L1 bridge holds of it.
fn tokens_status(
    name: &str,
    mut details: AgglayerTokensDetails,
    chain_id: Result<u64, String>,
    reads: Vec<TokenRead>,
) -> ServiceStatus {
    let mut problems = Vec::new();
    match chain_id {
        Ok(chain_id) => details.l1_chain_id = Some(chain_id),
        Err(err) => problems.push(format!("L1 bridge: {err}")),
    }

    for TokenRead { token, supply, l1_balance } in reads {
        let label = match &supply {
            Ok(supply) => supply.symbol.clone(),
            Err(_) => format!("faucet {}", token.faucet_id.to_hex()),
        };
        if let Err(err) = &supply {
            problems.push(format!("{label}: {err}"));
        }
        if let Some(Err(err)) = &l1_balance {
            problems.push(format!("{label}: L1 bridge: {err}"));
        }
        let l1_balance = l1_balance.and_then(Result::ok);
        if let (Ok(supply), Some(balance)) = (&supply, l1_balance)
            && u128::from(supply.amount) > balance
        {
            problems.push(format!(
                "the {label} supply of {} base units exceeds the L1 bridge balance of {balance} base units",
                supply.amount
            ));
        }

        details.tokens.push(AgglayerTokenDetails {
            faucet_id: token.faucet_id.to_hex(),
            origin: origin(&token),
            origin_token_address: token.origin_token_address.to_string(),
            supply: supply.ok(),
            l1_balance,
        });
    }

    let details = ServiceDetails::AgglayerTokens(details);
    if problems.is_empty() {
        ServiceStatus::healthy(name, details)
    } else {
        ServiceStatus::unhealthy(name, problems.join("; "), details)
    }
}

/// Formats an error and its causes, separated by `: `.
///
/// Protobuf conversion errors include their cause in their own message and also return it as the
/// source, so a cause that the previous message already contains is skipped instead of repeated.
fn error_chain(err: &anyhow::Error) -> String {
    let mut messages: Vec<String> = Vec::new();
    for cause in err.chain() {
        let message = cause.to_string();
        if !messages.last().is_some_and(|last| last.contains(&message)) {
            messages.push(message);
        }
    }
    messages.join(": ")
}

fn origin(token: &RegisteredToken) -> AgglayerTokenOrigin {
    if token.is_native {
        AgglayerTokenOrigin::Miden
    } else if token.comes_from_l1() {
        AgglayerTokenOrigin::L1
    } else {
        AgglayerTokenOrigin::Network(token.origin_network)
    }
}

// TESTS
// ================================================================================================

#[cfg(test)]
mod tests {
    use miden_node_proto::errors::ConversionError;
    use miden_protocol::testing::account_id::{
        ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET,
        ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET_1,
    };

    use super::*;
    use crate::status::Status;

    fn token(id: u128, is_native: bool, origin_network: u32) -> RegisteredToken {
        RegisteredToken {
            faucet_id: AccountId::try_from(id).unwrap(),
            is_native,
            origin_network,
            origin_token_address: Address::ZERO,
            scale: 10,
        }
    }

    fn supply(amount: u64) -> AgglayerTokenSupply {
        AgglayerTokenSupply {
            symbol: "ETH".to_string(),
            decimals: 8,
            amount,
        }
    }

    /// A token from L1 with the given supply and L1 bridge balance.
    fn from_l1(
        supply: Result<AgglayerTokenSupply, String>,
        l1_balance: Result<u128, String>,
    ) -> TokenRead {
        TokenRead {
            token: token(ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET, false, 0),
            supply,
            l1_balance: Some(l1_balance),
        }
    }

    fn status(chain_id: Result<u64, String>, reads: Vec<TokenRead>) -> ServiceStatus {
        tokens_status("Agglayer Tokens", AgglayerTokensDetails::default(), chain_id, reads)
    }

    fn tokens(status: &ServiceStatus) -> &[AgglayerTokenDetails] {
        match &status.details {
            ServiceDetails::AgglayerTokens(details) => &details.tokens,
            other => panic!("expected Agglayer tokens details, got {other:?}"),
        }
    }

    #[rstest::rstest]
    #[case::distinct_causes(
        anyhow::anyhow!("connection refused").context("failed to get the bridge account"),
        "failed to get the bridge account: connection refused"
    )]
    #[case::conversion_error_that_repeats_its_cause(
        anyhow::Error::new(
            ConversionError::message("storage commitment does not match account header")
                .context("header"),
        )
        .context("the node returned an invalid bridge account"),
        "the node returned an invalid bridge account: header: storage commitment does not match \
         account header"
    )]
    fn error_chain_lists_each_cause_once(#[case] err: anyhow::Error, #[case] expected: &str) {
        assert_eq!(error_chain(&err), expected);
    }

    #[test]
    fn covered_supplies_are_healthy() {
        let reads = vec![
            from_l1(Ok(supply(1_000)), Ok(1_000)),
            // Tokens that do not come from L1 have no L1 balance to cover them.
            TokenRead {
                token: token(ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET_1, true, 77),
                supply: Ok(supply(5_000)),
                l1_balance: None,
            },
        ];

        let status = status(Ok(11_155_111), reads);

        assert_eq!(status.status, Status::Healthy);
        let tokens = tokens(&status);
        assert_eq!(tokens[0].origin, AgglayerTokenOrigin::L1);
        assert_eq!(tokens[0].l1_balance, Some(1_000));
        assert_eq!(tokens[1].origin, AgglayerTokenOrigin::Miden);
        assert_eq!(tokens[1].l1_balance, None);
    }

    #[rstest::rstest]
    #[case::withdrawal(900, 1_000, None)]
    #[case::deposit_during_confirmation(1_200, 1_200, None)]
    #[case::still_in_deficit(
        1_001,
        990,
        Some("the ETH supply of 1001 base units exceeds the L1 bridge balance of 990 base units")
    )]
    #[tokio::test]
    async fn apparent_deficit_uses_both_confirmed_amounts(
        #[case] current: u64,
        #[case] balance: u128,
        #[case] expected_error: Option<&str>,
    ) {
        let mut read = from_l1(Ok(supply(1_100)), Ok(1_000));
        read.confirm_deficit(async |_| (Ok(supply(current)), Ok(balance))).await;
        let status = status(Ok(1), vec![read]);
        assert_eq!(status.error.as_deref(), expected_error);
        assert_eq!(
            status.status,
            if expected_error.is_some() {
                Status::Unhealthy
            } else {
                Status::Healthy
            }
        );
        assert_eq!(tokens(&status)[0].supply, Some(supply(current)));
        assert_eq!(tokens(&status)[0].l1_balance, Some(balance));
    }

    #[tokio::test]
    async fn covered_supply_needs_no_confirmation() {
        let mut read = from_l1(Ok(supply(1_000)), Ok(1_000));
        read.confirm_deficit(async |_| panic!("unexpected confirmation")).await;
        assert_eq!(status(Ok(1), vec![read]).status, Status::Healthy);
    }

    #[tokio::test]
    async fn failed_supply_confirmation_reports_a_read_failure() {
        let mut read = from_l1(Ok(supply(1_100)), Ok(1_000));
        read.confirm_deficit(async |_| (Err(anyhow::anyhow!("offline")), Ok(950))).await;
        let status = status(Ok(1), vec![read]);
        assert_eq!(status.status, Status::Unhealthy);
        let err = status.error.as_deref().unwrap();
        assert!(err.contains("failed to confirm faucet supply: offline"));
        assert!(!err.contains("exceeds"));
        assert_eq!(tokens(&status)[0].supply, None);
        assert_eq!(tokens(&status)[0].l1_balance, Some(950));
    }

    #[tokio::test]
    async fn failed_balance_confirmation_reports_a_read_failure() {
        let mut read = from_l1(Ok(supply(1_100)), Ok(1_000));
        read.confirm_deficit(async |_| (Ok(supply(1_200)), Err(anyhow::anyhow!("offline"))))
            .await;
        let status = status(Ok(1), vec![read]);
        assert_eq!(status.status, Status::Unhealthy);
        assert_eq!(
            status.error.as_deref(),
            Some("ETH: L1 bridge: failed to confirm balance: offline")
        );
        assert_eq!(tokens(&status)[0].supply, Some(supply(1_200)));
        assert_eq!(tokens(&status)[0].l1_balance, None);
    }

    #[test]
    fn failed_reads_are_unhealthy_and_keep_the_other_values() {
        let reads = vec![
            from_l1(Err("failed to load the faucet".to_string()), Ok(1_000)),
            from_l1(Ok(supply(7)), Err("HTTP 429".to_string())),
        ];

        let status = status(Err("connection refused".to_string()), reads);

        assert_eq!(status.status, Status::Unhealthy);
        let error = status.error.as_deref().unwrap();
        for expected in [
            "L1 bridge: connection refused",
            "failed to load the faucet",
            "ETH: L1 bridge: HTTP 429",
        ] {
            assert!(error.contains(expected), "expected {expected:?}, got: {error}");
        }
        let tokens = tokens(&status);
        assert_eq!(tokens[0].supply, None);
        assert_eq!(tokens[0].l1_balance, Some(1_000));
        assert_eq!(tokens[1].supply, Some(supply(7)));
        assert_eq!(tokens[1].l1_balance, None);
    }
}
