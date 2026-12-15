//! Agglayer tokens checker.
//!
//! Each check reads the faucets registered in the Agglayer bridge account on Miden and the supply of
//! each faucet, then the chain ID and emergency state of the bridge contract on L1.

mod l1_bridge;
mod network_names;
mod registry;

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::time::Duration;

use alloy_primitives::Address;
use anyhow::{Context, Result};
use miden_node_proto::clients::{ForeignAccount, RpcClient};
use miden_node_tracing::instrument;
use miden_protocol::account::AccountId;
use miden_protocol::block::BlockNumber;
use url::Url;

use self::l1_bridge::L1BridgeClient;
use self::network_names::NetworkNames;
use self::registry::{RegisteredToken, RegistryMaps};
use crate::config::MonitorConfig;
use crate::service::{Service, build_tls_client};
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
                config.request_timeout,
                config.grpc.max_decoding_message_size.get(),
            ),
            network_names: config.agglayer_manager_address.map(|manager| {
                NetworkNames::new(l1_rpc_url.clone(), manager, config.request_timeout)
            }),
            l1_bridge: L1BridgeClient::new(l1_rpc_url, l1_bridge_address, config.request_timeout),
            bridge_account_id,
            interval: config.agglayer_tokens_check_interval,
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

    #[instrument(name = "check_status")]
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
            reads.push(TokenRead { token, supply });
        }
        let l1 = L1BridgeRead {
            chain_id: self.l1_bridge.chain_id().await.map_err(|err| error_chain(&err)),
            emergency_state: self
                .l1_bridge
                .emergency_state()
                .await
                .map_err(|err| error_chain(&err)),
        };

        tokens_status(self.name(), details, l1, reads)
    }
}

/// What one check read for a registered token.
struct TokenRead {
    token: RegisteredToken,
    supply: Result<AgglayerTokenSupply, String>,
}

/// What one check read from the bridge contract on L1.
struct L1BridgeRead {
    chain_id: Result<u64, String>,
    emergency_state: Result<bool, String>,
}

/// Builds the card status from the reads of one check.
///
/// The card is unhealthy when a read fails or when the L1 bridge is in emergency state.
fn tokens_status(
    name: &str,
    mut details: AgglayerTokensDetails,
    l1: L1BridgeRead,
    reads: Vec<TokenRead>,
) -> ServiceStatus {
    let mut problems = Vec::new();
    match l1.chain_id {
        Ok(chain_id) => details.l1_chain_id = Some(chain_id),
        Err(err) => problems.push(format!("L1 bridge: {err}")),
    }
    match l1.emergency_state {
        Ok(emergency_state) => {
            details.l1_emergency_state = Some(emergency_state);
            if emergency_state {
                problems
                    .push("the L1 bridge is in emergency state; bridging is paused".to_string());
            }
        },
        Err(err) => problems.push(format!("L1 bridge: {err}")),
    }

    for TokenRead { token, supply } in reads {
        if let Err(err) = &supply {
            problems.push(format!("faucet {}: {err}", token.faucet_id.to_hex()));
        }
        details.tokens.push(AgglayerTokenDetails {
            faucet_id: token.faucet_id.to_hex(),
            origin: origin(&token),
            origin_token_address: token.origin_token_address.to_string(),
            supply: supply.ok(),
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
        }
    }

    fn supply(amount: u64) -> AgglayerTokenSupply {
        AgglayerTokenSupply {
            symbol: "ETH".to_string(),
            decimals: 8,
            amount,
        }
    }

    /// An L1 bridge on Sepolia with the given emergency state.
    fn l1(emergency_state: bool) -> L1BridgeRead {
        L1BridgeRead {
            chain_id: Ok(11_155_111),
            emergency_state: Ok(emergency_state),
        }
    }

    /// A token from L1 and a token native to Miden, with the given supply reads.
    fn reads(
        from_l1: Result<AgglayerTokenSupply, String>,
        native: Result<AgglayerTokenSupply, String>,
    ) -> Vec<TokenRead> {
        vec![
            TokenRead {
                token: token(ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET, false, 0),
                supply: from_l1,
            },
            TokenRead {
                token: token(ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET_1, true, 77),
                supply: native,
            },
        ]
    }

    fn status(l1: L1BridgeRead, reads: Vec<TokenRead>) -> ServiceStatus {
        tokens_status("Agglayer Tokens", AgglayerTokensDetails::default(), l1, reads)
    }

    fn details(status: &ServiceStatus) -> &AgglayerTokensDetails {
        match &status.details {
            ServiceDetails::AgglayerTokens(details) => details,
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
    fn successful_reads_are_healthy_and_show_every_supply() {
        let status = status(l1(false), reads(Ok(supply(1_000)), Ok(supply(5_000))));

        assert_eq!(status.status, Status::Healthy);
        assert_eq!(status.error, None);
        let details = details(&status);
        assert_eq!(details.l1_chain_id, Some(11_155_111));
        assert_eq!(details.l1_emergency_state, Some(false));
        assert_eq!(details.tokens[0].origin, AgglayerTokenOrigin::L1);
        assert_eq!(details.tokens[0].supply, Some(supply(1_000)));
        assert_eq!(details.tokens[1].origin, AgglayerTokenOrigin::Miden);
        assert_eq!(details.tokens[1].supply, Some(supply(5_000)));
    }

    #[test]
    fn emergency_state_is_unhealthy() {
        let status = status(l1(true), reads(Ok(supply(1_000)), Ok(supply(5_000))));

        assert_eq!(status.status, Status::Unhealthy);
        assert_eq!(
            status.error.as_deref(),
            Some("the L1 bridge is in emergency state; bridging is paused")
        );
        assert_eq!(details(&status).l1_emergency_state, Some(true));
        assert_eq!(details(&status).tokens[0].supply, Some(supply(1_000)));
    }

    #[test]
    fn failed_supply_read_is_unhealthy_and_keeps_the_other_supplies() {
        let status =
            status(l1(false), reads(Err("failed to load the faucet".into()), Ok(supply(7))));

        assert_eq!(status.status, Status::Unhealthy);
        assert!(status.error.as_deref().unwrap().contains("failed to load the faucet"));
        let tokens = &details(&status).tokens;
        assert_eq!(tokens[0].supply, None);
        assert_eq!(tokens[1].supply, Some(supply(7)));
    }

    #[test]
    fn failed_l1_reads_are_unhealthy_and_keep_the_supplies() {
        let l1 = L1BridgeRead {
            chain_id: Err("connection refused".to_string()),
            emergency_state: Err("HTTP 429".to_string()),
        };

        let status = status(l1, reads(Ok(supply(1_000)), Ok(supply(5_000))));

        assert_eq!(status.status, Status::Unhealthy);
        let error = status.error.as_deref().unwrap();
        for expected in ["L1 bridge: connection refused", "L1 bridge: HTTP 429"] {
            assert!(error.contains(expected), "expected {expected:?}, got: {error}");
        }
        let details = details(&status);
        assert_eq!(details.l1_chain_id, None);
        assert_eq!(details.l1_emergency_state, None);
        assert_eq!(details.tokens[0].supply, Some(supply(1_000)));
        assert_eq!(details.tokens[1].supply, Some(supply(5_000)));
    }
}
