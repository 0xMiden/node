//! Compares each imported token's faucet supply with the balance Agglayer credits to Miden.

mod network_balance;
mod network_names;
mod registry;

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::time::Duration;

use anyhow::{Context, Result};
use miden_node_proto::clients::{ForeignAccount, RpcClient};
use miden_node_tracing::instrument;
use miden_protocol::account::AccountId;
use miden_protocol::block::BlockNumber;
use url::Url;

use self::network_balance::{NetworkBalanceClient, NetworkBalances};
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

/// Monitors the token faucets registered in Miden's Agglayer bridge.
pub struct AgglayerTokensService {
    rpc: RpcClient,
    network_balances: NetworkBalanceClient,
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
    pub fn new(config: &MonitorConfig, bridge_account_id: AccountId, balance_rpc_url: Url) -> Self {
        Self {
            rpc: build_tls_client(
                config.rpc_url.clone(),
                config.request_timeout.into(),
                config.grpc.max_decoding_message_size.get(),
            ),
            network_balances: NetworkBalanceClient::new(
                balance_rpc_url,
                config.agglayer_balance_rpc_token.clone(),
                config.request_timeout.into(),
            ),
            network_names: config
                .agglayer_manager_rpc_url
                .clone()
                .zip(config.agglayer_manager_address)
                .map(|(url, manager)| {
                    NetworkNames::new(url, manager, config.request_timeout.into())
                }),
            bridge_account_id,
            interval: config.agglayer_tokens_check_interval.into(),
            registry: RegistryMaps::default(),
            faucets: BTreeMap::new(),
        }
    }

    fn details(&self) -> AgglayerTokensDetails {
        AgglayerTokensDetails {
            bridge_account_id: self.bridge_account_id.to_hex(),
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
        let balances = if reads.iter().any(|read| !read.token.is_native) {
            self.network_balances.read(registry.network_id).await
        } else {
            Ok(NetworkBalances::default())
        };
        tokens_status(self.name(), details, reads, balances)
    }
}

/// What one check read for a registered token.
struct TokenRead {
    token: RegisteredToken,
    supply: Result<AgglayerTokenSupply, String>,
}

/// Builds the card status from the faucet supplies and Agglayer's balances for Miden.
fn tokens_status(
    name: &str,
    mut details: AgglayerTokensDetails,
    reads: Vec<TokenRead>,
    network_balances: Result<NetworkBalances>,
) -> ServiceStatus {
    let mut problems = Vec::new();
    let balances = match network_balances {
        Ok(balances) => Some(balances),
        Err(err) => {
            problems.push(format!("Agglayer network balance: {}", error_chain(&err)));
            None
        },
    };
    let mut unconfirmed = Vec::new();
    for TokenRead { token, supply } in reads {
        let label = match &supply {
            Ok(supply) => supply.symbol.clone(),
            Err(_) => format!("faucet {}", token.faucet_id.to_hex()),
        };
        if let Err(err) = &supply {
            problems.push(format!("{label}: {err}"));
        }
        let miden_agglayer_balance = if let Some(balances) = &balances
            && !token.is_native
        {
            match balances.faucet_units(
                token.origin_network,
                token.origin_token_address,
                token.scale,
            ) {
                Ok(amount) => Some(amount),
                Err(err) => {
                    problems
                        .push(format!("{label}: Agglayer network balance: {}", error_chain(&err)));
                    None
                },
            }
        } else {
            None
        };
        if let (Ok(supply), Some(amount)) = (&supply, miden_agglayer_balance)
            && u128::from(supply.amount) > amount
        {
            unconfirmed.push(label);
        }

        details.tokens.push(AgglayerTokenDetails {
            faucet_id: token.faucet_id.to_hex(),
            origin: origin(&token),
            origin_token_address: token.origin_token_address.to_string(),
            miden_agglayer_balance,
            supply: supply.ok(),
        });
    }

    let details = ServiceDetails::AgglayerTokens(details);
    if !problems.is_empty() {
        ServiceStatus::unhealthy(name, problems.join("; "), details)
    } else if !unconfirmed.is_empty() {
        let mut status = ServiceStatus::unknown(name, details);
        status.error = Some(format!(
            "Miden supply exceeds the balance reported by Agglayer for {}. The two reads may cover different blocks.",
            unconfirmed.join(", ")
        ));
        status
    } else {
        ServiceStatus::healthy(name, details)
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
    use alloy_primitives::Address;
    use axum::http::HeaderMap;
    use axum::routing::post;
    use axum::{Json, Router};
    use miden_node_proto::errors::ConversionError;
    use miden_protocol::testing::account_id::{
        ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET,
        ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET_1,
    };
    use serde_json::{Value, json};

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
    fn failed_faucet_read_keeps_other_faucet_supplies() {
        let reads = vec![
            TokenRead {
                token: token(ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET, true, 86),
                supply: Err("failed to load the faucet".into()),
            },
            TokenRead {
                token: token(ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET_1, false, 3),
                supply: Ok(supply(7)),
            },
        ];
        let status = tokens_status(
            "Agglayer Tokens",
            AgglayerTokensDetails::default(),
            reads,
            Ok(NetworkBalances::default()),
        );
        assert_eq!(status.status, Status::Unhealthy);
        assert!(status.error.unwrap().contains("failed to load the faucet"));
        let ServiceDetails::AgglayerTokens(details) = status.details else {
            panic!("expected token details")
        };
        assert_eq!(details.tokens[0].supply, None);
        assert_eq!(details.tokens[0].miden_agglayer_balance, None);
        assert_eq!(details.tokens[1].supply, Some(supply(7)));
        assert_eq!(details.tokens[1].miden_agglayer_balance, Some(0));
    }

    #[rstest::rstest]
    #[case::covered("15000000000", Status::Healthy, Some(15))]
    #[case::rounds_down_to_supply("10999999999", Status::Healthy, Some(10))]
    #[case::supply_above_balance("7000000000", Status::Unknown, Some(7))]
    #[case::different_origin_only("absent", Status::Unknown, Some(0))]
    #[case::unknown_network("empty", Status::Unhealthy, None)]
    #[case::invalid_amount("invalid", Status::Unhealthy, None)]
    #[tokio::test]
    async fn compares_supply_with_the_balance_credited_to_miden(
        #[case] amount: &'static str,
        #[case] expected_status: Status,
        #[case] expected_balance: Option<u128>,
    ) {
        let entry = |origin: u32, amount: &str| {
            json!({
                "originNetwork": origin,
                "originTokenAddress": Address::ZERO.to_string(),
                "amount": amount
            })
        };
        let balances = match amount {
            "empty" => vec![],
            "absent" => vec![entry(0, "420000000000")],
            _ => vec![entry(0, "420000000000"), entry(3, amount)],
        };
        let handle = move |headers: HeaderMap, Json(request): Json<Value>| async move {
            assert_eq!(headers["authorization"], "Bearer example");
            assert_eq!(request["method"], "admin_getTokenBalance");
            assert_eq!(request["params"], json!([86, null]));
            Json(json!({ "jsonrpc": "2.0", "id": 1, "result": { "balances": balances } }))
        };
        let app = Router::new().route("/", post(handle));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client =
            NetworkBalanceClient::new(endpoint, Some("example".into()), Duration::from_secs(5));
        let mut l2_token = token(ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET, false, 3);
        l2_token.scale = 9;
        let l1_token = token(ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET_1, false, 0);
        let status = tokens_status(
            "Agglayer Tokens",
            AgglayerTokensDetails {
                agglayer_network_id: Some(86),
                ..Default::default()
            },
            vec![
                TokenRead { token: l2_token, supply: Ok(supply(10)) },
                TokenRead { token: l1_token, supply: Ok(supply(42)) },
            ],
            client.read(86).await,
        );
        assert_eq!(status.status, expected_status);
        let ServiceDetails::AgglayerTokens(details) = status.details else {
            panic!("expected token details")
        };
        assert_eq!(details.tokens[0].miden_agglayer_balance, expected_balance);
        assert_eq!(details.tokens[1].miden_agglayer_balance, expected_balance.map(|_| 42));
    }
}
