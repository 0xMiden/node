//! Miden's per-token balances in Agglayer's local balance tree.

use std::collections::BTreeMap;
use std::time::Duration;

use alloy_primitives::{Address, U256};
use anyhow::{Context, Result, ensure};
use miden_node_utils::http::Client;
use serde::Deserialize;
use serde_json::json;
use url::Url;

use crate::http_client::json_rpc;

pub(super) struct NetworkBalanceClient {
    http: Client,
    endpoint: Url,
    bearer_token: Option<String>,
    timeout: Duration,
}

impl NetworkBalanceClient {
    pub fn new(endpoint: Url, bearer_token: Option<String>, timeout: Duration) -> Self {
        Self {
            http: Client::new(),
            endpoint,
            bearer_token,
            timeout,
        }
    }

    /// Reads the complete tree once, so all tokens in a check use the same Agglayer state.
    pub async fn read(&self, network_id: u32) -> Result<NetworkBalances> {
        let mut request = self.http.post(self.endpoint.clone()).timeout(self.timeout);
        if let Some(token) = &self.bearer_token {
            request = request.bearer_auth(token);
        }
        let result: BalanceResponse =
            json_rpc(request, "admin_getTokenBalance", json!([network_id, null])).await?;
        // Agglayer also returns an empty list when the network has no local state.
        ensure!(
            !result.balances.is_empty(),
            "Agglayer returned no balance tree entries for network {network_id}"
        );
        let mut amounts = BTreeMap::new();
        for entry in result.balances {
            let amount = U256::from_str_radix(&entry.amount, 10)
                .ok()
                .context("invalid decimal balance from Agglayer")?;
            let address = entry
                .origin_token_address
                .parse::<Address>()
                .ok()
                .context("invalid token address from Agglayer")?;
            let key = (entry.origin_network, address);
            ensure!(
                amounts.insert(key, amount).is_none(),
                "duplicate token in the Agglayer balance tree"
            );
        }
        Ok(NetworkBalances(amounts))
    }
}

#[derive(Default)]
pub(super) struct NetworkBalances(BTreeMap<(u32, Address), U256>);

impl NetworkBalances {
    pub fn faucet_units(&self, origin_network: u32, address: Address, scale: u8) -> Result<u128> {
        let amount = self.0.get(&(origin_network, address)).copied().unwrap_or_default();
        let divisor = U256::from(10u8)
            .checked_pow(U256::from(scale))
            .with_context(|| format!("the scale {scale} is too large"))?;
        u128::try_from(amount / divisor).ok().context("the scaled balance is too large")
    }
}

#[derive(Deserialize)]
struct BalanceResponse {
    balances: Vec<BalanceEntry>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BalanceEntry {
    origin_network: u32,
    origin_token_address: String,
    amount: String,
}
