//! Read-only JSON-RPC client for EVM chains.
//!
//! The client reads contract state with `eth_call` and account balances with `eth_getBalance`, on
//! the latest block. Public errors omit the endpoint URL and provider response text because either
//! can contain a provider API key.

use std::time::Duration;

use alloy_primitives::{Address, U256};
use alloy_sol_types::SolCall;
use anyhow::{Context, Result};
use miden_node_utils::http::Client;
use serde::Deserialize;
use serde_json::{Value, json};
use url::Url;

use crate::http_client::{decode_json, read_body};

/// Sends read-only requests to an EVM JSON-RPC endpoint.
pub struct EvmRpcClient {
    http: Client,
    url: Url,
    timeout: Duration,
}

impl EvmRpcClient {
    pub fn new(url: Url, timeout: Duration) -> Self {
        Self { http: Client::new(), url, timeout }
    }

    /// Returns the chain ID of the endpoint.
    pub async fn chain_id(&self) -> Result<u64> {
        let chain_id = self.request("eth_chainId", json!([])).await?;
        parse_quantity(&chain_id).context("failed to read the chain ID")
    }

    /// Returns the native balance of `address`, in wei.
    pub async fn balance(&self, address: Address) -> Result<U256> {
        let balance =
            self.request("eth_getBalance", json!([address.to_string(), "latest"])).await?;
        let hex = balance.strip_prefix("0x").context("the balance is not 0x-prefixed")?;
        U256::from_str_radix(hex, 16)
            .map_err(|_| anyhow::anyhow!("the balance is not a valid hex number"))
    }

    /// Calls a view function of the contract at `to`.
    pub async fn call<C: SolCall>(&self, to: Address, call: &C) -> Result<C::Return> {
        let data = format!("0x{}", hex::encode(call.abi_encode()));
        let result = self
            .request("eth_call", json!([{ "to": to.to_string(), "data": data }, "latest"]))
            .await?;
        let bytes = parse_data(&result)?;
        anyhow::ensure!(!bytes.is_empty(), "the call returned no data; is {to} a contract?");
        C::abi_decode_returns(&bytes)
            .map_err(|_| anyhow::anyhow!("failed to decode the call result"))
    }

    /// Sends a JSON-RPC request and returns its string result.
    async fn request(&self, method: &str, params: Value) -> Result<String> {
        let body = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
        let request = self.http.post(self.url.clone()).timeout(self.timeout).json(&body);
        let body = read_body(request).await?;
        let response: JsonRpcResponse = decode_json(&body).context("invalid JSON-RPC response")?;
        if let Some(error) = response.error {
            anyhow::bail!("JSON-RPC error {}", error.code);
        }
        response.result.context("the JSON-RPC response has no result")
    }
}

#[derive(Deserialize)]
struct JsonRpcResponse {
    result: Option<String>,
    error: Option<JsonRpcError>,
}

#[derive(Deserialize)]
struct JsonRpcError {
    code: i64,
}

/// Decodes a `0x`-prefixed hex data string.
pub fn parse_data(value: &str) -> Result<Vec<u8>> {
    let hex = value.strip_prefix("0x").context("the call result is not 0x-prefixed")?;
    hex::decode(hex).map_err(|_| anyhow::anyhow!("the call result is not valid hex"))
}

/// Decodes a `0x`-prefixed hex quantity.
fn parse_quantity(value: &str) -> Result<u64> {
    let hex = value.strip_prefix("0x").context("the quantity is not 0x-prefixed")?;
    u64::from_str_radix(hex, 16).context("the quantity is not a valid hex number")
}
