//! Read-only client for the Agglayer bridge contract on L1.
//!
//! The bridge contract holds the L1 tokens deposited into the networks connected to it, so its
//! balance of a token backs the supply of that token's faucet on Miden. Native ETH is identified by
//! the zero address and read with `eth_getBalance`. Other tokens are ERC-20 contracts read with
//! `balanceOf`.

use std::time::Duration;

use alloy_primitives::{Address, U256};
use anyhow::{Context, Result};
use url::Url;

use crate::evm_rpc::EvmRpcClient;

/// Contract functions read by the monitor.
mod abi {
    alloy_sol_types::sol! {
        function balanceOf(address account) external view returns (uint256);
    }
}

/// Reads the balances of the Agglayer bridge contract through an L1 JSON-RPC endpoint.
pub(super) struct L1BridgeClient {
    rpc: EvmRpcClient,
    address: Address,
    /// Chain ID, which does not change once read.
    chain_id: Option<u64>,
}

impl L1BridgeClient {
    pub fn new(url: Url, address: Address, timeout: Duration) -> Self {
        Self {
            rpc: EvmRpcClient::new(url, timeout),
            address,
            chain_id: None,
        }
    }

    pub fn address(&self) -> Address {
        self.address
    }

    /// Returns the chain ID of the endpoint, reading it on first use.
    pub async fn chain_id(&mut self) -> Result<u64> {
        if let Some(chain_id) = self.chain_id {
            return Ok(chain_id);
        }
        let chain_id = self.rpc.chain_id().await?;
        self.chain_id = Some(chain_id);
        Ok(chain_id)
    }

    /// Returns the bridge's balance of `token` in the base units of its Miden faucet, which has
    /// `scale` fewer decimals than the token.
    ///
    /// The balance is rounded down, so it covers a faucet supply exactly when the unscaled balance
    /// does.
    pub async fn balance(&self, token: Address, scale: u8) -> Result<u128> {
        let balance = if token == Address::ZERO {
            self.rpc.balance(self.address).await.context("failed to read the ETH balance")?
        } else {
            self.rpc
                .call(token, &abi::balanceOfCall { account: self.address })
                .await
                .with_context(|| format!("failed to read the balance of token {token}"))?
        };
        to_faucet_units(balance, scale)
    }
}

/// Converts an L1 token amount to the base units of a faucet with `scale` fewer decimals.
fn to_faucet_units(amount: U256, scale: u8) -> Result<u128> {
    let divisor = U256::from(10u8)
        .checked_pow(U256::from(scale))
        .with_context(|| format!("the scale {scale} is too large"))?;
    let scaled = amount / divisor;
    u128::try_from(scaled).map_err(|_| anyhow::anyhow!("the balance {scaled} is too large"))
}

// TESTS
// ================================================================================================

#[cfg(test)]
mod tests {
    use alloy_primitives::address;
    use alloy_sol_types::SolCall;
    use axum::Router;
    use axum::routing::post;
    use rstest::rstest;
    use serde_json::{Value, json};

    use super::*;
    use crate::evm_rpc::parse_data;

    const BRIDGE: Address = address!("0x528e26b25a34a4a5d0dbda1d57d318153d2ed582");
    const USDC: Address = address!("0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48");
    /// 1.5 ETH, in wei.
    const ETH_BALANCE: u128 = 1_500_000_000_000_000_000;
    const USDC_BALANCE: u128 = 47_342_363_254;

    /// Answers JSON-RPC requests like an L1 node where the bridge holds [`ETH_BALANCE`] and
    /// [`USDC_BALANCE`].
    async fn handle(body: String) -> axum::Json<Value> {
        let request: Value = serde_json::from_str(&body).unwrap();
        let params = &request["params"];
        let result = match request["method"].as_str().unwrap() {
            "eth_chainId" => "0xaa36a7".to_string(),
            "eth_getBalance" => {
                let account: Address = params[0].as_str().unwrap().parse().unwrap();
                let balance = if account == BRIDGE { ETH_BALANCE } else { 0 };
                format!("0x{balance:x}")
            },
            "eth_call" => {
                let to: Address = params[0]["to"].as_str().unwrap().parse().unwrap();
                let data = parse_data(params[0]["data"].as_str().unwrap()).unwrap();
                assert_eq!(to, USDC, "unexpected contract");
                let call = abi::balanceOfCall::abi_decode(&data).unwrap();
                let balance = if call.account == BRIDGE { USDC_BALANCE } else { 0 };
                format!(
                    "0x{}",
                    hex::encode(abi::balanceOfCall::abi_encode_returns(&U256::from(balance)))
                )
            },
            method => panic!("unexpected method {method}"),
        };
        axum::Json(json!({ "jsonrpc": "2.0", "id": 1, "result": result }))
    }

    async fn serve() -> L1BridgeClient {
        let app = Router::new().route("/", post(handle));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        L1BridgeClient::new(url, BRIDGE, Duration::from_secs(5))
    }

    #[rstest]
    #[case::eth_in_a_faucet_with_8_decimals(Address::ZERO, 10, 150_000_000)]
    #[case::eth_rounds_down(Address::ZERO, 19, 0)]
    #[case::usdc_in_a_faucet_with_the_same_decimals(USDC, 0, USDC_BALANCE)]
    #[case::usdc_in_a_faucet_with_fewer_decimals(USDC, 2, 473_423_632)]
    #[tokio::test]
    async fn reads_the_bridge_balance_in_faucet_units(
        #[case] token: Address,
        #[case] scale: u8,
        #[case] expected: u128,
    ) {
        let client = serve().await;

        assert_eq!(client.balance(token, scale).await.unwrap(), expected);
    }

    #[tokio::test]
    async fn reads_the_chain_id() {
        let mut client = serve().await;

        assert_eq!(client.chain_id().await.unwrap(), 11_155_111);
    }
}
