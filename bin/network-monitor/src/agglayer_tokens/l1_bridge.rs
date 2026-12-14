//! Read-only client for the Agglayer bridge contract on L1.
//!
//! The monitor reads the chain the bridge contract runs on and whether the contract is in emergency
//! state, in which it rejects new deposits and claims.

use std::time::Duration;

use alloy_primitives::Address;
use anyhow::{Context, Result};
use url::Url;

use crate::evm_rpc::EvmRpcClient;

/// Contract functions read by the monitor.
mod abi {
    alloy_sol_types::sol! {
        function isEmergencyState() external view returns (bool);
    }
}

/// Reads the state of the Agglayer bridge contract through an L1 JSON-RPC endpoint.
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

    /// Returns whether the bridge contract is in emergency state.
    pub async fn emergency_state(&self) -> Result<bool> {
        self.rpc
            .call(self.address, &abi::isEmergencyStateCall {})
            .await
            .context("failed to read the emergency state")
    }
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

    /// Serves JSON-RPC requests like an L1 node on which the bridge has the given emergency state.
    async fn serve(emergency_state: bool) -> L1BridgeClient {
        let handle = move |body: String| async move {
            let request: Value = serde_json::from_str(&body).unwrap();
            let params = &request["params"];
            let result = match request["method"].as_str().unwrap() {
                "eth_chainId" => "0xaa36a7".to_string(),
                "eth_call" => {
                    let to: Address = params[0]["to"].as_str().unwrap().parse().unwrap();
                    assert_eq!(to, BRIDGE, "unexpected contract");
                    let data = parse_data(params[0]["data"].as_str().unwrap()).unwrap();
                    abi::isEmergencyStateCall::abi_decode(&data).unwrap();
                    format!(
                        "0x{}",
                        hex::encode(abi::isEmergencyStateCall::abi_encode_returns(
                            &emergency_state
                        ))
                    )
                },
                method => panic!("unexpected method {method}"),
            };
            axum::Json(json!({ "jsonrpc": "2.0", "id": 1, "result": result }))
        };
        let app = Router::new().route("/", post(handle));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        L1BridgeClient::new(url, BRIDGE, Duration::from_secs(5))
    }

    #[rstest]
    #[case::active(false)]
    #[case::emergency(true)]
    #[tokio::test]
    async fn reads_the_emergency_state(#[case] emergency_state: bool) {
        let client = serve(emergency_state).await;

        assert_eq!(client.emergency_state().await.unwrap(), emergency_state);
    }

    #[tokio::test]
    async fn reads_the_chain_id() {
        let mut client = serve(false).await;

        assert_eq!(client.chain_id().await.unwrap(), 11_155_111);
    }
}
