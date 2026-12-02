//! Resolves origin network IDs through the Agglayer Manager on the deployment's L1.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use alloy_primitives::Address;
use alloy_sol_types::sol;
use tokio::task::JoinSet;
use tokio::time::Instant;
use url::Url;

use crate::evm_rpc::EvmRpcClient;

sol! {
    function rollupIDToRollupData(uint32 rollupID) external view returns (
        address rollupContract, uint64 chainID, address verifier, uint64 forkID,
        bytes32 lastLocalExitRoot, uint64 lastBatchSequenced, uint64 lastVerifiedBatch,
        uint64 lastPendingState, uint64 lastPendingStateConsolidated,
        uint64 lastVerifiedBatchBeforeUpgrade, uint64 rollupTypeID, uint8 rollupVerifierType
    );
    function networkName() external view returns (string);
}

pub(super) struct NetworkNames {
    rpc: Arc<EvmRpcClient>,
    manager: Address,
    lookup: JoinSet<(u32, Option<String>)>,
    names: BTreeMap<u32, String>,
    retry_after: BTreeMap<u32, Instant>,
}

impl NetworkNames {
    pub fn new(url: Url, manager: Address, timeout: Duration) -> Self {
        Self {
            rpc: Arc::new(EvmRpcClient::new(url, timeout)),
            manager,
            lookup: JoinSet::new(),
            names: BTreeMap::new(),
            retry_after: BTreeMap::new(),
        }
    }

    /// Returns cached names and starts a background lookup if one is due. Only one lookup runs at a
    /// time. Rollups that omit a name or fail to respond are retried after an hour.
    pub fn cached_names(&mut self, networks: BTreeSet<u32>) -> BTreeMap<u32, String> {
        let now = Instant::now();
        if let Some(Ok((id, result))) = self.lookup.try_join_next() {
            if let Some(name) = result {
                self.names.insert(id, name);
                self.retry_after.remove(&id);
            } else {
                self.retry_after.insert(id, now + Duration::from_secs(3600));
            }
        }
        if self.lookup.is_empty()
            && let Some(&id) = networks
                .iter()
                .filter(|id| !self.names.contains_key(id))
                .min_by_key(|id| self.retry_after.get(id))
            && self.retry_after.get(&id).is_none_or(|retry| *retry <= now)
        {
            let rpc = Arc::clone(&self.rpc);
            let manager = self.manager;
            self.lookup.spawn(async move { (id, lookup_name(&rpc, manager, id).await) });
        }
        networks
            .into_iter()
            .filter_map(|id| Some((id, self.names.get(&id)?.clone())))
            .collect()
    }
}

async fn lookup_name(rpc: &EvmRpcClient, manager: Address, id: u32) -> Option<String> {
    let rollup = rpc.call(manager, &rollupIDToRollupDataCall { rollupID: id }).await.ok()?;
    if rollup.rollupContract == Address::ZERO {
        return None;
    }
    let name = rpc.call(rollup.rollupContract, &networkNameCall {}).await.ok()?;
    let name = name.trim();
    (!name.is_empty() && !name.chars().any(char::is_control)).then(|| name.to_owned())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use alloy_primitives::address;
    use alloy_sol_types::SolCall;
    use axum::routing::post;
    use axum::{Json, Router};
    use serde_json::{Value, json};
    use tokio::sync::Notify;

    use super::*;

    #[tokio::test]
    async fn slow_lookups_leave_refreshes_free_and_cache_the_result() {
        let manager = address!("0000000000000000000000000000000000000011");
        let rollup = address!("0000000000000000000000000000000000000022");
        let requests = Arc::new(AtomicUsize::new(0));
        let count = requests.clone();
        let started = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let lookup_started = started.clone();
        let finish_lookup = release.clone();
        let handle = move |Json(request): Json<Value>| {
            count.fetch_add(1, Ordering::Relaxed);
            let started = lookup_started.clone();
            let release = finish_lookup.clone();
            async move {
                assert_eq!(request["method"], "eth_call");
                let call = &request["params"][0];
                let to: Address = call["to"].as_str().unwrap().parse().unwrap();
                let data = crate::evm_rpc::parse_data(call["data"].as_str().unwrap()).unwrap();
                let result = if to == manager {
                    let id = rollupIDToRollupDataCall::abi_decode(&data).unwrap().rollupID;
                    let mut result = vec![0; 12 * 32];
                    if id == 7 {
                        result[12..32].copy_from_slice(rollup.as_slice());
                    } else {
                        started.notify_one();
                        release.notified().await;
                    }
                    result
                } else {
                    assert_eq!(to, rollup);
                    assert_eq!(data, networkNameCall::SELECTOR);
                    networkNameCall::abi_encode_returns(&String::from("Example Rollup"))
                };
                Json(
                    json!({ "jsonrpc": "2.0", "id": 1, "result": format!("0x{}", hex::encode(result)) }),
                )
            }
        };
        let app = Router::new().route("/", post(handle));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let mut names = NetworkNames::new(url, manager, Duration::from_secs(5));
        assert!(names.cached_names([3, 7].into()).is_empty());
        tokio::time::timeout(Duration::from_secs(5), started.notified()).await.unwrap();
        assert!(names.cached_names([3, 7].into()).is_empty());
        assert!(names.cached_names([3, 7].into()).is_empty());
        release.notify_one();
        let expected = [(7, String::from("Example Rollup"))].into();
        tokio::time::timeout(Duration::from_secs(5), async {
            while names.cached_names([3, 7].into()).is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(names.cached_names([3, 7].into()), expected);
        assert_eq!(requests.load(Ordering::Relaxed), 3);
    }
}
