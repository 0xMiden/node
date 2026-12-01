use std::collections::BTreeSet;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use miden_node_proto::generated::submission::TransactionEncryptionKey;
use miden_protocol::block::ValidatorConfig;
use tokio::sync::OnceCell;
use tokio::time::Instant;

#[derive(Clone, Debug, PartialEq)]
pub(super) struct AttestedKey {
    pub(super) response: TransactionEncryptionKey,
    pub(super) validators: ValidatorConfig,
}

type KeyResult = tonic::Result<AttestedKey>;

/// Retains the accepted announcement across failed lookups. Retired IDs prevent a slower rollout
/// from reverting an observed rotation on a later refresh.
#[derive(Clone, Default)]
pub(super) struct RotationHistory {
    current: Option<TransactionEncryptionKey>,
    retired: Arc<BTreeSet<Vec<u8>>>,
}

impl RotationHistory {
    pub(super) fn permits(&self, key: &TransactionEncryptionKey, height: u32) -> bool {
        if self.retired.contains(&key.key_id)
            || key.next_key.as_ref().is_some_and(|next| height >= next.rotation_block_num)
        {
            return false;
        }
        let Some(current) = &self.current else { return true };
        let Some(next) = &current.next_key else { return true };
        if height >= next.rotation_block_num {
            return key.key_id == next.key_id
                && key.scheme == next.scheme
                && key.public_key == next.public_key;
        }
        key.key_id == current.key_id
            && key.scheme == current.scheme
            && key.public_key == current.public_key
            && key.next_key == current.next_key
    }
}

#[derive(Default)]
struct State {
    entry: Option<(Instant, AttestedKey)>,
    retired: Arc<BTreeSet<Vec<u8>>>,
    refresh: Option<Arc<OnceCell<KeyResult>>>,
}

/// Stores the last verified response and shares one refresh among overlapping requests.
pub(in crate::server) struct EncryptionKeyCache {
    state: Mutex<State>,
    interval: Duration,
    timeout: Duration,
}

impl Default for EncryptionKeyCache {
    fn default() -> Self {
        Self::new(
            crate::Rpc::DEFAULT_KEY_REFRESH_INTERVAL,
            miden_node_utils::clap::GrpcOptions::default().request_timeout,
        )
    }
}

impl EncryptionKeyCache {
    pub(in crate::server) fn new(interval: Duration, request_timeout: Duration) -> Self {
        Self {
            state: Mutex::default(),
            interval,
            // Leave time in the public request budget for reading the tip and returning the status.
            timeout: request_timeout.saturating_sub(request_timeout / 4),
        }
    }

    pub(super) async fn get_or_refresh<F>(
        &self,
        eligible: impl FnOnce(&AttestedKey) -> bool,
        fetch: impl FnOnce(RotationHistory) -> F,
    ) -> KeyResult
    where
        F: Future<Output = KeyResult>,
    {
        let (refresh, previous) = {
            let mut state = self.state.lock().expect("encryption key cache poisoned");
            if let Some((at, key)) = &state.entry
                && at.elapsed() < self.interval
                && eligible(key)
            {
                return Ok(key.clone());
            }
            let refresh = state.refresh.get_or_insert_with(Default::default).clone();
            (
                refresh,
                RotationHistory {
                    current: state.entry.as_ref().map(|(_, key)| key.response.clone()),
                    retired: state.retired.clone(),
                },
            )
        };

        // OnceCell lets another waiter take over if the caller performing the lookup is cancelled.
        refresh
            .get_or_init(|| async {
                let result = tokio::time::timeout(self.timeout, fetch(previous))
                    .await
                    .unwrap_or_else(|_| {
                        Err(tonic::Status::unavailable(
                            "transaction encryption key lookup timed out",
                        ))
                    });
                let mut state = self.state.lock().expect("encryption key cache poisoned");
                if let Ok(key) = &result
                    && let Some((_, previous)) = state.entry.replace((Instant::now(), key.clone()))
                    && previous.response.key_id != key.response.key_id
                {
                    Arc::make_mut(&mut state.retired).insert(previous.response.key_id);
                }
                state.refresh = None;
                result
            })
            .await
            .clone()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    fn key() -> AttestedKey {
        use miden_protocol::crypto::dsa::ecdsa_k256_keccak::SigningKey;
        use miden_protocol::utils::serde::Deserializable;
        AttestedKey {
            response: TransactionEncryptionKey::default(),
            validators: ValidatorConfig::new(
                vec![SigningKey::read_from_bytes(&[7; 32]).unwrap().public_key()],
                1,
            )
            .unwrap(),
        }
    }

    #[test]
    fn encryption_key_activation_requires_the_announced_public_key_and_scheme() {
        let next = miden_node_proto::generated::submission::NextTransactionEncryptionKey {
            scheme: 1,
            key_id: vec![2],
            public_key: vec![9; 32],
            rotation_block_num: 42,
        };
        let history = RotationHistory {
            current: Some(TransactionEncryptionKey {
                next_key: Some(next.clone()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let mut candidate = TransactionEncryptionKey {
            scheme: next.scheme,
            key_id: next.key_id,
            public_key: next.public_key,
            ..Default::default()
        };
        assert!(history.permits(&candidate, 42));
        candidate.public_key[0] ^= 1;
        assert!(!history.permits(&candidate, 42));
        candidate.public_key[0] ^= 1;
        candidate.scheme += 1;
        assert!(!history.permits(&candidate, 42));
    }

    #[tokio::test(start_paused = true)]
    async fn encryption_key_refreshes_on_demand_at_expiry() {
        let cache = EncryptionKeyCache::default();
        let calls = AtomicUsize::new(0);
        let get = || {
            cache.get_or_refresh(
                |_| true,
                |_| async {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Ok(key())
                },
            )
        };
        get().await.unwrap();
        tokio::time::advance(Duration::from_secs(59)).await;
        get().await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        get().await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn encryption_key_zero_interval_and_lookup_timeout() {
        let cache = EncryptionKeyCache::new(Duration::ZERO, Duration::from_secs(2));
        cache.get_or_refresh(|_| true, |_| async { Ok(key()) }).await.unwrap();
        let status = cache.get_or_refresh(|_| true, |_| std::future::pending()).await.unwrap_err();
        assert_eq!(status.code(), tonic::Code::Unavailable);
        cache.get_or_refresh(|_| true, |_| async { Ok(key()) }).await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_encryption_key_refresh_leaves_time_to_send_its_status() {
        let request_timeout = Duration::from_secs(2);
        let cache = EncryptionKeyCache::new(Duration::ZERO, request_timeout);
        let status = tokio::time::timeout(request_timeout, async {
            // The public deadline starts before the handler reads the committed header.
            tokio::time::sleep(Duration::from_millis(100)).await;
            cache.get_or_refresh(|_| true, |_| std::future::pending()).await
        })
        .await
        .expect("the handler should finish before the transport deadline")
        .unwrap_err();
        assert_eq!(status.code(), tonic::Code::Unavailable);
    }

    #[tokio::test]
    async fn encryption_key_shares_failed_refresh_and_retries() {
        let cache = EncryptionKeyCache::default();
        let calls = AtomicUsize::new(0);
        let get = || {
            cache.get_or_refresh(
                |_| true,
                |_| async {
                    calls.fetch_add(1, Ordering::SeqCst);
                    tokio::task::yield_now().await;
                    Err(tonic::Status::unavailable("offline"))
                },
            )
        };
        let (a, b) = tokio::join!(get(), get());
        assert_eq!(a.unwrap_err().code(), tonic::Code::Unavailable);
        assert_eq!(b.unwrap_err().code(), tonic::Code::Unavailable);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        cache.get_or_refresh(|_| true, |_| async { Ok(key()) }).await.unwrap();
    }

    #[tokio::test]
    async fn encryption_key_waiter_recovers_after_initiator_cancellation() {
        let cache = EncryptionKeyCache::default();
        let mut stalled = Box::pin(cache.get_or_refresh(|_| true, |_| std::future::pending()));
        assert!(futures::poll!(&mut stalled).is_pending());
        let mut waiter = Box::pin(cache.get_or_refresh(|_| true, |_| async { Ok(key()) }));
        assert!(futures::poll!(&mut waiter).is_pending());
        drop(stalled);
        assert_eq!(waiter.await.unwrap(), key());
    }
}
