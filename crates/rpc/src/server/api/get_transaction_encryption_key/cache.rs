use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use miden_node_proto::generated::submission::TransactionEncryptionKey;
use tokio::sync::OnceCell;
use tokio::time::Instant;

type KeyResult = tonic::Result<TransactionEncryptionKey>;

#[derive(Default)]
struct State {
    entry: Option<(Instant, TransactionEncryptionKey)>,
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
            miden_node_utils::clap::GrpcOptions::default().request_timeout.into(),
        )
    }
}

impl EncryptionKeyCache {
    pub(in crate::server) fn new(interval: Duration, timeout: Duration) -> Self {
        Self {
            state: Mutex::default(),
            interval,
            timeout,
        }
    }

    pub(super) async fn get_or_refresh<F>(
        &self,
        eligible: impl FnOnce(&TransactionEncryptionKey) -> bool,
        fetch: impl FnOnce(Option<TransactionEncryptionKey>) -> F,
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
            (refresh, state.entry.as_ref().map(|(_, key)| key.clone()))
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
                if let Ok(key) = &result {
                    state.entry = Some((Instant::now(), key.clone()));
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

    fn key() -> TransactionEncryptionKey {
        TransactionEncryptionKey::default()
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
