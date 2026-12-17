use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use miden_node_proto::generated::submission::TransactionEncryptionKey;
use tokio::sync::OnceCell;
use tokio::time::Instant;

use super::KeyLookupError;

type KeyResult = Result<TransactionEncryptionKey, KeyLookupError>;

#[derive(Default)]
struct State {
    entry: Option<(Instant, TransactionEncryptionKey)>,
    refresh: Option<Arc<OnceCell<KeyResult>>>,
    // A cold refresh has no entry yet. Remember a rejection until its endorsement arrives.
    rejected: Option<Vec<u8>>,
}

/// Stores the last verified response and shares one refresh among overlapping requests.
pub(crate) struct EncryptionKeyCache {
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

    /// A late rejection for a retired key must leave its replacement cached.
    pub(in crate::server) fn invalidate(&self, key_id: &[u8]) {
        let mut state = self.state.lock().expect("encryption key cache poisoned");
        if state.entry.as_ref().is_some_and(|(_, key)| key.key_id == key_id) {
            state.entry = None;
        }
        if state.refresh.is_some() {
            if state.rejected.as_deref().is_some_and(|id| id != key_id) {
                // Do not accumulate client-supplied IDs. Restart on a second distinct rejection.
                state.refresh = None;
                state.rejected = None;
            } else {
                state.rejected = Some(key_id.to_vec());
            }
        }
    }

    pub(in crate::server) async fn get_or_refresh<F>(&self, fetch: impl FnOnce() -> F) -> KeyResult
    where
        F: Future<Output = KeyResult>,
    {
        let refresh = {
            let mut state = self.state.lock().expect("encryption key cache poisoned");
            if let Some((at, key)) = &state.entry
                && at.elapsed() < self.interval
            {
                return Ok(key.clone());
            }
            state.refresh.get_or_insert_with(Default::default).clone()
        };

        // OnceCell lets another waiter take over if the caller performing the lookup is cancelled.
        refresh
            .get_or_init(|| async {
                let result = tokio::time::timeout(self.timeout, fetch())
                    .await
                    .unwrap_or(Err(KeyLookupError::TimedOut));
                let mut state = self.state.lock().expect("encryption key cache poisoned");
                if !state.refresh.as_ref().is_some_and(|current| Arc::ptr_eq(current, &refresh)) {
                    return Err(KeyLookupError::NoTrustedKey);
                }
                state.refresh = None;
                let rejected = state.rejected.take();
                if let Ok(key) = &result {
                    if rejected.as_ref() == Some(&key.key_id) {
                        return Err(KeyLookupError::NoTrustedKey);
                    }
                    state.entry = Some((Instant::now(), key.clone()));
                }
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

    #[rstest::rstest]
    #[case::cold(false)]
    #[case::expired(true)]
    #[tokio::test]
    async fn rejecting_a_key_during_refresh_cannot_restore_it_or_evict_its_replacement(
        #[case] warm: bool,
    ) {
        let cache = EncryptionKeyCache::default();
        let retired = TransactionEncryptionKey { key_id: vec![1], ..key() };
        let current = TransactionEncryptionKey { key_id: vec![2], ..key() };
        if warm {
            cache.get_or_refresh(|| async { Ok(retired.clone()) }).await.unwrap();
            cache.invalidate(&current.key_id);
            assert_eq!(cache.get_or_refresh(std::future::pending).await.unwrap(), retired);

            cache.state.lock().unwrap().entry.as_mut().unwrap().0 -= cache.interval;
        }
        let (send, receive) = tokio::sync::oneshot::channel();
        let mut stale = Box::pin(cache.get_or_refresh(|| async { Ok(receive.await.unwrap()) }));
        assert!(futures::poll!(&mut stale).is_pending());
        cache.invalidate(&retired.key_id);
        send.send(retired.clone()).unwrap();
        assert!(stale.await.is_err());
        cache.get_or_refresh(|| async { Ok(current.clone()) }).await.unwrap();
        cache.invalidate(&retired.key_id);
        assert_eq!(cache.get_or_refresh(std::future::pending).await.unwrap(), current);
    }

    #[tokio::test(start_paused = true)]
    async fn encryption_key_refreshes_on_demand_at_expiry() {
        let cache = EncryptionKeyCache::default();
        let calls = AtomicUsize::new(0);
        let get = || {
            cache.get_or_refresh(|| async {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(key())
            })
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
        cache.get_or_refresh(|| async { Ok(key()) }).await.unwrap();
        let status = cache.get_or_refresh(std::future::pending).await.unwrap_err();
        assert!(matches!(status, KeyLookupError::TimedOut));
        cache.get_or_refresh(|| async { Ok(key()) }).await.unwrap();
    }

    #[tokio::test]
    async fn encryption_key_shares_failed_refresh_and_retries() {
        let cache = EncryptionKeyCache::default();
        let calls = AtomicUsize::new(0);
        let get = || {
            cache.get_or_refresh(|| async {
                calls.fetch_add(1, Ordering::SeqCst);
                tokio::task::yield_now().await;
                Err(KeyLookupError::NoTrustedKey)
            })
        };
        let (a, b) = tokio::join!(get(), get());
        assert!(matches!(a.unwrap_err(), KeyLookupError::NoTrustedKey));
        assert!(matches!(b.unwrap_err(), KeyLookupError::NoTrustedKey));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        cache.get_or_refresh(|| async { Ok(key()) }).await.unwrap();
    }

    #[tokio::test]
    async fn encryption_key_waiter_recovers_after_initiator_cancellation() {
        let cache = EncryptionKeyCache::default();
        let mut stalled = Box::pin(cache.get_or_refresh(std::future::pending));
        assert!(futures::poll!(&mut stalled).is_pending());
        let mut waiter = Box::pin(cache.get_or_refresh(|| async { Ok(key()) }));
        assert!(futures::poll!(&mut waiter).is_pending());
        drop(stalled);
        assert_eq!(waiter.await.unwrap(), key());
    }
}
