use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use miden_node_proto::generated::submission::TransactionEncryptionKey;
use tokio::sync::OnceCell;
use tokio::time::Instant;

use super::KeyLookupError;

const MAX_REJECTED: usize = 64;

type KeyResult = Result<TransactionEncryptionKey, KeyLookupError>;

#[derive(Default)]
struct State {
    entry: Option<(Instant, TransactionEncryptionKey)>,
    refresh: Option<Arc<OnceCell<KeyResult>>>,
    candidate: Option<Vec<u8>>,
    // During lookup the candidate is unknown. Bound storage for concurrent rejections.
    rejected: std::collections::BTreeSet<Vec<u8>>,
    overflow: bool,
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
        let cached = state.entry.as_ref().is_some_and(|(_, key)| key.key_id == key_id);
        if cached {
            state.entry = None;
        }
        if state.refresh.is_some() {
            match &state.candidate {
                Some(id) if id != key_id => (),
                None if !cached => {
                    if state.rejected.len() < MAX_REJECTED {
                        state.rejected.insert(key_id.to_vec());
                    } else if !state.overflow && !state.rejected.contains(key_id) {
                        state.overflow = true;
                    }
                },
                _ => {
                    state.refresh = None;
                    state.candidate = None;
                    state.rejected.clear();
                    state.overflow = false;
                },
            }
        }
    }

    #[cfg(test)]
    pub(in crate::server) async fn get_or_refresh<F>(&self, fetch: impl Fn() -> F) -> KeyResult
    where
        F: Future<Output = KeyResult>,
    {
        self.get_endorsed(fetch, |key| std::future::ready(Ok(key)), |_| true).await
    }

    pub(super) async fn get_endorsed<F, G>(
        &self,
        fetch: impl Fn() -> F,
        endorse: impl FnOnce(TransactionEncryptionKey) -> G,
        is_current: impl Fn(&TransactionEncryptionKey) -> bool,
    ) -> KeyResult
    where
        F: Future<Output = KeyResult>,
        G: Future<Output = KeyResult>,
    {
        let refresh = {
            let mut state = self.state.lock().expect("encryption key cache poisoned");
            if let Some((at, key)) = &state.entry
                && at.elapsed() < self.interval
                && is_current(key)
            {
                return Ok(key.clone());
            }
            state.refresh.get_or_insert_with(Default::default).clone()
        };

        let lock_current_refresh = || {
            let state = self.state.lock().expect("encryption key cache poisoned");
            if !state.refresh.as_ref().is_some_and(|current| Arc::ptr_eq(current, &refresh)) {
                return Err(KeyLookupError::NoTrustedKey);
            }
            Ok(state)
        };

        // OnceCell lets another waiter take over if the caller performing the lookup is cancelled.
        let result = refresh
            .get_or_init(|| async {
                let lookup = async {
                    for attempt in 0..2 {
                        {
                            let mut state = lock_current_refresh()?;
                            state.candidate = None;
                            state.rejected.clear();
                            state.overflow = false;
                        }
                        let key = fetch().await?;
                        {
                            let mut state = lock_current_refresh()?;
                            if state.overflow {
                                if attempt == 0 {
                                    miden_node_tracing::warn!("Exceeded {MAX_REJECTED} rejected key IDs, retrying processor lookup");
                                } else {
                                    miden_node_tracing::warn!("Exceeded {MAX_REJECTED} rejected key IDs, processor lookup exhausted");
                                }
                            }
                            if state.overflow || state.rejected.contains(&key.key_id) {
                                if attempt == 0 {
                                    continue;
                                }
                                return Err(KeyLookupError::NoTrustedKey);
                            }
                            state.candidate = Some(key.key_id.clone());
                        }
                        return endorse(key).await;
                    }
                    Err(KeyLookupError::NoTrustedKey)
                };
                let result = tokio::time::timeout(self.timeout, lookup)
                    .await
                    .unwrap_or(Err(KeyLookupError::TimedOut));
                let mut state = lock_current_refresh()?;
                state.refresh = None;
                state.candidate = None;
                state.rejected.clear();
                state.overflow = false;
                if let Ok(key) = &result {
                    state.entry = Some((Instant::now(), key.clone()));
                }
                result
            })
            .await;
        // A waiter can resume after key invalidation or a validator change.
        if let Ok(key) = result {
            let state = self.state.lock().expect("encryption key cache poisoned");
            if !state
                .entry
                .as_ref()
                .is_some_and(|(_, current)| current == key && is_current(key))
            {
                return Err(KeyLookupError::NoTrustedKey);
            }
        }
        result.clone()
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
    #[case::validator_change(false)]
    #[case::key_replacement(true)]
    #[tokio::test]
    async fn delayed_waiter_rechecks_shared_refresh(#[case] replace: bool) {
        let cache = EncryptionKeyCache::default();
        let current = std::cell::Cell::new(true);
        let (send, receive) = tokio::sync::oneshot::channel();
        let mut first = Box::pin(cache.get_endorsed(
            || std::future::ready(Ok(key())),
            |_| async { Ok(receive.await.unwrap()) },
            |_| current.get(),
        ));
        assert!(futures::poll!(&mut first).is_pending());
        let mut waiter = Box::pin(cache.get_endorsed(
            || async { panic!("the waiter must share the lookup") },
            |_| async { panic!("the waiter must share the endorsement") },
            |_| current.get(),
        ));
        assert!(futures::poll!(&mut waiter).is_pending());
        send.send(key()).unwrap();
        assert_eq!(first.await.unwrap(), key());
        if replace {
            cache.invalidate(&key().key_id);
            let replacement = TransactionEncryptionKey { key_id: vec![1], ..key() };
            assert_eq!(
                cache.get_or_refresh(|| async { Ok(replacement.clone()) }).await.unwrap(),
                replacement
            );
        } else {
            current.set(false);
        }
        assert!(matches!(waiter.await, Err(KeyLookupError::NoTrustedKey)));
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
        let mut stale = Box::pin(cache.get_endorsed(
            || std::future::ready(Ok(retired.clone())),
            |_| async { Ok(receive.await.unwrap()) },
            |_| true,
        ));
        assert!(futures::poll!(&mut stale).is_pending());
        cache.invalidate(&retired.key_id);
        cache.get_or_refresh(|| async { Ok(current.clone()) }).await.unwrap();
        send.send(retired.clone()).unwrap();
        assert!(stale.await.is_err());
        cache.invalidate(&retired.key_id);
        assert_eq!(cache.get_or_refresh(std::future::pending).await.unwrap(), current);
    }

    #[rstest::rstest]
    #[case::stale_first(true)]
    #[case::replacement_first(false)]
    #[tokio::test(start_paused = true)]
    async fn rejecting_expired_key_detaches_stalled_lookup(#[case] stale_first: bool) {
        let cache = EncryptionKeyCache::default();
        let retired = TransactionEncryptionKey { key_id: vec![1], ..key() };
        let current = TransactionEncryptionKey { key_id: vec![2], ..key() };
        cache.get_or_refresh(|| async { Ok(retired.clone()) }).await.unwrap();
        tokio::time::advance(cache.interval).await;
        let release = tokio::sync::Notify::new();
        let mut stalled = Box::pin(cache.get_or_refresh(|| async {
            release.notified().await;
            Ok(retired.clone())
        }));
        assert!(futures::poll!(&mut stalled).is_pending());
        cache.invalidate(&retired.key_id);
        let mut replacement = Box::pin(cache.get_or_refresh(|| async {
            tokio::task::yield_now().await;
            Ok(current.clone())
        }));
        assert!(futures::poll!(&mut replacement).is_pending());
        let finish_stale = async {
            release.notify_one();
            assert!(matches!(stalled.await, Err(KeyLookupError::NoTrustedKey)));
        };
        let finish_replacement = async {
            let result = tokio::time::timeout(Duration::from_secs(1), replacement).await.unwrap();
            assert_eq!(result.unwrap(), current);
        };
        if stale_first {
            finish_stale.await;
            finish_replacement.await;
        } else {
            finish_replacement.await;
            finish_stale.await;
        }
        assert_eq!(cache.get_or_refresh(std::future::pending).await.unwrap(), current);
    }

    #[rstest::rstest]
    #[case::duplicate(0, 1)]
    #[case::overflow(MAX_REJECTED, 2)]
    #[tokio::test]
    async fn rejection_limit_only_rechecks_a_new_id(#[case] extra: usize, #[case] expected: usize) {
        let cache = EncryptionKeyCache::default();
        let calls = AtomicUsize::new(0);
        let mut lookup = Box::pin(cache.get_or_refresh(|| async {
            calls.fetch_add(1, Ordering::SeqCst);
            tokio::task::yield_now().await;
            Ok(key())
        }));
        assert!(futures::poll!(&mut lookup).is_pending());
        for id in (0..MAX_REJECTED).chain([extra]) {
            cache.invalidate(&id.to_le_bytes());
        }
        assert_eq!(lookup.await.unwrap(), key());
        assert_eq!(calls.load(Ordering::SeqCst), expected);
        assert_eq!(cache.get_or_refresh(std::future::pending).await.unwrap(), key());
    }

    #[rstest::rstest]
    #[case::both_overflow(false)]
    #[case::rejected_then_overflow(true)]
    #[tokio::test]
    async fn overflow_exhausts_one_retry_and_allows_a_fresh_lookup(#[case] rejected: bool) {
        let cache = EncryptionKeyCache::default();
        let calls = AtomicUsize::new(0);
        let result = cache
            .get_endorsed(
                || async {
                    if calls.fetch_add(1, Ordering::SeqCst) == 0 && rejected {
                        cache.invalidate(&key().key_id);
                    } else {
                        for id in 0..=MAX_REJECTED {
                            cache.invalidate(&id.to_le_bytes());
                        }
                    }
                    Ok(key())
                },
                |_| async { panic!("an ambiguous lookup must not be endorsed") },
                |_| true,
            )
            .await;
        assert!(matches!(result, Err(KeyLookupError::NoTrustedKey)));
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(cache.get_or_refresh(|| async { Ok(key()) }).await.unwrap(), key());
    }

    #[tokio::test]
    async fn endorsement_uses_the_replacement_returned_by_the_second_lookup() {
        let cache = EncryptionKeyCache::default();
        let calls = AtomicUsize::new(0);
        let mut lookup = Box::pin(cache.get_endorsed(
            || async {
                let id = if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                    1
                } else {
                    2
                };
                tokio::task::yield_now().await;
                Ok(TransactionEncryptionKey { key_id: vec![id], ..key() })
            },
            |candidate| async {
                assert_eq!(candidate.key_id, [2]);
                Ok(candidate)
            },
            |_| true,
        ));
        assert!(futures::poll!(&mut lookup).is_pending());
        cache.invalidate(&[1]);
        cache.invalidate(&[3]);
        assert!(futures::poll!(&mut lookup).is_pending());
        cache.invalidate(&[4]);
        assert_eq!(lookup.await.unwrap().key_id, [2]);
        assert_eq!(cache.get_or_refresh(std::future::pending).await.unwrap().key_id, [2]);
    }

    #[tokio::test]
    async fn unrelated_rejections_do_not_discard_a_valid_endorsement() {
        let cache = EncryptionKeyCache::default();
        let calls = AtomicUsize::new(0);
        let fetch = || async {
            calls.fetch_add(1, Ordering::SeqCst);
            tokio::task::yield_now().await;
            Ok(key())
        };
        let mut lookup = Box::pin(cache.get_endorsed(
            fetch,
            |candidate| async {
                tokio::task::yield_now().await;
                Ok(candidate)
            },
            |_| true,
        ));
        assert!(futures::poll!(&mut lookup).is_pending());
        cache.invalidate(&[1]);
        cache.invalidate(&[2]);
        assert!(futures::poll!(&mut lookup).is_pending());
        cache.invalidate(&[3]);
        cache.invalidate(&[4]);
        assert_eq!(lookup.await.unwrap(), key());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(cache.get_or_refresh(std::future::pending).await.unwrap(), key());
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
