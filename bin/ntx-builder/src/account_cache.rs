use std::num::NonZeroUsize;
use std::sync::Arc;

use miden_node_tracing::warn;
use miden_node_utils::lru_cache::LruCache;
use miden_protocol::account::{Account, AccountId};

use crate::db::queries::account_effect::NetworkAccountEffect;

/// A network account held by the [`AccountCache`].
#[derive(Clone)]
pub enum CachedAccount {
    /// The full account at the latest committed block, with executable code.
    Full(Arc<Account>),
    /// The account has more entries than the RPC service returns in one response, so its storage
    /// map entries and vault assets are fetched on demand.
    TooLarge,
}

/// Network accounts kept in memory between transactions.
///
/// Only network transactions change a network account, and the builder runs at most one at a time
/// per account. Applying the patches of committed blocks therefore keeps a cached account at the
/// committed state. Each attempt still checks the cached account against the account witness of its
/// reference block, and loads it again on a mismatch.
#[derive(Clone)]
pub struct AccountCache(LruCache<AccountId, CachedAccount>);

impl AccountCache {
    pub fn new(capacity: NonZeroUsize) -> Self {
        Self(LruCache::new(capacity))
    }

    pub fn get(&self, account_id: AccountId) -> Option<CachedAccount> {
        self.0.get(&account_id)
    }

    pub fn insert(&self, account: Arc<Account>) {
        self.0.put(account.id(), CachedAccount::Full(account));
    }

    pub fn mark_too_large(&self, account_id: AccountId) {
        self.0.put(account_id, CachedAccount::TooLarge);
    }

    pub fn remove(&self, account_id: AccountId) {
        self.0.remove(&account_id);
    }

    /// Applies the network account updates of a committed block to the cached accounts.
    ///
    /// An account is removed when its update replaces the code or fails to apply, so the next
    /// attempt loads it again. Code from a block lacks the procedure bodies that validators need to
    /// replay a transaction.
    pub fn apply_updates(&self, updates: &[(AccountId, NetworkAccountEffect)]) {
        for (account_id, effect) in updates {
            let Some(CachedAccount::Full(account)) = self.get(*account_id) else {
                continue;
            };
            let NetworkAccountEffect::Updated(patch) = effect else {
                self.remove(*account_id);
                continue;
            };
            if !patch.code().is_empty() {
                self.remove(*account_id);
                continue;
            }

            let mut account = Arc::unwrap_or_clone(account);
            match account.apply_patch(patch) {
                Ok(()) => self.insert(Arc::new(account)),
                Err(err) => {
                    warn!(
                        &err,
                        "failed to apply a committed patch to a cached account",
                        account.id = *account_id
                    );
                    self.remove(*account_id);
                },
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::num::NonZeroUsize;
    use std::sync::Arc;

    use miden_protocol::Felt;
    use miden_protocol::account::{
        Account,
        AccountCodePatch,
        AccountPatch,
        AccountStoragePatch,
        AccountVaultPatch,
    };
    use miden_protocol::asset::{Asset, FungibleAsset};
    use rstest::rstest;

    use super::{AccountCache, CachedAccount};
    use crate::db::queries::account_effect::NetworkAccountEffect;
    use crate::test_utils::{mock_network_account_id_seeded, mock_network_account_update};

    fn cache_with(account: &Account) -> AccountCache {
        let cache = AccountCache::new(NonZeroUsize::new(4).unwrap());
        cache.insert(Arc::new(account.clone()));
        cache
    }

    fn cached(cache: &AccountCache, account: &Account) -> Option<Account> {
        match cache.get(account.id()) {
            Some(CachedAccount::Full(account)) => Some(Account::clone(&account)),
            _ => None,
        }
    }

    /// A patch that adds an asset and moves the nonce of `account` forward.
    fn deposit(account: &Account, code: AccountCodePatch) -> AccountPatch {
        let asset = Asset::from(FungibleAsset::new(FungibleAsset::mock_issuer(), 10).unwrap());
        let vault =
            AccountVaultPatch::new(BTreeMap::from([(asset.id(), asset.to_value_word())])).unwrap();
        AccountPatch::new(
            account.id(),
            AccountStoragePatch::new(),
            vault,
            code,
            Some(account.nonce() + Felt::ONE),
        )
        .unwrap()
    }

    #[test]
    fn committed_patches_keep_the_cached_account_current() {
        let (account, _) = mock_network_account_update();
        let cache = cache_with(&account);
        let patch = deposit(&account, AccountCodePatch::new(None));
        let mut expected = account.clone();
        expected.apply_patch(&patch).unwrap();

        cache.apply_updates(&[(account.id(), NetworkAccountEffect::Updated(patch))]);

        assert_eq!(cached(&cache, &account), Some(expected));
    }

    #[rstest]
    #[case::code_upgrade(|account: &Account| NetworkAccountEffect::Updated(
        deposit(account, AccountCodePatch::new(Some(account.code().clone())))
    ))]
    #[case::failed_patch(|_: &Account| NetworkAccountEffect::Updated(
        AccountPatch::empty(mock_network_account_id_seeded(9))
    ))]
    #[case::created(|_: &Account| NetworkAccountEffect::Created(mock_network_account_update().0))]
    fn updates_that_cannot_be_patched_remove_the_cached_account(
        #[case] effect: fn(&Account) -> NetworkAccountEffect,
    ) {
        let (account, _) = mock_network_account_update();
        let cache = cache_with(&account);

        cache.apply_updates(&[(account.id(), effect(&account))]);

        assert!(cache.get(account.id()).is_none());
    }
}
