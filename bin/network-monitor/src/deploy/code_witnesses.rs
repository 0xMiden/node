use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroUsize;

use anyhow::{Result, ensure};
use miden_node_utils::lru_cache::LruCache;
use miden_protocol::Word;
use miden_protocol::block::code_tree::{CodeTreeRoot, CodeWitness};
use miden_protocol::code::ProcedureRoot;

/// Shares verified code witnesses across counter transactions.
///
/// A witness proves presence or absence at a specific code tree root. Blocks that publish
/// no new code share that root, even when other parts of the chain state change.
#[derive(Clone)]
pub(crate) struct CodeWitnessCache(LruCache<(Word, Word), CodeWitness>);

impl Default for CodeWitnessCache {
    fn default() -> Self {
        Self(LruCache::new(NonZeroUsize::new(512).unwrap()))
    }
}

impl CodeWitnessCache {
    /// Fetches missing witnesses once and returns all witnesses in request order.
    pub(super) async fn get_or_fetch(
        &self,
        root: CodeTreeRoot,
        procedures: &[ProcedureRoot],
        fetch: impl AsyncFnOnce(&[ProcedureRoot]) -> Result<Vec<CodeWitness>>,
    ) -> Result<Vec<CodeWitness>> {
        let key = |procedure: ProcedureRoot| (root.as_word(), procedure.as_word());
        let mut witnesses = BTreeMap::new();
        let mut missing = BTreeSet::new();
        for &procedure in procedures {
            if let Some(witness) = self.0.get(&key(procedure)) {
                witnesses.insert(procedure, witness);
            } else {
                missing.insert(procedure);
            }
        }

        if !missing.is_empty() {
            let missing: Vec<_> = missing.into_iter().collect();
            let fetched = fetch(&missing).await?;
            ensure!(fetched.len() == missing.len(), "unexpected number of code witnesses");
            for (procedure, witness) in missing.into_iter().zip(fetched) {
                self.0.put(key(procedure), witness.clone());
                witnesses.insert(procedure, witness);
            }
        }

        Ok(procedures.iter().map(|procedure| witnesses[procedure].clone()).collect())
    }
}

#[cfg(test)]
mod tests {
    use miden_protocol::block::code_tree::CodeTree;

    use super::*;

    #[tokio::test]
    async fn repeated_requests_fetch_only_missing_procedures_and_keep_request_order() -> Result<()>
    {
        let a = ProcedureRoot::from_raw(Word::from([1u32; 4]));
        let b = ProcedureRoot::from_raw(Word::from([2u32; 4]));
        let tree = CodeTree::with_entries([a])?;
        let cache = CodeWitnessCache::default();

        cache.get_or_fetch(tree.root(), &[a], async |_| Ok(vec![tree.open(&a)])).await?;
        let next = cache.clone();
        let witnesses = next
            .get_or_fetch(tree.root(), &[b, a, b], async |missing| {
                assert_eq!(missing, &[b]);
                Ok(vec![tree.open(&b)])
            })
            .await?;
        assert_eq!(witnesses, [tree.open(&b), tree.open(&a), tree.open(&b)]);

        let cached = cache
            .get_or_fetch(tree.root(), &[a, b], async |_| {
                anyhow::bail!("both witnesses should be cached")
            })
            .await?;
        assert_eq!(cached, [tree.open(&a), tree.open(&b)]);
        Ok(())
    }

    #[tokio::test]
    async fn a_new_root_requires_a_fresh_witness_and_failed_fetches_are_retried() -> Result<()> {
        let procedure = ProcedureRoot::from_raw(Word::from([1u32; 4]));
        let mut tree = CodeTree::with_entries([])?;
        let cache = CodeWitnessCache::default();
        cache
            .get_or_fetch(tree.root(), &[procedure], async |_| Ok(vec![tree.open(&procedure)]))
            .await?;

        tree.insert(procedure)?;
        let result = cache
            .get_or_fetch(tree.root(), &[procedure], async |_| anyhow::bail!("RPC unavailable"))
            .await;
        assert!(result.is_err());

        let witnesses = cache
            .get_or_fetch(tree.root(), &[procedure], async |missing| {
                assert_eq!(missing, &[procedure]);
                Ok(vec![tree.open(&procedure)])
            })
            .await?;
        assert_eq!(witnesses, [tree.open(&procedure)]);
        Ok(())
    }
}
