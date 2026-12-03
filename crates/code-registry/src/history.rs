use std::collections::{HashMap, VecDeque};

use miden_protocol::Word;
use miden_protocol::block::BlockNumber;
use miden_protocol::block::code_tree::{CodeMutationSet, CodeTree, CodeTreeRoot, CodeWitness};
use miden_protocol::code::ProcedureRoot;
use miden_protocol::crypto::merkle::smt::{LeafIndex, SMT_DEPTH, SmtLeaf, SmtProof};
use miden_protocol::crypto::merkle::{NodeIndex, SparseMerklePath};

use crate::CodeRegistryError;

/// Old leaf contents and subtree hashes along the branches modified by one block.
#[derive(Debug)]
struct TreeChange {
    root: CodeTreeRoot,
    last_block: BlockNumber,
    leaves: HashMap<LeafIndex<SMT_DEPTH>, SmtLeaf>,
    hashes: HashMap<NodeIndex, Word>,
}

impl TreeChange {
    fn capture(tree: &CodeTree, mutations: &CodeMutationSet, last_block: BlockNumber) -> Self {
        let mut change = Self {
            root: tree.root(),
            last_block,
            leaves: HashMap::new(),
            hashes: HashMap::new(),
        };
        for &key in mutations.as_mutation_set().new_pairs().keys() {
            let index = LeafIndex::from(key);
            if change.leaves.contains_key(&index) {
                continue;
            }
            let proof = tree.open(&ProcedureRoot::from_raw(key)).into_proof();
            let mut node = NodeIndex::from(index);
            change.hashes.insert(node, proof.leaf().hash());
            for ancestor in proof.authenticated_nodes() {
                node.move_up();
                if node.is_root() || change.hashes.insert(node, ancestor.value).is_some() {
                    break;
                }
            }
            change.leaves.insert(index, proof.into_parts().1);
        }
        change
    }
}

/// Retains one reversion per change of root within the block window.
#[derive(Debug)]
pub(super) struct History {
    retention: u32,
    changes: VecDeque<TreeChange>,
    tip: Option<BlockNumber>,
}

impl History {
    pub(super) fn new(retention: u32) -> Self {
        Self {
            retention,
            changes: VecDeque::new(),
            tip: None,
        }
    }

    pub(super) fn check_height(&self, block: BlockNumber) -> Result<(), CodeRegistryError> {
        if let Some(tip) = self.tip
            && block <= tip
        {
            return Err(CodeRegistryError::OutOfOrder { block, tip });
        }
        Ok(())
    }

    pub(super) fn witnesses_at(
        &self,
        tree: &CodeTree,
        root: CodeTreeRoot,
        procedures: &[ProcedureRoot],
    ) -> Result<Vec<CodeWitness>, CodeRegistryError> {
        let start = self
            .changes
            .iter()
            .position(|change| change.root == root)
            .ok_or(CodeRegistryError::UnknownRoot(root))?;
        Ok(procedures
            .iter()
            .map(|procedure| {
                let (path, leaf) = tree.open(procedure).into_proof().into_parts();
                let index = leaf.index();
                // The first change to a node after the requested root holds its value at that root.
                let siblings =
                    NodeIndex::from(index).proof_indices().zip(path.iter()).map(|(node, hash)| {
                        self.changes
                            .range(start..)
                            .find_map(|change| change.hashes.get(&node))
                            .copied()
                            .unwrap_or(hash)
                    });
                let path = SparseMerklePath::from_sized_iter(siblings)
                    .expect("SMT witness has valid depth");
                let leaf = self
                    .changes
                    .range(start..)
                    .find_map(|change| change.leaves.get(&index))
                    .cloned()
                    .unwrap_or(leaf);
                CodeWitness::new(SmtProof::new(path, leaf).expect("SMT witness has valid depth"))
            })
            .collect())
    }

    /// Captures changed branches before applying the mutations. History advances only after the
    /// protocol accepts the tree update.
    pub(super) fn apply(
        &mut self,
        tree: &mut CodeTree,
        mutations: CodeMutationSet,
        block: BlockNumber,
    ) -> Result<(), CodeRegistryError> {
        let change = block
            .parent()
            .filter(|_| self.retention > 0 && !mutations.as_mutation_set().is_empty())
            .map(|last_block| TreeChange::capture(tree, &mutations, last_block));
        tree.apply_mutations(mutations)?;
        if let Some(change) = change {
            self.changes.push_back(change);
        }
        let oldest = block.saturating_sub(self.retention);
        while self.changes.front().is_some_and(|change| change.last_block < oldest) {
            self.changes.pop_front();
        }
        self.tip = Some(block);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn historical_proofs_preserve_colliding_keys_and_sibling_leaves() {
        let mut tree = CodeTree::default();
        let mut history = History::new(50);
        let at_leaf = |key, leaf| ProcedureRoot::from_raw(Word::from([key, 0u32, 0, leaf]));
        let [a, b, c, d, adjacent, distant, absent] = [
            at_leaf(1, 20),
            at_leaf(2, 20),
            at_leaf(3, 20),
            at_leaf(4, 20),
            at_leaf(1, 21),
            at_leaf(1, 500),
            at_leaf(9, 22),
        ];
        let queries = [a, b, c, d, adjacent, distant, absent];
        let mut expected = Vec::new();
        for (block, additions) in [(1, vec![a, b]), (2, vec![adjacent, distant]), (3, vec![c, d])] {
            expected.push((tree.root(), queries.map(|query| tree.open(&query))));
            let mutations = tree.compute_mutations(additions).unwrap();
            history.apply(&mut tree, mutations, block.into()).unwrap();
        }
        for (root, proofs) in expected {
            assert_eq!(history.witnesses_at(&tree, root, &queries).unwrap(), proofs);
        }
    }
}
