use std::collections::{HashMap, VecDeque};
use std::io;

use miden_node_persistence::generated;
use miden_node_persistence::miden_protobuf::Verify;
use miden_protocol::Word;
use miden_protocol::block::BlockNumber;
use miden_protocol::block::code_tree::{CodeMutationSet, CodeTree, CodeTreeRoot, CodeWitness};
use miden_protocol::code::ProcedureRoot;
use miden_protocol::crypto::merkle::smt::{LeafIndex, SMT_DEPTH, SmtLeaf, SmtProof};
use miden_protocol::crypto::merkle::{EmptySubtreeRoots, NodeIndex, SparseMerklePath};

use crate::CodeRegistryError;

/// The previous values of changed leaves and branches, and the last block that committed to them.
#[derive(Clone, Debug)]
pub(super) struct TreeChange {
    root: CodeTreeRoot,
    last_block: BlockNumber,
    leaves: HashMap<LeafIndex<SMT_DEPTH>, SmtLeaf>,
    hashes: HashMap<NodeIndex, Word>,
}

impl TreeChange {
    fn capture(tree: &CodeTree, last_block: BlockNumber, mutations: &CodeMutationSet) -> Self {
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
                node = node.parent();
                if node.is_root() || change.hashes.insert(node, ancestor.value).is_some() {
                    break;
                }
            }
            change.leaves.insert(index, proof.into_parts().1);
        }
        change
    }

    /// Writes the superseded root and its last block, followed by the old leaves and node hashes.
    ///
    /// Each leaf already carries its position. Empty subtree hashes are determined by depth, so
    /// their node positions are stored without a hash.
    fn to_proto(&self) -> generated::CodeTreeChange {
        generated::CodeTreeChange {
            root: Some(self.root.as_word().into()),
            last_block: self.last_block.as_u32(),
            leaves: self.leaves.values().cloned().map(Into::into).collect(),
            hashes: self
                .hashes
                .iter()
                .map(|(&node, &hash)| generated::CodeTreeNodeHash {
                    depth: u32::from(node.depth()),
                    position: node.position(),
                    hash: (hash != *EmptySubtreeRoots::entry(SMT_DEPTH, node.depth()))
                        .then(|| hash.into()),
                })
                .collect(),
        }
    }

    /// Restores the previous leaf contents and node hashes for a superseded root.
    ///
    /// Rebuilds the maps by position so witness queries can look up old values directly. A node
    /// with an omitted hash gets the standard empty subtree hash for its depth.
    pub(super) fn from_decoded(change: generated::DecodedCodeTreeChange) -> io::Result<Self> {
        let leaves = change
            .leaves
            .verify()
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?
            .into_iter()
            .map(|leaf| (leaf.index(), leaf))
            .collect();
        let hashes = change
            .hashes
            .into_inner()
            .into_iter()
            .map(|hash| {
                if !(1..=u32::from(SMT_DEPTH)).contains(&hash.depth) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid code registry history node depth",
                    ));
                }
                let node = NodeIndex::new(hash.depth as u8, hash.position)
                    .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
                let hash = hash
                    .hash
                    .into_inner()
                    .unwrap_or_else(|| *EmptySubtreeRoots::entry(SMT_DEPTH, node.depth()));
                Ok((node, hash))
            })
            .collect::<Result<_, _>>()?;
        Ok(Self {
            root: CodeTreeRoot::from_raw(change.root),
            last_block: BlockNumber::from(change.last_block),
            leaves,
            hashes,
        })
    }
}

/// Holds reversions for superseded roots.
///
/// The caller's chain tip determines which roots are still within the witness window.
#[derive(Clone, Debug)]
pub(super) struct History {
    retention: u32,
    changes: VecDeque<TreeChange>,
}

impl History {
    pub(super) fn new(retention: u32) -> Self {
        Self { retention, changes: VecDeque::new() }
    }

    pub(super) fn to_proto(&self) -> generated::CodeRegistryHistory {
        generated::CodeRegistryHistory {
            changes: self.changes.iter().map(TreeChange::to_proto).collect(),
        }
    }

    pub(super) fn from_changes(mut changes: VecDeque<TreeChange>, retention: u32) -> Self {
        changes.drain(..changes.len().saturating_sub(retention as usize));
        Self { retention, changes }
    }

    pub(super) fn witnesses_at(
        &self,
        tree: &CodeTree,
        tip: BlockNumber,
        root: CodeTreeRoot,
        procedures: &[ProcedureRoot],
    ) -> Result<Vec<CodeWitness>, CodeRegistryError> {
        let oldest_block = tip.saturating_sub(self.retention);
        let start = self
            .changes
            .iter()
            .position(|change| change.root == root && change.last_block >= oldest_block)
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

    /// Captures the branches of the previous root and prunes reversions outside the block window.
    pub(super) fn apply(
        &mut self,
        tree: &mut CodeTree,
        block_num: BlockNumber,
        mutations: CodeMutationSet,
    ) -> Result<(), CodeRegistryError> {
        let change = block_num
            .parent()
            .filter(|_| self.retention > 0)
            .map(|last_block| TreeChange::capture(tree, last_block, &mutations));
        tree.apply_mutations(mutations)?;
        if let Some(change) = change {
            let oldest_block = block_num.saturating_sub(self.retention);
            let expired = self.changes.partition_point(|entry| entry.last_block < oldest_block);
            self.changes.drain(..expired);
            self.changes.push_back(change);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use miden_node_persistence::miden_protobuf::DecodeMessage;

    use super::*;

    #[rstest::rstest]
    #[case::live(false)]
    #[case::restored(true)]
    fn historical_proofs_preserve_colliding_keys_and_sibling_leaves(#[case] restore: bool) {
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
        let mut tip = BlockNumber::GENESIS;
        for additions in [vec![a, b], vec![adjacent, distant], vec![c, d]] {
            expected.push((tree.root(), queries.map(|query| tree.open(&query))));
            let mutations = tree.compute_mutations(additions).unwrap();
            tip = tip.child();
            history.apply(&mut tree, tip, mutations).unwrap();
        }
        if restore {
            let changes = history
                .to_proto()
                .decode_fields()
                .unwrap()
                .changes
                .into_inner()
                .into_iter()
                .map(TreeChange::from_decoded)
                .collect::<Result<_, _>>()
                .unwrap();
            history = History::from_changes(changes, 50);
        }
        for (root, proofs) in expected {
            assert_eq!(history.witnesses_at(&tree, tip, root, &queries).unwrap(), proofs);
        }
    }
}
