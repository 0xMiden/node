use std::sync::Arc;

use miden_core::mast::MastForestError;
use miden_protocol::MastForest;
use miden_protocol::block::BlockNumber;
use miden_protocol::block::code_tree::{CodePatch, CodeTree, CodeTreeRoot, CodeWitness};
use miden_protocol::code::ProcedureRoot;
use miden_protocol::errors::CodeTreeError;

use crate::history::History;

/// Holds the executable code for every procedure registered in the code tree.
#[derive(Debug)]
pub struct CodeRegistry {
    tree: CodeTree,
    forest: Arc<MastForest>,
    history: History,
}

impl Default for CodeRegistry {
    fn default() -> Self {
        Self::with_history(50)
    }
}

impl CodeRegistry {
    /// Creates an empty registry that serves the tip and the preceding number of blocks. The
    /// default window covers the previous 50 blocks.
    pub fn with_history(previous_blocks: u32) -> Self {
        Self {
            tree: CodeTree::default(),
            forest: Arc::default(),
            history: History::new(previous_blocks),
        }
    }

    /// Returns the commitment to the registered procedure roots.
    pub fn root(&self) -> CodeTreeRoot {
        self.tree.root()
    }

    /// Returns the shared executable forest for a registered procedure.
    pub fn resolve(&self, procedure: &ProcedureRoot) -> Option<Arc<MastForest>> {
        self.tree.contains(procedure).then(|| Arc::clone(&self.forest))
    }

    /// Opens the requested procedures in input order. Each witness proves presence or absence
    /// against the requested root.
    pub fn witnesses_at(
        &self,
        root: CodeTreeRoot,
        procedures: &[ProcedureRoot],
    ) -> Result<Vec<CodeWitness>, CodeRegistryError> {
        if root == self.root() {
            return Ok(procedures.iter().map(|procedure| self.tree.open(procedure)).collect());
        }
        self.history.witnesses_at(&self.tree, root, procedures)
    }

    /// Registers the procedures in a patch if its dependencies are available and the resulting code
    /// tree root matches the expected commitment. An error preserves the previous registry.
    ///
    /// Supply blocks in increasing height order. During replay, heights with empty patches may
    /// be skipped. Apply an empty patch at the final tip if needed to check its root and advance
    /// the retention window.
    pub fn apply_patch(
        &mut self,
        block: BlockNumber,
        patch: &CodePatch,
        expected_root: CodeTreeRoot,
    ) -> Result<(), CodeRegistryError> {
        self.history.check_height(block)?;
        if let Some(missing) = patch.dependencies().find(|procedure| !self.tree.contains(procedure))
        {
            return Err(CodeRegistryError::MissingDependency(missing));
        }

        let mutations = self.tree.compute_mutations(patch.created_procedures())?;
        let actual = CodeTreeRoot::from_raw(mutations.as_mutation_set().root());
        if actual != expected_root {
            return Err(CodeRegistryError::RootMismatch { expected: expected_root, actual });
        }
        let merged = if mutations.as_mutation_set().is_empty() {
            None
        } else {
            Some(MastForest::merge([self.forest.as_ref(), patch.mast().as_ref()])?.0)
        };
        self.history.apply(&mut self.tree, mutations, block)?;
        if let Some(forest) = merged {
            self.forest = Arc::new(forest);
        }
        Ok(())
    }
}

/// An error updating the registry or querying a witness.
#[derive(Debug, thiserror::Error)]
pub enum CodeRegistryError {
    #[error("block {block} must follow registry tip {tip}")]
    OutOfOrder { block: BlockNumber, tip: BlockNumber },
    #[error("code tree root {0} is unavailable")]
    UnknownRoot(CodeTreeRoot),
    #[error("patch depends on unregistered procedure {0}")]
    MissingDependency(ProcedureRoot),
    #[error("expected code tree root {expected}, computed {actual}")]
    RootMismatch {
        expected: CodeTreeRoot,
        actual: CodeTreeRoot,
    },
    #[error(transparent)]
    CodeTree(#[from] CodeTreeError),
    #[error(transparent)]
    Merge(#[from] MastForestError),
}
