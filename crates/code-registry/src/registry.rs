use std::collections::BTreeSet;
use std::io;
use std::path::Path;
use std::sync::Arc;

use miden_core::mast::MastForestError;
use miden_protocol::MastForest;
use miden_protocol::block::BlockNumber;
use miden_protocol::block::code_tree::{CodePatch, CodeTree, CodeTreeRoot, CodeWitness};
use miden_protocol::code::ProcedureRoot;
use miden_protocol::errors::CodeTreeError;

use crate::RegistryCheckpoint;
use crate::history::History;

/// A snapshot of the executable forest, code tree, and witness history.
///
/// Chain snapshots share the registry until a patch registers new code.
#[derive(Clone, Debug)]
pub struct CodeRegistry {
    tree: CodeTree,
    forest: Arc<MastForest>,
    history: History,
}

impl Default for CodeRegistry {
    fn default() -> Self {
        Self::with_history(Self::DEFAULT_HISTORY_DEPTH)
    }
}

impl CodeRegistry {
    /// Number of previous blocks kept by the default registry.
    pub const DEFAULT_HISTORY_DEPTH: u32 = 50;

    /// Creates an empty registry that serves witnesses for the tip and up to `history_depth` blocks
    /// before it. The default depth is 50.
    pub fn with_history(history_depth: u32) -> Self {
        Self {
            tree: CodeTree::default(),
            forest: Arc::default(),
            history: History::new(history_depth),
        }
    }

    /// Reads a trusted local forest and rebuilds its code tree. Returns `None` for a missing file.
    ///
    /// The caller can use [`Self::root`] to find where to resume replay in its committed blocks.
    pub fn from_checkpoint(path: &Path, history_depth: u32) -> io::Result<Option<Self>> {
        let Some(forest) = RegistryCheckpoint::read_forest(path)? else {
            return Ok(None);
        };
        // Distinct forest roots can share a digest when assertion error codes differ.
        // FIXME: Remove this deduplication once the pinned VM includes the fix for
        // https://github.com/0xMiden/miden-vm/issues/4271.
        let roots: BTreeSet<_> = forest.procedure_digests().map(ProcedureRoot::from_raw).collect();
        let tree = CodeTree::with_entries(roots)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        Ok(Some(Self {
            tree,
            forest: Arc::new(forest),
            history: History::new(history_depth),
        }))
    }

    /// Returns the commitment to the registered procedure roots.
    pub fn root(&self) -> CodeTreeRoot {
        self.tree.root()
    }

    /// Returns a checkpoint that shares the current executable forest.
    pub fn checkpoint(&self) -> RegistryCheckpoint {
        RegistryCheckpoint { forest: Arc::clone(&self.forest) }
    }

    /// Returns the shared executable forest for a registered procedure.
    pub fn resolve(&self, procedure: &ProcedureRoot) -> Option<Arc<MastForest>> {
        self.tree.contains(procedure).then(|| Arc::clone(&self.forest))
    }

    /// Opens the requested procedures in input order at a root retained at `tip`.
    ///
    /// The tip is the block height of the chain snapshot that holds this registry.
    pub fn witnesses_at(
        &self,
        tip: BlockNumber,
        root: CodeTreeRoot,
        procedures: &[ProcedureRoot],
    ) -> Result<Vec<CodeWitness>, CodeRegistryError> {
        if root == self.tree.root() {
            return Ok(procedures.iter().map(|procedure| self.tree.open(procedure)).collect());
        }
        self.history.witnesses_at(&self.tree, tip, root, procedures)
    }

    /// Checks a patch against the committed code root and registers its new procedures.
    pub fn apply_patch(
        self: &mut Arc<Self>,
        block_num: BlockNumber,
        patch: &CodePatch,
        expected_root: CodeTreeRoot,
    ) -> Result<(), CodeRegistryError> {
        if let Some(missing) = patch.dependencies().find(|procedure| !self.tree.contains(procedure))
        {
            return Err(CodeRegistryError::MissingDependency(missing));
        }

        let mutations = self.tree.compute_mutations(patch.created_procedures())?;
        let actual = CodeTreeRoot::from_raw(mutations.as_mutation_set().root());
        if actual != expected_root {
            return Err(CodeRegistryError::RootMismatch { expected: expected_root, actual });
        }
        if mutations.as_mutation_set().is_empty() {
            return Ok(());
        }

        let (forest, _) = MastForest::merge([self.forest.as_ref(), patch.mast().as_ref()])?;
        let registry = Arc::make_mut(self);
        registry.history.apply(&mut registry.tree, block_num, mutations)?;
        registry.forest = Arc::new(forest);
        Ok(())
    }
}

/// An error updating the registry or querying a witness.
#[derive(Debug, thiserror::Error)]
pub enum CodeRegistryError {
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
