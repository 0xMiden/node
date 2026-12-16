use std::collections::BTreeSet;
use std::io;
use std::path::Path;
use std::sync::Arc;

use miden_core::mast::{MastForestError, SparseMastForest};
use miden_node_tracing::{info_span, instrument};
use miden_protocol::MastForest;
use miden_protocol::block::code_tree::{
    CodeMutationSet,
    CodeTree,
    CodeTreeRoot,
    CodeWitness,
    PartialCodeTree,
};
use miden_protocol::block::{BlockCodePatch, BlockNumber};
use miden_protocol::code::ProcedureRoot;
use miden_protocol::errors::{CodePatchError, CodeTreeError};

use crate::RegistryCheckpoint;
use crate::history::History;

/// Combines executable forests into one patch, resolving dependencies provided by other forests.
///
/// Distinct nodes can share a procedure digest, for example when assertion error codes differ.
/// A patch can publish each digest only once.
pub fn merge_code_forests<'a>(
    forests: impl IntoIterator<Item = &'a MastForest>,
) -> Result<BlockCodePatch, CodePatchError> {
    let (forest, _) = MastForest::merge(forests).map_err(CodePatchError::MastForestMerge)?;
    // TODO(0xMiden/miden-vm#4338): Remove the extraction once merging deduplicates roots by digest.
    let selected = SparseMastForest::from_procedure_roots(&forest, forest.procedure_roots())
        .map_err(CodePatchError::MastForestMerge)?;
    let (forest, _) = selected
        .to_mast_forest_with_externals()
        .map_err(CodePatchError::MastForestMerge)?;
    BlockCodePatch::new(Arc::new(forest))
}

/// A patch and its computed code-tree mutations.
///
/// The writer is exclusively borrowed until the update is applied or discarded. Validation
/// leaves the registry untouched and defers merging the forest until apply.
pub struct ValidatedCodePatch<'a> {
    registry: &'a mut Arc<CodeRegistry>,
    patch: &'a BlockCodePatch,
    mutations: CodeMutationSet,
}

impl ValidatedCodePatch<'_> {
    /// Returns the code tree root that applying the patch will produce.
    pub fn root(&self) -> CodeTreeRoot {
        CodeTreeRoot::from_raw(self.mutations.as_mutation_set().root())
    }

    /// Reports whether the patch registers any new procedure roots.
    pub fn changes_root(&self) -> bool {
        !self.mutations.as_mutation_set().is_empty()
    }

    /// Merges the new code into the registry and records the superseded root for witness queries.
    pub fn apply(self, block_num: BlockNumber) -> Result<(), CodeRegistryError> {
        if !self.changes_root() {
            return Ok(());
        }

        let (forest, _) =
            MastForest::merge([self.registry.forest.as_ref(), self.patch.mast().as_ref()])?;
        let registry = Arc::make_mut(self.registry);
        Arc::make_mut(&mut registry.history).apply(
            &mut registry.tree,
            block_num,
            self.mutations,
        )?;
        registry.forest = Arc::new(forest);
        Ok(())
    }
}

/// A snapshot of the executable forest, code tree, and witness history.
///
/// Copy-on-write lets readers keep their committed snapshot while a code-changing block updates
/// the tree and witness history. The copy shares the forest, and applying the patch replaces it
/// with the merged forest. In a local benchmark, copying a code tree with 4,096 procedure roots
/// took about 0.7 ms at p95.
#[derive(Clone, Debug)]
pub struct CodeRegistry {
    tree: CodeTree,
    forest: Arc<MastForest>,
    history: Arc<History>,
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
        Self::new(CodeTree::default(), MastForest::default(), history_depth)
    }

    fn new(tree: CodeTree, forest: MastForest, history_depth: u32) -> Self {
        Self {
            tree,
            forest: Arc::new(forest),
            history: Arc::new(History::new(history_depth)),
        }
    }

    /// Restores witness history from a trusted checkpoint and rebuilds its code tree from the
    /// forest. Returns [`io::ErrorKind::NotFound`] if the file is missing.
    ///
    /// The caller can use [`Self::root`] to find where to resume replay in its committed blocks.
    #[instrument(name = "code_registry.restore", level = "info", fields(path = path))]
    pub fn from_checkpoint(path: &Path, history_depth: u32) -> io::Result<Self> {
        let (forest, changes) = RegistryCheckpoint::read(path)?;
        let mut registry = Self::from_forest(forest, history_depth)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        registry.history = Arc::new(History::from_changes(changes, history_depth));
        Ok(registry)
    }

    /// Builds a registry for the procedure roots in a trusted executable forest.
    pub fn from_forest(forest: MastForest, history_depth: u32) -> Result<Self, CodeTreeError> {
        let tree =
            info_span!("build_code_tree", code_registry.procedure_count = forest.num_procedures(),)
                .in_scope(|| {
                    // Distinct forest roots can share a digest when assertion error codes differ.
                    // FIXME: Remove this deduplication once the pinned VM includes the fix for
                    // https://github.com/0xMiden/miden-vm/issues/4271.
                    let roots: BTreeSet<_> =
                        forest.procedure_digests().map(ProcedureRoot::from_raw).collect();
                    CodeTree::with_entries(roots)
                })?;
        Ok(Self::new(tree, forest, history_depth))
    }

    /// Returns the commitment to the registered procedure roots.
    pub fn root(&self) -> CodeTreeRoot {
        self.tree.root()
    }

    /// Shares the dense forest for a processor cold start.
    pub fn forest(&self) -> Arc<MastForest> {
        Arc::clone(&self.forest)
    }

    /// Whether this registry retains every procedure previously published in `earlier`.
    pub fn contains_all(&self, earlier: &Self) -> bool {
        earlier
            .forest
            .procedure_digests()
            .all(|digest| self.tree.contains(&ProcedureRoot::from_raw(digest)))
    }

    /// Returns a checkpoint that shares the current executable forest and witness history.
    pub fn checkpoint(&self) -> RegistryCheckpoint {
        RegistryCheckpoint {
            forest: Arc::clone(&self.forest),
            history: Arc::clone(&self.history),
        }
    }

    /// Returns a shared handle to the entire executable forest if the procedure is registered.
    pub fn resolve(&self, procedure: &ProcedureRoot) -> Option<Arc<MastForest>> {
        self.tree.contains(procedure).then(|| Arc::clone(&self.forest))
    }

    /// Opens the procedures a block creates against this registry's code tree.
    pub fn partial_tree(
        &self,
        procedures: &BTreeSet<ProcedureRoot>,
    ) -> Result<PartialCodeTree, CodeTreeError> {
        let mut tree = PartialCodeTree::new(self.root());
        for procedure in procedures {
            tree.track_procedure(self.tree.open(procedure))?;
        }
        Ok(tree)
    }

    /// Returns presence or absence proofs in input order at a root retained at `tip`.
    ///
    /// The tip is the block height of the chain snapshot that holds this registry. It can advance
    /// while the registry stays unchanged, so the caller supplies it to age historical roots.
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

    /// Checks the patch's dependencies and verifies the computed root against the block commitment.
    ///
    /// The caller can persist the block before applying the patch. Readers can continue using the
    /// committed registry during that write. The forest merge runs when the patch is applied.
    pub fn validate_patch<'a>(
        self: &'a mut Arc<Self>,
        patch: &'a BlockCodePatch,
        expected_root: CodeTreeRoot,
    ) -> Result<ValidatedCodePatch<'a>, CodeRegistryError> {
        if let Some(missing) = patch
            .dependencies()
            .into_iter()
            .find(|procedure| !self.tree.contains(procedure))
        {
            return Err(CodeRegistryError::MissingDependency(missing));
        }

        let mutations = self.tree.compute_mutations(patch.created_procedures())?;
        let actual = CodeTreeRoot::from_raw(mutations.as_mutation_set().root());
        if actual != expected_root {
            return Err(CodeRegistryError::RootMismatch { expected: expected_root, actual });
        }
        Ok(ValidatedCodePatch { registry: self, patch, mutations })
    }

    /// Validates and registers the procedures published in a block.
    pub fn apply_patch(
        self: &mut Arc<Self>,
        block_num: BlockNumber,
        patch: &BlockCodePatch,
        expected_root: CodeTreeRoot,
    ) -> Result<(), CodeRegistryError> {
        self.validate_patch(patch, expected_root)?.apply(block_num)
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
