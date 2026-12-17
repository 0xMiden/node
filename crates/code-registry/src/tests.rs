use std::convert::Infallible;
use std::future::{Future, ready};
use std::sync::Arc;

use miden_core::mast::{BasicBlockNodeBuilder, DenseMastForestBuilder};
use miden_core::operations::Operation;
use miden_protocol::block::code_tree::{CodeTree, CodeTreeRoot};
use miden_protocol::block::{BlockCodePatch, BlockHeader, BlockNumber};
use miden_protocol::code::ProcedureRoot;
use miden_protocol::testing::assembler::assemble_test_package;
use miden_protocol::{Felt, Word};
use rstest::rstest;

use crate::{CodePatchReader, CodeRegistry, CodeRegistryError, CommittedCodePatch};

fn procedure(body: &str) -> (ProcedureRoot, BlockCodePatch) {
    let source = format!("pub proc entry {body} end");
    let package = assemble_test_package("registry-test", "test::registry", &source);
    let patch = BlockCodePatch::new(package.mast_forest().clone()).unwrap();
    let root = patch.created_procedures().into_iter().next().unwrap();
    (root, patch)
}

struct InMemoryPatchReader([CommittedCodePatch; 3]);

impl CodePatchReader for InMemoryPatchReader {
    type Error = Infallible;

    fn find_code_patch_height(
        &self,
        root: CodeTreeRoot,
    ) -> impl Future<Output = Result<Option<BlockNumber>, Self::Error>> + Send {
        ready(Ok(self.0.iter().rfind(|row| row.root == root).map(|row| row.block_num)))
    }

    fn next_patch_chunk(
        &self,
        next_block: u64,
        limit: u32,
    ) -> impl Future<Output = Result<Vec<CommittedCodePatch>, Self::Error>> + Send {
        ready(Ok(self
            .0
            .iter()
            .filter(|row| row.block_num.as_u64() >= next_block)
            .take(limit as usize)
            .map(|row| CommittedCodePatch {
                block_num: row.block_num,
                root: row.root,
                patch: row.patch.clone(),
            })
            .collect()))
    }
}

const SECOND_PATCH_HEIGHT: u32 = 10;
const EARLIEST_THIRD_PATCH_HEIGHT: u32 = SECOND_PATCH_HEIGHT + 1;
const FIRST_ROOT_EXPIRY: u32 = SECOND_PATCH_HEIGHT + CodeRegistry::DEFAULT_HISTORY_DEPTH;

#[rstest]
#[case::consecutive_patch(EARLIEST_THIRD_PATCH_HEIGHT, EARLIEST_THIRD_PATCH_HEIGHT, true)]
#[case::last_retained_block(EARLIEST_THIRD_PATCH_HEIGHT, FIRST_ROOT_EXPIRY - 1, true)]
#[case::expired_after_last_patch(EARLIEST_THIRD_PATCH_HEIGHT, FIRST_ROOT_EXPIRY, false)]
#[case::retained_at_next_patch(FIRST_ROOT_EXPIRY - 1, FIRST_ROOT_EXPIRY - 1, true)]
#[case::expired_at_next_patch(FIRST_ROOT_EXPIRY, FIRST_ROOT_EXPIRY, false)]
#[tokio::test]
async fn replay_ages_witness_history_by_block_height(
    #[case] third_patch_height: u32,
    #[case] tip_height: u32,
    #[case] first_root_retained: bool,
) {
    let (dependency, first) = procedure("push.1 drop");
    let (caller, second) = procedure(&format!("call.{dependency}"));
    let (unrelated, third) = procedure("push.2 drop");
    let first_tree = CodeTree::with_entries([dependency]).unwrap();
    let second_root = CodeTree::with_entries([dependency, caller]).unwrap().root();
    let final_root = CodeTree::with_entries([dependency, caller, unrelated]).unwrap().root();
    let reader = InMemoryPatchReader([
        CommittedCodePatch {
            block_num: BlockNumber::GENESIS,
            root: first_tree.root(),
            patch: first,
        },
        CommittedCodePatch {
            block_num: BlockNumber::from(SECOND_PATCH_HEIGHT),
            root: second_root,
            patch: second,
        },
        CommittedCodePatch {
            block_num: BlockNumber::from(third_patch_height),
            root: final_root,
            patch: third,
        },
    ]);
    let header = BlockHeader::mock(tip_height, None, None, &[]);
    let tip = BlockHeader::new(
        header.prev_block_commitment(),
        header.block_num(),
        header.chain_commitment(),
        header.account_root(),
        header.nullifier_root(),
        final_root,
        header.note_root(),
        header.transactions_commitment(),
        header.validator_config().clone(),
        header.fee_parameters().clone(),
        header.protocol_config_commitment(),
        None,
        header.timestamp(),
    );
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("code-registry.checkpoint");
    let registry = CodeRegistry::restore(&path, &reader, &tip).await.unwrap();
    let witness = registry.witnesses_at(tip.block_num(), first_tree.root(), &[caller]);
    assert!(matches!(
        registry.witnesses_at(tip.block_num(), CodeRegistry::default().root(), &[caller]),
        Err(CodeRegistryError::UnknownRoot(_))
    ));
    if first_root_retained {
        assert_eq!(witness.unwrap(), [first_tree.open(&caller)]);
    } else {
        assert!(
            matches!(witness, Err(CodeRegistryError::UnknownRoot(root)) if root == first_tree.root())
        );
    }
}

#[test]
fn later_patch_resolves_previously_registered_code() {
    let mut registry = Arc::new(CodeRegistry::default());
    let (dependency, first) = procedure("push.1 drop");
    let (caller, second) = procedure(&format!("call.{dependency}"));
    let first_root = CodeTree::with_entries([dependency]).unwrap().root();
    let second_root = CodeTree::with_entries([dependency, caller]).unwrap().root();

    registry.apply_patch(BlockNumber::ONE, &first, first_root).unwrap();
    let tip = 2_u32.into();
    registry.apply_patch(tip, &second, second_root).unwrap();

    let forest = registry.resolve(&caller).unwrap();
    assert!(forest.find_procedure_root(caller.as_word()).is_some());
    assert!(forest.find_procedure_root(dependency.as_word()).is_some());
    assert!(forest.nodes().iter().all(|node| !node.is_external()));

    let absent = ProcedureRoot::mock(42);
    assert!(registry.resolve(&absent).is_none());
    let witnesses = registry.witnesses_at(tip, second_root, &[caller, absent, dependency]).unwrap();
    let [caller_proof, absent_proof, dependency_proof] = witnesses.as_slice() else {
        panic!("expected one witness per requested root");
    };
    let present = Word::from([1, 0, 0, 0u32]);
    caller_proof
        .proof()
        .verify_presence(&caller.as_word(), &present, &second_root.as_word())
        .unwrap();
    absent_proof
        .proof()
        .verify_unset(&absent.as_word(), &second_root.as_word())
        .unwrap();
    dependency_proof
        .proof()
        .verify_presence(&dependency.as_word(), &present, &second_root.as_word())
        .unwrap();

    let historical = registry.witnesses_at(tip, first_root, &[caller, dependency]).unwrap();
    historical[0]
        .proof()
        .verify_unset(&caller.as_word(), &first_root.as_word())
        .unwrap();
    historical[1]
        .proof()
        .verify_presence(&dependency.as_word(), &present, &first_root.as_word())
        .unwrap();
}

#[test]
fn applying_a_patch_preserves_the_previous_registry_snapshot() {
    let mut registry = Arc::new(CodeRegistry::default());
    let old_root = registry.root();
    let previous = Arc::clone(&registry);
    let (procedure, patch) = procedure("push.1 drop");
    let tree = CodeTree::with_entries([procedure]).unwrap();
    let validated = registry.validate_patch(&patch, tree.root()).unwrap();

    let witness = previous
        .witnesses_at(BlockNumber::GENESIS, old_root, &[procedure])
        .unwrap()
        .pop()
        .unwrap();
    witness.proof().verify_unset(&procedure.as_word(), &old_root.as_word()).unwrap();

    validated.apply(BlockNumber::ONE).unwrap();
    assert!(previous.resolve(&procedure).is_none());
    assert!(matches!(
        previous.witnesses_at(BlockNumber::GENESIS, tree.root(), &[procedure]),
        Err(CodeRegistryError::UnknownRoot(_))
    ));
    assert_eq!(
        registry.witnesses_at(BlockNumber::ONE, tree.root(), &[procedure]).unwrap(),
        [tree.open(&procedure)]
    );
    assert!(registry.resolve(&procedure).is_some());
}

#[test]
fn failed_update_preserves_registered_code() {
    let mut registry = Arc::new(CodeRegistry::default());
    let (dependency, first) = procedure("push.1 drop");
    let (caller, second) = procedure(&format!("call.{dependency}"));
    let first_root = CodeTree::with_entries([dependency]).unwrap().root();
    let combined_root = CodeTree::with_entries([dependency, caller]).unwrap().root();

    assert!(matches!(
        registry.apply_patch(BlockNumber::ONE, &second, combined_root),
        Err(CodeRegistryError::MissingDependency(root)) if root == dependency
    ));
    assert!(registry.resolve(&caller).is_none());
    registry.apply_patch(BlockNumber::ONE, &first, first_root).unwrap();

    assert!(matches!(
        registry.apply_patch(2_u32.into(), &second, first_root),
        Err(CodeRegistryError::RootMismatch { expected, actual }) if expected == first_root && actual == combined_root
    ));
    assert_eq!(registry.root(), first_root);
    assert!(registry.resolve(&caller).is_none());
    assert!(
        registry
            .resolve(&dependency)
            .unwrap()
            .find_procedure_root(dependency.as_word())
            .is_some()
    );
    assert_eq!(registry.validate_patch(&second, combined_root).unwrap().root(), combined_root);
    assert_eq!(registry.root(), first_root);
    assert!(registry.resolve(&caller).is_none());
    registry
        .validate_patch(&second, combined_root)
        .unwrap()
        .apply(2_u32.into())
        .unwrap();
    assert_eq!(registry.root(), combined_root);
    assert!(registry.resolve(&caller).is_some());
}

#[test]
fn empty_and_repeated_patches_check_the_expected_root() {
    let mut registry = Arc::new(CodeRegistry::default());
    let empty_root = registry.root();
    let (procedure, patch) = procedure("push.2 drop");
    let registered_root = CodeTree::with_entries([procedure]).unwrap().root();
    registry.apply_patch(BlockNumber::ONE, &patch, registered_root).unwrap();

    for unchanged in [&BlockCodePatch::default(), &patch] {
        assert!(matches!(
            registry.apply_patch(2_u32.into(), unchanged, empty_root),
            Err(CodeRegistryError::RootMismatch { expected, actual }) if expected == empty_root && actual == registered_root
        ));
        registry.apply_patch(2_u32.into(), unchanged, registered_root).unwrap();
        assert_eq!(registry.root(), registered_root);
        assert!(registry.resolve(&procedure).is_some());
    }
}

#[test]
fn historical_roots_expire_without_registry_updates() {
    let mut registry = Arc::new(CodeRegistry::with_history(3));
    let (first, patch) = procedure("push.1 drop");
    let (second, addition) = procedure("push.2 drop");
    let empty = registry.root();
    let first_tree = CodeTree::with_entries([first]).unwrap();
    let tip_root = CodeTree::with_entries([first, second]).unwrap().root();
    let procedures = [first, second];

    registry.apply_patch(BlockNumber::ONE, &patch, first_tree.root()).unwrap();
    registry.apply_patch(5_u32.into(), &addition, tip_root).unwrap();
    assert!(matches!(
        registry.witnesses_at(5_u32.into(), empty, &procedures),
        Err(CodeRegistryError::UnknownRoot(_))
    ));

    let expected = procedures.map(|procedure| first_tree.open(&procedure));
    assert_eq!(
        registry.witnesses_at(7_u32.into(), first_tree.root(), &procedures).unwrap(),
        expected
    );
    assert!(matches!(
        registry.witnesses_at(8_u32.into(), first_tree.root(), &procedures),
        Err(CodeRegistryError::UnknownRoot(_))
    ));
    assert!(registry.witnesses_at(8_u32.into(), tip_root, &procedures).is_ok());
}

#[test]
fn zero_retention_serves_only_the_current_root() {
    let mut registry = Arc::new(CodeRegistry::with_history(0));
    let (procedure, patch) = procedure("push.2 drop");
    let empty = registry.root();
    let tree = CodeTree::with_entries([procedure]).unwrap();
    registry.apply_patch(BlockNumber::ONE, &patch, tree.root()).unwrap();
    assert!(matches!(
        registry.witnesses_at(BlockNumber::ONE, empty, &[procedure]),
        Err(CodeRegistryError::UnknownRoot(_))
    ));
    assert_eq!(
        registry.witnesses_at(BlockNumber::ONE, tree.root(), &[procedure]).unwrap(),
        [tree.open(&procedure)]
    );
}

#[test]
fn merged_patch_publishes_each_procedure_digest_once() {
    let forests = [Felt::ONE, Felt::from_u32(2)].map(|error_code| {
        let mut builder = DenseMastForestBuilder::new();
        let root = builder
            .push_node(BasicBlockNodeBuilder::new(vec![Operation::Assert(error_code)]))
            .unwrap();
        builder.mark_root(root);
        builder.build().unwrap()
    });
    let patch = crate::merge_code_forests(&forests).unwrap();
    let digest = forests[0].procedure_digests().next().unwrap();
    assert_eq!(patch.created_procedures(), [ProcedureRoot::from_raw(digest)].into());
}

#[test]
fn checkpoint_restores_a_forest_with_repeated_procedure_digests() {
    let mut builder = DenseMastForestBuilder::new();
    for error_code in [Felt::ONE, Felt::from_u32(2)] {
        let root = builder
            .push_node(BasicBlockNodeBuilder::new(vec![Operation::Assert(error_code)]))
            .unwrap();
        builder.mark_root(root);
    }
    let forest = Arc::new(builder.build().unwrap());
    let digests: Vec<_> = forest.procedure_digests().collect();
    assert_eq!(digests, [digests[0]; 2]);
    let procedure = ProcedureRoot::from_raw(digests[0]);

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("code-registry.checkpoint");
    crate::RegistryCheckpoint {
        forest: Arc::clone(&forest),
        history: Arc::new(crate::history::History::new(0)),
    }
    .save(&path)
    .unwrap();

    let restored = CodeRegistry::from_checkpoint(&path, 0).unwrap();
    assert_eq!(restored.root(), CodeTree::with_entries([procedure]).unwrap().root());
    assert_eq!(restored.resolve(&procedure).unwrap(), forest);
}

#[test]
fn checkpoint_restores_executable_code_and_resumes_from_the_committed_root() {
    let dir = tempfile::tempdir().unwrap();
    let checkpoint_file = dir.path().join("code-registry.checkpoint");
    let mut registry = Arc::new(CodeRegistry::default());
    let (first, patch) = procedure("push.1 drop");
    let (second, addition) = procedure(&format!("call.{first}"));
    let (third, later) = procedure("push.3 drop");
    let first_root = CodeTree::with_entries([first]).unwrap().root();
    let saved = CodeTree::with_entries([first, second]).unwrap();
    let tip = CodeTree::with_entries([first, second, third]).unwrap().root();

    registry.apply_patch(BlockNumber::ONE, &patch, first_root).unwrap();
    registry.apply_patch(2_u32.into(), &addition, saved.root()).unwrap();
    registry.checkpoint().save(&checkpoint_file).unwrap();

    let mut restored = Arc::new(CodeRegistry::from_checkpoint(&checkpoint_file, 50).unwrap());
    assert_eq!(restored.root(), saved.root());
    assert_eq!(restored.resolve(&second), registry.resolve(&second));
    assert_eq!(
        restored.witnesses_at(2_u32.into(), saved.root(), &[first]).unwrap(),
        [saved.open(&first)]
    );
    let first_tree = CodeTree::with_entries([first]).unwrap();
    assert_eq!(
        restored.witnesses_at(2_u32.into(), first_root, &[first, second]).unwrap(),
        [first_tree.open(&first), first_tree.open(&second)]
    );
    restored.apply_patch(3_u32.into(), &later, tip).unwrap();
    assert_eq!(
        restored.witnesses_at(3_u32.into(), saved.root(), &[third]).unwrap(),
        [saved.open(&third)]
    );
    assert_eq!(
        restored.witnesses_at(3_u32.into(), first_root, &[third, second]).unwrap(),
        [first_tree.open(&third), first_tree.open(&second)]
    );
    restored.checkpoint().save(&checkpoint_file).unwrap();
    assert_eq!(CodeRegistry::from_checkpoint(&checkpoint_file, 0).unwrap().root(), tip);
}

#[tokio::test(start_paused = true)]
async fn checkpoint_task_stops_without_flushing_pending_changes() {
    use tokio::sync::{oneshot, watch};

    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("code-registry.checkpoint");
    let mut registry = Arc::new(CodeRegistry::default());
    let initial_root = registry.root();
    registry.checkpoint().save(&file).unwrap();
    let (update, latest) = watch::channel(Arc::clone(&registry));
    let (stop, shutdown) = oneshot::channel();
    let task = crate::spawn_checkpoint_task(
        file.clone(),
        move || Arc::clone(&latest.borrow()),
        async move { shutdown.await.unwrap() },
    );
    let (procedure, patch) = procedure("push.1 drop");
    let tip = CodeTree::with_entries([procedure]).unwrap().root();
    registry.apply_patch(BlockNumber::ONE, &patch, tip).unwrap();
    update.send_replace(registry);
    stop.send(()).unwrap();
    task.await.unwrap();
    assert_eq!(CodeRegistry::from_checkpoint(&file, 0).unwrap().root(), initial_root);
}

#[tokio::test(start_paused = true)]
async fn checkpoint_task_retries_failed_saves_and_skips_unchanged_roots() {
    use tokio::sync::{mpsc, oneshot, watch};

    let dir = tempfile::tempdir().unwrap();
    let destination = dir.path().join("destination");
    let file = destination.join("code-registry.checkpoint");
    let mut registry = Arc::new(CodeRegistry::default());
    let (update, latest) = watch::channel(Arc::clone(&registry));
    let (report_root, mut samples) = mpsc::unbounded_channel();
    let (stop, shutdown) = oneshot::channel();
    let task = crate::spawn_checkpoint_task(
        file.clone(),
        move || {
            let registry = Arc::clone(&latest.borrow());
            report_root.send(registry.root()).unwrap();
            registry
        },
        async move { shutdown.await.unwrap() },
    );
    assert_eq!(samples.recv().await.unwrap(), registry.root());
    assert_eq!(samples.recv().await.unwrap(), registry.root());
    assert!(!file.exists());

    let (procedure, patch) = procedure("push.1 drop");
    let tip = CodeTree::with_entries([procedure]).unwrap().root();
    registry.apply_patch(BlockNumber::ONE, &patch, tip).unwrap();
    update.send_replace(registry);
    // A later sample means the previous attempt finished. The directory is still missing.
    assert_eq!(samples.recv().await.unwrap(), tip);
    assert_eq!(samples.recv().await.unwrap(), tip);
    assert!(!file.exists());
    fs_err::create_dir(&destination).unwrap();
    assert_eq!(samples.recv().await.unwrap(), tip);
    assert_eq!(samples.recv().await.unwrap(), tip);
    assert_eq!(CodeRegistry::from_checkpoint(&file, 0).unwrap().root(), tip);

    fs_err::remove_file(&file).unwrap();
    assert_eq!(samples.recv().await.unwrap(), tip);
    assert_eq!(samples.recv().await.unwrap(), tip);
    assert!(!file.exists());
    stop.send(()).unwrap();
    task.await.unwrap();
}

#[test]
fn checkpoint_rejects_a_corrupt_checksum() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("code-registry.checkpoint");
    CodeRegistry::default().checkpoint().save(&path).unwrap();

    let mut bytes = fs_err::read(&path).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    fs_err::write(&path, bytes).unwrap();

    let err = CodeRegistry::from_checkpoint(&path, 0).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    assert_eq!(err.to_string(), "code registry checkpoint checksum mismatch");
}
