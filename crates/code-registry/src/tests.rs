use miden_protocol::Word;
use miden_protocol::block::code_tree::{CodePatch, CodeTree};
use miden_protocol::code::ProcedureRoot;
use miden_protocol::testing::assembler::assemble_test_package;

use crate::{CodeRegistry, CodeRegistryError};

fn procedure(body: &str) -> (ProcedureRoot, CodePatch) {
    let source = format!("pub proc entry {body} end");
    let package = assemble_test_package("registry-test", "test::registry", &source);
    let patch = CodePatch::new(package.mast_forest().clone()).unwrap();
    let root = patch.created_procedures().next().unwrap();
    (root, patch)
}

#[test]
fn later_patch_resolves_previously_registered_code() {
    let mut registry = CodeRegistry::default();
    let (dependency, first) = procedure("push.1 drop");
    let (caller, second) = procedure(&format!("call.{dependency}"));
    let first_root = CodeTree::with_entries([dependency]).unwrap().root();
    let second_root = CodeTree::with_entries([dependency, caller]).unwrap().root();

    registry.apply_patch(1.into(), &first, first_root).unwrap();
    registry.apply_patch(2.into(), &second, second_root).unwrap();

    let forest = registry.resolve(&caller).unwrap();
    assert!(forest.find_procedure_root(caller.as_word()).is_some());
    assert!(forest.find_procedure_root(dependency.as_word()).is_some());
    assert!(forest.nodes().iter().all(|node| !node.is_external()));

    let absent = ProcedureRoot::mock(42);
    assert!(registry.resolve(&absent).is_none());
    let witnesses = registry.witnesses_at(second_root, &[caller, absent, dependency]).unwrap();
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

    let historical = registry.witnesses_at(first_root, &[caller, dependency]).unwrap();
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
fn failed_update_preserves_registered_code() {
    let mut registry = CodeRegistry::default();
    let (dependency, first) = procedure("push.1 drop");
    let (caller, second) = procedure(&format!("call.{dependency}"));
    let first_root = CodeTree::with_entries([dependency]).unwrap().root();
    let combined_root = CodeTree::with_entries([dependency, caller]).unwrap().root();

    assert!(matches!(
        registry.apply_patch(2.into(), &second, combined_root),
        Err(CodeRegistryError::MissingDependency(root)) if root == dependency
    ));
    assert!(registry.resolve(&caller).is_none());
    registry.apply_patch(1.into(), &first, first_root).unwrap();

    assert!(matches!(
        registry.apply_patch(2.into(), &second, first_root),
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
    registry.apply_patch(2.into(), &second, combined_root).unwrap();
}

#[test]
fn empty_and_repeated_patches_check_the_expected_root() {
    let mut registry = CodeRegistry::default();
    let empty_root = registry.root();
    let (procedure, patch) = procedure("push.2 drop");
    let registered_root = CodeTree::with_entries([procedure]).unwrap().root();
    registry.apply_patch(1.into(), &patch, registered_root).unwrap();

    for (block, unchanged) in [(2, &CodePatch::default()), (3, &patch)] {
        assert!(matches!(
            registry.apply_patch(block.into(), unchanged, empty_root),
            Err(CodeRegistryError::RootMismatch { expected, actual }) if expected == empty_root && actual == registered_root
        ));
        registry.apply_patch(block.into(), unchanged, registered_root).unwrap();
        assert_eq!(registry.root(), registered_root);
        assert!(registry.resolve(&procedure).is_some());
    }
}

#[test]
fn sparse_replay_retains_roots_by_block_height() {
    let mut registry = CodeRegistry::with_history(3);
    let (first, patch) = procedure("push.1 drop");
    let (second, addition) = procedure("push.2 drop");
    let empty = registry.root();
    let first_tree = CodeTree::with_entries([first]).unwrap();
    let tip = CodeTree::with_entries([first, second]).unwrap().root();
    let procedures = [first, second];

    registry.apply_patch(1.into(), &patch, first_tree.root()).unwrap();
    registry.apply_patch(100.into(), &addition, tip).unwrap();
    assert!(matches!(
        registry.witnesses_at(empty, &procedures),
        Err(CodeRegistryError::UnknownRoot(_))
    ));

    // The first root was last current at 99, even though its only patch was at 1.
    registry.apply_patch(102.into(), &CodePatch::default(), tip).unwrap();
    let expected = procedures.map(|procedure| first_tree.open(&procedure));
    assert_eq!(registry.witnesses_at(first_tree.root(), &procedures).unwrap(), expected);

    // A rejected block must not advance the window or its cursor.
    assert!(registry.apply_patch(200.into(), &CodePatch::default(), empty).is_err());
    assert_eq!(registry.witnesses_at(first_tree.root(), &procedures).unwrap(), expected);
    for height in [101, 102] {
        assert!(matches!(
            registry.apply_patch(height.into(), &CodePatch::default(), tip),
            Err(CodeRegistryError::OutOfOrder { .. })
        ));
    }
    registry.apply_patch(103.into(), &patch, tip).unwrap();
    assert!(matches!(
        registry.witnesses_at(first_tree.root(), &procedures),
        Err(CodeRegistryError::UnknownRoot(_))
    ));
    assert!(registry.witnesses_at(tip, &procedures).is_ok());
}

#[test]
fn zero_retention_serves_only_the_current_root() {
    let mut registry = CodeRegistry::with_history(0);
    let (procedure, patch) = procedure("push.2 drop");
    let empty = registry.root();
    let tree = CodeTree::with_entries([procedure]).unwrap();
    registry.apply_patch(1.into(), &patch, tree.root()).unwrap();
    assert!(matches!(
        registry.witnesses_at(empty, &[procedure]),
        Err(CodeRegistryError::UnknownRoot(_))
    ));
    assert_eq!(
        registry.witnesses_at(tree.root(), &[procedure]).unwrap(),
        [tree.open(&procedure)]
    );
}
