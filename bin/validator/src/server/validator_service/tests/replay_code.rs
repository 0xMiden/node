use miden_node_code_registry::CodeRegistry;
use miden_protocol::block::BlockCodePatch;
use miden_protocol::block::code_tree::CodeTree;
use miden_protocol::code::ProcedureRoot;
use miden_protocol::testing::assembler::assemble_test_package;
use rstest::rstest;

use super::*;
use crate::server::validator_service::replay_code::ReplayCode;

fn child_with_code(tv: &TestValidator, value: u32) -> (SignedBlock, ProcedureRoot) {
    let package = assemble_test_package(
        "replay-code",
        "test::replay_code",
        &format!("pub proc entry push.{value} drop end"),
    );
    let patch = BlockCodePatch::new(Arc::clone(package.mast_forest())).unwrap();
    let procedure = patch.created_procedures().into_iter().next().unwrap();
    let tree = CodeTree::with_entries([procedure]).unwrap();
    let (header, body) = tv.propose_empty_block().into_header_and_body().unwrap();
    let block = SignedBlock::new_unchecked(header, body, BlockSignatures::new(vec![]).unwrap());
    let mut wire = proto::blockchain::SignedBlock::from(block);
    wire.header.as_mut().unwrap().code_tree_root = Some(tree.root().as_word().into());
    wire.body.as_mut().unwrap().code_patch = Some((&patch).into());
    (wire.decode_and_build_unchecked().unwrap(), procedure)
}

#[tokio::test]
async fn replacement_at_the_same_height_discards_pending_code() {
    let mut tv = TestValidator::new().await;
    let db = &tv.server.db;
    let code = &tv.server.code;
    let (first, original) = child_with_code(&tv, 42);
    let first_header = first.header().clone();
    db.insert_legacy_signed_block(first, tv.protocol_config.clone(), vec![])
        .await
        .unwrap();
    let pending = code.pending_at(db, &tv.chain_tip, &first_header).await.unwrap().unwrap();
    assert!(pending.local_procedure_digests().any(|digest| digest == original.as_word()));
    assert!(code.pending_at(db, &tv.chain_tip, &tv.chain_tip).await.unwrap().is_none());
    assert!(code.subscribe().borrow().resolve(&original).is_none());

    let (second, replacement) = child_with_code(&tv, 43);
    let second_header = second.header().clone();
    db.replace_legacy_signed_block(second, tv.protocol_config.clone(), vec![])
        .await
        .unwrap();
    let pending = code.pending_at(db, &tv.chain_tip, &second_header).await.unwrap().unwrap();
    assert!(pending.local_procedure_digests().any(|digest| digest == replacement.as_word()));
    assert!(!pending.local_procedure_digests().any(|digest| digest == original.as_word()));
    assert!(code.subscribe().borrow().resolve(&replacement).is_none());

    tv.chain.add_block(&tv.chain_tip, false);
    tv.chain_tip = second_header;
    tv.apply_empty_block().await;
    let registry = tv.server.confirmed_code().borrow().clone();
    assert!(registry.resolve(&original).is_none());
    assert!(registry.resolve(&replacement).is_some());
}

enum Checkpoint {
    Older,
    Corrupt,
    Missing,
}

#[rstest]
#[case::older_checkpoint(Checkpoint::Older)]
#[case::corrupt_checkpoint(Checkpoint::Corrupt)]
#[case::no_checkpoint(Checkpoint::Missing)]
#[tokio::test]
async fn restart_restores_only_confirmed_code(#[case] checkpoint: Checkpoint) {
    let mut tv = TestValidator::new().await;
    let (first, root) = child_with_code(&tv, 42);
    let header = first.header().clone();
    let db = &tv.server.db;
    db.insert_legacy_signed_block(first, tv.protocol_config.clone(), vec![])
        .await
        .unwrap();
    let restored = ReplayCode::restore(db, &tv.chain_tip).await.unwrap();
    assert!(restored.subscribe().borrow().resolve(&root).is_none());

    tv.chain.add_block(&tv.chain_tip, false);
    tv.chain_tip = header.clone();
    let (second, body) = tv.propose_empty_block().into_header_and_body().unwrap();
    let block = SignedBlock::new_unchecked(second, body, BlockSignatures::new(vec![]).unwrap());
    db.insert_legacy_signed_block(block, tv.protocol_config.clone(), vec![])
        .await
        .unwrap();
    let path = &db.code_checkpoint_path;
    match checkpoint {
        Checkpoint::Older => assert_eq!(
            CodeRegistry::from_checkpoint(path, 0).unwrap().root(),
            CodeRegistry::default().root()
        ),
        Checkpoint::Corrupt => fs_err::write(path, b"corrupt").unwrap(),
        Checkpoint::Missing => fs_err::remove_file(path).unwrap(),
    }

    let tip = db
        .read("confirmed_tip", |tx| tx.select_chain_state())
        .await
        .unwrap()
        .unwrap()
        .tip;
    let restored = ReplayCode::restore(db, &tip).await.unwrap();
    assert!(restored.subscribe().borrow().resolve(&root).is_some());
    assert_eq!(CodeRegistry::from_checkpoint(path, 0).unwrap().root(), header.code_tree_root());
    let reopened = ReplayCode::restore(db, &tip).await.unwrap();
    assert!(reopened.subscribe().borrow().resolve(&root).is_some());
}
