use std::sync::Arc;

use miden_node_code_registry::CodeRegistry;
use miden_node_utils::fee::{test_fee_params, test_protocol_config};
use miden_protocol::block::code_tree::{CodeTree, CodeTreeRoot};
use miden_protocol::block::{BlockCodePatch, BlockHeader, BlockSignatures, ValidatorConfig};
use miden_protocol::crypto::dsa::ecdsa_k256_keccak::SigningKey;
use miden_protocol::testing::assembler::assemble_test_package;
use rstest::rstest;

use super::*;
use crate::db::queries::insert_block_header;
use crate::genesis::GenesisState;

const FIRST_PATCH_HEIGHT: u32 = 2;
const LAST_PATCH_HEIGHT: u32 = 10;

fn patch(body: &str) -> BlockCodePatch {
    let source = format!("pub proc entry {body} end");
    let package = assemble_test_package("store-code-registry", "test::registry", &source);
    BlockCodePatch::new(package.mast_forest().clone()).unwrap()
}

fn child_header(parent: &BlockHeader, root: CodeTreeRoot) -> BlockHeader {
    BlockHeader::new(
        parent.commitment(),
        parent.block_num().child(),
        parent.chain_commitment(),
        parent.account_root(),
        parent.nullifier_root(),
        root,
        parent.note_root(),
        parent.transactions_commitment(),
        parent.validator_config().clone(),
        parent.fee_parameters().clone(),
        parent.protocol_config_commitment(),
        None,
        parent.timestamp() + 1,
    )
}

enum CheckpointState {
    Missing,
    Stale,
    AtTip,
}

#[rstest]
#[case::missing(CheckpointState::Missing)]
#[case::stale(CheckpointState::Stale)]
#[case::at_tip(CheckpointState::AtTip)]
#[tokio::test]
async fn restores_committed_code(#[case] checkpoint: CheckpointState) {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("store.sqlite");
    let signer = SigningKey::new();
    let genesis = GenesisState::new(
        vec![],
        test_fee_params(),
        0,
        ValidatorConfig::new(vec![signer.public_key()], 1).unwrap(),
        test_protocol_config(),
    )
    .into_block_with_empty_registry()
    .unwrap();
    let genesis_header = genesis.inner().header().clone();
    Db::bootstrap(db_path.clone(), genesis).await.unwrap();
    let db = Db::load(db_path).await.unwrap();
    let genesis_patch = db
        .next_patch_chunk(BlockNumber::GENESIS.as_u64(), 1)
        .await
        .unwrap()
        .pop()
        .unwrap();
    assert_eq!(genesis_patch.root, genesis_header.code_tree_root());
    assert!(genesis_patch.patch.is_empty());

    let first = patch("push.1 drop");
    let dependency = first.created_procedures().into_iter().next().unwrap();
    let second = patch(&format!("call.{dependency}"));
    let caller = second.created_procedures().into_iter().next().unwrap();
    let first_root = CodeTree::with_entries([dependency]).unwrap().root();
    let final_root = CodeTree::with_entries([dependency, caller]).unwrap().root();
    let mut expected = Arc::new(CodeRegistry::default());
    expected.apply_patch(FIRST_PATCH_HEIGHT.into(), &first, first_root).unwrap();
    let stale_checkpoint = expected.checkpoint();
    expected.apply_patch(LAST_PATCH_HEIGHT.into(), &second, final_root).unwrap();

    db.writer()
        .write::<_, DatabaseError, _>("seed committed code patches", move |tx| {
            let signatures = BlockSignatures::new(vec![]).unwrap();
            let mut header = genesis_header;
            for height in 1..=LAST_PATCH_HEIGHT {
                let update = match height {
                    FIRST_PATCH_HEIGHT => Some((first_root, &first)),
                    LAST_PATCH_HEIGHT => Some((final_root, &second)),
                    _ => None,
                };
                let root = update.map_or_else(|| header.code_tree_root(), |(root, _)| root);
                header = child_header(&header, root);
                insert_block_header(tx, &header, &signatures)?;
                if let Some((root, patch)) = update {
                    insert_block_code_patch(tx, header.block_num(), root, patch)?;
                }
            }
            Ok(())
        })
        .await
        .unwrap();

    let tip = db.select_chain_tip().await.unwrap().unwrap();
    let checkpoint_path = dir.path().join("code-registry.checkpoint");
    let saved = match checkpoint {
        CheckpointState::Missing => None,
        CheckpointState::Stale => Some((stale_checkpoint, BlockNumber::from(FIRST_PATCH_HEIGHT))),
        CheckpointState::AtTip => Some((expected.checkpoint(), tip.block_num())),
    };
    if let Some((checkpoint, covered_height)) = saved {
        checkpoint.save(&checkpoint_path).unwrap();

        // Restore can skip all patches up to the checkpoint root.
        db.writer()
            .write::<_, DatabaseError, _>("corrupt checkpointed patch payloads", move |tx| {
                tx.execute(
                    "UPDATE block_code_patches SET patch = X'FF' WHERE block_num <= ?1",
                    &[&covered_height],
                )?;
                Ok(())
            })
            .await
            .unwrap();
    }

    let restored = CodeRegistry::restore(&checkpoint_path, &db, &tip).await.unwrap();
    assert_eq!(restored.root(), expected.root());
    assert_eq!(restored.resolve(&caller), expected.resolve(&caller));
    let checkpoint = CodeRegistry::from_checkpoint(&checkpoint_path, 0).unwrap();
    assert_eq!(checkpoint.root(), expected.root());
}
