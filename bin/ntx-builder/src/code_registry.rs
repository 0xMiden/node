use std::path::{Path, PathBuf};

pub(crate) fn checkpoint_path(database_path: &Path) -> PathBuf {
    database_path.with_added_extension("code-registry.checkpoint")
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use miden_node_code_registry::{CodePatchReader, CodeRegistry, CodeRegistryRestoreError};
    use miden_protocol::block::code_tree::{CodeTree, CodeTreeRoot};
    use miden_protocol::block::{BlockCodePatch, BlockNumber};
    use miden_protocol::crypto::merkle::mmr::PartialMmr;
    use miden_protocol::testing::assembler::assemble_test_package;
    use rstest::rstest;

    use super::*;
    use crate::committed_block::CommittedBlockEffects;
    use crate::db::{self, NtxDbWriter};
    use crate::test_utils::{mock_block_header_with_code_root, mock_genesis_block};

    fn patch(body: &str) -> BlockCodePatch {
        let source = format!("pub proc entry {body} end");
        let package = assemble_test_package("ntx-code-registry", "test::registry", &source);
        BlockCodePatch::new(package.mast_forest().clone()).unwrap()
    }

    async fn commit_patch(
        db: &NtxDbWriter,
        height: BlockNumber,
        root: CodeTreeRoot,
        patch: &BlockCodePatch,
    ) {
        let effects = CommittedBlockEffects {
            header: mock_block_header_with_code_root(height, root),
            network_notes: vec![],
            sponsorship_notes: vec![],
            nullifiers: vec![],
            network_account_updates: vec![],
            account_transactions: vec![],
        };
        db.apply_committed_block(effects, PartialMmr::default(), None, patch)
            .await
            .unwrap();
    }

    async fn bootstrap() -> (NtxDbWriter, tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let database_path = dir.path().join("builder.sqlite3");
        db::bootstrap(database_path.clone(), &mock_genesis_block()).await.unwrap();
        let db = db::load(database_path.clone()).await.unwrap();
        (db, dir, checkpoint_path(&database_path))
    }

    enum CheckpointState {
        Genesis,
        Stale,
        AtTip,
        Missing,
        Corrupt,
        Unmatched,
    }

    #[rstest]
    #[case::genesis(CheckpointState::Genesis)]
    #[case::stale(CheckpointState::Stale)]
    #[case::at_tip(CheckpointState::AtTip)]
    #[case::missing(CheckpointState::Missing)]
    #[case::corrupt(CheckpointState::Corrupt)]
    #[case::unmatched(CheckpointState::Unmatched)]
    #[tokio::test]
    async fn restores_committed_code(#[case] checkpoint: CheckpointState) {
        let (db, _dir, path) = bootstrap().await;
        let mut expected = Arc::new(CodeRegistry::default());
        let first = patch("push.1 drop");
        let dependency = first.created_procedures().into_iter().next().unwrap();
        let second = patch(&format!("call.{dependency}"));
        let caller = second.created_procedures().into_iter().next().unwrap();
        let first_root = CodeTree::with_entries([dependency]).unwrap().root();
        let tip_root = CodeTree::with_entries([dependency, caller]).unwrap().root();

        commit_patch(&db, BlockNumber::ONE, first_root, &first).await;
        expected.apply_patch(BlockNumber::ONE, &first, first_root).unwrap();
        let stale_checkpoint = expected.checkpoint();

        commit_patch(&db, 2_u32.into(), first_root, &BlockCodePatch::default()).await;
        commit_patch(&db, 3_u32.into(), tip_root, &second).await;
        expected.apply_patch(3_u32.into(), &second, tip_root).unwrap();
        let (_, tip, _) = db.select_chain_state().await.unwrap().unwrap();

        match checkpoint {
            CheckpointState::Genesis => {
                let initial =
                    CodeRegistry::from_checkpoint(&path, CodeRegistry::DEFAULT_HISTORY_DEPTH)
                        .unwrap();
                assert_eq!(initial.root(), CodeRegistry::default().root());
            },
            CheckpointState::Stale => stale_checkpoint.save(&path).unwrap(),
            CheckpointState::AtTip => expected.checkpoint().save(&path).unwrap(),
            CheckpointState::Missing => fs_err::remove_file(&path).unwrap(),
            CheckpointState::Corrupt => fs_err::write(&path, [0xff]).unwrap(),
            CheckpointState::Unmatched => {
                let patch = patch("push.2 drop");
                let root = CodeTree::with_entries(patch.created_procedures()).unwrap().root();
                let mut unrelated_registry = Arc::new(CodeRegistry::default());
                unrelated_registry.apply_patch(BlockNumber::ONE, &patch, root).unwrap();
                unrelated_registry.checkpoint().save(&path).unwrap();
            },
        }

        let restored = CodeRegistry::restore(&path, &db.reader(), &tip).await.unwrap();
        assert_eq!(restored.root(), tip_root);
        assert_eq!(restored.resolve(&caller), expected.resolve(&caller));
        let checkpoint = CodeRegistry::from_checkpoint(&path, 0).unwrap();
        assert_eq!(checkpoint.root(), tip_root);
    }

    #[tokio::test]
    async fn restores_committed_code_across_chunks() {
        let (db, _dir, checkpoint_path) = bootstrap().await;
        let mut procedures = Vec::new();
        for height in 1..=32_u32 {
            let patch = patch(&format!("push.{height} drop"));
            procedures.extend(patch.created_procedures());
            let root = CodeTree::with_entries(procedures.iter().copied()).unwrap().root();
            commit_patch(&db, BlockNumber::from(height), root, &patch).await;
        }

        let (_, tip, _) = db.select_chain_state().await.unwrap().unwrap();
        let restored = CodeRegistry::restore(&checkpoint_path, &db.reader(), &tip).await.unwrap();
        assert_eq!(restored.root(), tip.code_tree_root());
        for procedure in procedures {
            assert!(restored.resolve(&procedure).is_some(), "missing procedure {procedure}");
        }
    }

    #[rstest]
    #[case::replay(false)]
    #[case::checkpoint_at_tip(true)]
    #[tokio::test]
    async fn restores_at_max_block_height(#[case] checkpoint_at_tip: bool) {
        let (db, _dir, path) = bootstrap().await;
        let patch = patch("push.1 drop");
        let root = CodeTree::with_entries(patch.created_procedures()).unwrap().root();
        commit_patch(&db, BlockNumber::MAX, root, &patch).await;
        let (_, tip, _) = db.select_chain_state().await.unwrap().unwrap();

        if checkpoint_at_tip {
            let mut registry = Arc::new(CodeRegistry::default());
            registry.apply_patch(BlockNumber::MAX, &patch, root).unwrap();
            registry.checkpoint().save(&path).unwrap();
        }

        let restored = CodeRegistry::restore(&path, &db.reader(), &tip).await.unwrap();
        assert_eq!(restored.root(), root);
    }

    #[tokio::test]
    async fn persists_genesis_and_non_empty_patches() {
        let (db, _dir, _) = bootstrap().await;
        let patch = patch("push.1 drop");
        let root = CodeTree::with_entries(patch.created_procedures()).unwrap().root();
        commit_patch(&db, BlockNumber::ONE, root, &patch).await;
        commit_patch(&db, 2_u32.into(), root, &BlockCodePatch::default()).await;

        let stored = db.next_patch_chunk(BlockNumber::GENESIS.as_u64(), 16).await.unwrap();
        assert_eq!(stored.iter().map(|row| row.block_num.as_u32()).collect::<Vec<_>>(), [0, 1]);
        assert!(stored[0].patch.is_empty());
        assert_eq!(stored[1].patch, patch);
    }

    #[rstest]
    #[case::stale_header(BlockNumber::GENESIS)]
    #[case::incorrect_root(BlockNumber::ONE)]
    #[tokio::test]
    async fn restore_verifies_the_tip_root_after_replaying_all_patches(
        #[case] height: BlockNumber,
    ) {
        let (db, _dir, path) = bootstrap().await;
        let patch = patch("push.1 drop");
        let actual_root = CodeTree::with_entries(patch.created_procedures()).unwrap().root();
        commit_patch(&db, BlockNumber::ONE, actual_root, &patch).await;

        let wrong_root = CodeRegistry::default().root();
        let wrong_tip = mock_block_header_with_code_root(height, wrong_root);
        let error = CodeRegistry::restore(&path, &db.reader(), &wrong_tip).await.unwrap_err();
        assert!(matches!(
            error,
            CodeRegistryRestoreError::RootMismatch { expected, actual, .. }
                if expected == wrong_root && actual == actual_root
        ));
    }
}
