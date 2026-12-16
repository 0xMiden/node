//! Untrusted code updates are fully validated before publication. A pending forest never
//! participates in a merge with the confirmed registry.
use std::sync::Arc;

use miden_core::mast::UntrustedMastForest;
use miden_node_code_registry::CodeRegistry;
use miden_node_proto::DecodeMessage;
use miden_node_proto::generated::primitives;
use miden_protocol::block::code_tree::CodeTreeRoot;
use miden_protocol::block::{BlockCodePatch, BlockNumber};
use miden_protocol::{MastForest, Word};
use tokio::sync::{Mutex, RwLock, watch};

use super::{
    DecodeExecution,
    Extensions,
    Message,
    MetadataMap,
    PrivateProcessor,
    Status,
    api,
    wire,
    worker_failure,
};

pub(super) struct ProcessorCodeCache {
    confirmed: watch::Sender<Arc<CodeRegistry>>,
    pending: RwLock<Option<(Word, Arc<MastForest>)>>,
    height: Arc<Mutex<Option<BlockNumber>>>,
}

impl Default for ProcessorCodeCache {
    fn default() -> Self {
        Self {
            confirmed: watch::channel(Arc::new(CodeRegistry::with_history(0))).0,
            pending: RwLock::new(None),
            height: Arc::default(),
        }
    }
}

impl ProcessorCodeCache {
    pub(super) async fn for_reference(
        &self,
        reference: Word,
    ) -> (Arc<CodeRegistry>, Option<Arc<MastForest>>) {
        let pending = self.pending.read().await;
        let overlay = pending
            .as_ref()
            .filter(|(hash, _)| *hash == reference)
            .map(|(_, forest)| Arc::clone(forest));
        (Arc::clone(&self.confirmed.borrow()), overlay)
    }

    pub(super) async fn state(&self) -> wire::CodeSyncRequired {
        let pending_block_commitment =
            self.pending.read().await.as_ref().map(|(word, _)| (*word).into());
        wire::CodeSyncRequired {
            confirmed_code_tree_root: Some(self.confirmed.borrow().root().as_word().into()),
            pending_block_commitment,
        }
    }

    pub(super) async fn sync_required(&self) -> Status {
        Status::with_details(
            tonic::Code::Unavailable,
            "CodeSyncRequired",
            self.state().await.encode_to_vec().into(),
        )
    }
}

fn decode_word(value: Option<primitives::Word>) -> tonic::Result<Word> {
    value
        .ok_or_else(|| Status::invalid_argument("missing commitment"))?
        .decode_fields()
        .map_err(|_| Status::invalid_argument("invalid commitment"))
}

fn decode_forest(bytes: &[u8]) -> tonic::Result<MastForest> {
    UntrustedMastForest::read_from_bytes(bytes)
        .map_err(|_| Status::invalid_argument("invalid forest encoding"))?
        .validate()
        .map_err(|_| Status::invalid_argument("invalid executable forest"))
}

pub enum ConfirmedCode {
    Snapshot(MastForest),
    Patch(BlockCodePatch),
}

#[tonic::async_trait]
impl api::SyncConfirmedCode for PrivateProcessor {
    const DECODE_EXECUTION: DecodeExecution = DecodeExecution::Blocking;
    type Input = (BlockNumber, CodeTreeRoot, ConfirmedCode);
    type Output = ();
    fn decode(request: wire::SyncConfirmedCodeRequest) -> tonic::Result<Self::Input> {
        use wire::sync_confirmed_code_request::Update;
        let expected = CodeTreeRoot::from_raw(decode_word(request.code_tree_root)?);
        let update =
            match request.update.ok_or_else(|| Status::invalid_argument("missing code update"))? {
                Update::Snapshot(bytes) => {
                    let forest = decode_forest(&bytes)?;
                    if forest.nodes().iter().any(miden_core::mast::MastNode::is_external) {
                        return Err(Status::invalid_argument("incomplete confirmed snapshot"));
                    }
                    ConfirmedCode::Snapshot(forest)
                },
                Update::Patch(bytes) => {
                    let patch = BlockCodePatch::new(Arc::new(decode_forest(&bytes)?))
                        .map_err(|_| Status::invalid_argument("invalid block code patch"))?;
                    ConfirmedCode::Patch(patch)
                },
            };
        Ok((request.block_num.into(), expected, update))
    }
    fn encode((): ()) -> tonic::Result<wire::SyncConfirmedCodeResponse> {
        Ok(wire::SyncConfirmedCodeResponse {})
    }
    async fn handle(
        &self,
        (height, expected, update): Self::Input,
        _: &MetadataMap,
        _: &Extensions,
    ) -> tonic::Result<()> {
        self.code.install(height, expected, update).await
    }
}

impl ProcessorCodeCache {
    async fn install(
        &self,
        height: BlockNumber,
        expected: CodeTreeRoot,
        update: ConfirmedCode,
    ) -> tonic::Result<()> {
        let mut current = Arc::clone(&self.height).lock_owned().await;
        if let Some(tip) = *current {
            if height < tip {
                return Err(Status::failed_precondition(format!(
                    "confirmed code height {height} is older than current height {tip}"
                )));
            }
            let root = self.confirmed.borrow().root();
            if height == tip && root != expected {
                return Err(Status::failed_precondition(format!(
                    "conflicting code root at height {height}: requested {expected}, current {root}"
                )));
            }
        }
        let sender = self.confirmed.clone();
        miden_node_tracing::spawn::spawn_blocking_in_current_span(move || {
            let registry = match update {
                ConfirmedCode::Snapshot(forest) => {
                    let next = CodeRegistry::from_forest(forest, 0)
                        .map_err(|_| Status::invalid_argument("invalid code tree"))?;
                    let previous = Arc::clone(&sender.borrow());
                    if !next.contains_all(&previous) {
                        return Err(Status::failed_precondition(
                            "snapshot drops confirmed procedures",
                        ));
                    }
                    Arc::new(next)
                },
                ConfirmedCode::Patch(patch) => {
                    let mut next = Arc::clone(&sender.borrow());
                    next.apply_patch(height, &patch, expected).map_err(|_| {
                        Status::failed_precondition("confirmed code patch does not match registry")
                    })?;
                    next
                },
            };
            if registry.root() != expected {
                return Err(Status::failed_precondition("confirmed code root mismatch"));
            }
            sender.send_replace(registry);
            *current = Some(height);
            Ok(())
        })
        .await
        .map_err(worker_failure)?
    }
}

#[tonic::async_trait]
impl api::SetPendingCode for PrivateProcessor {
    const DECODE_EXECUTION: DecodeExecution = DecodeExecution::Blocking;
    type Input = Option<(Word, Arc<MastForest>)>;
    type Output = ();
    fn decode(request: wire::SetPendingCodeRequest) -> tonic::Result<Self::Input> {
        request
            .pending
            .map(|value| {
                let commitment = decode_word(value.block_commitment)?;
                Ok((commitment, Arc::new(decode_forest(&value.forest)?)))
            })
            .transpose()
    }
    fn encode((): ()) -> tonic::Result<wire::SetPendingCodeResponse> {
        Ok(wire::SetPendingCodeResponse {})
    }
    async fn handle(
        &self,
        pending: Self::Input,
        _: &MetadataMap,
        _: &Extensions,
    ) -> tonic::Result<()> {
        *self.code.pending.write().await = pending;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::task::{Context, Waker};

    use super::*;

    fn procedure(value: u32) -> BlockCodePatch {
        let package = miden_protocol::testing::assembler::assemble_test_package(
            "processor-test",
            "test::registry",
            &format!("pub proc entry push.{value} drop end"),
        );
        BlockCodePatch::new(package.mast_forest().clone()).unwrap()
    }

    fn root(patch: &BlockCodePatch) -> CodeTreeRoot {
        miden_protocol::block::code_tree::CodeTree::with_entries(patch.created_procedures())
            .unwrap()
            .root()
    }

    #[tokio::test]
    async fn snapshots_can_add_procedures_but_cannot_swap_them() {
        let cache = ProcessorCodeCache::default();
        let first = procedure(1);
        let second = procedure(2);
        let old = first.created_procedures().into_iter().next().unwrap();
        let new = second.created_procedures().into_iter().next().unwrap();
        assert_ne!(old, new);
        assert_eq!(first.created_procedures().len(), second.created_procedures().len());
        let first_root = root(&first);
        cache
            .install(
                BlockNumber::GENESIS,
                first_root,
                ConfirmedCode::Snapshot(first.mast().as_ref().clone()),
            )
            .await
            .unwrap();
        let combined =
            MastForest::merge([first.mast().as_ref(), second.mast().as_ref()]).unwrap().0;
        let combined_root = CodeRegistry::from_forest(combined.clone(), 0).unwrap().root();
        for (expected, forest, message) in [
            (
                root(&second),
                second.mast().as_ref().clone(),
                "snapshot drops confirmed procedures",
            ),
            (first_root, combined.clone(), "confirmed code root mismatch"),
        ] {
            let error = cache
                .install(BlockNumber::ONE, expected, ConfirmedCode::Snapshot(forest))
                .await
                .unwrap_err();
            assert_eq!(error.code(), tonic::Code::FailedPrecondition);
            assert_eq!(error.message(), message);
            assert_eq!(*cache.height.lock().await, Some(BlockNumber::GENESIS));
            let current = cache.confirmed.borrow();
            assert_eq!(current.root(), first_root);
            assert!(current.resolve(&old).unwrap().find_procedure_root(old.as_word()).is_some());
            assert!(current.resolve(&new).is_none());
        }
        cache
            .install(BlockNumber::ONE, combined_root, ConfirmedCode::Snapshot(combined))
            .await
            .unwrap();
        assert_eq!(*cache.height.lock().await, Some(BlockNumber::ONE));
        let current = cache.confirmed.borrow();
        assert_eq!(current.root(), combined_root);
        for procedure in [old, new] {
            assert!(
                current
                    .resolve(&procedure)
                    .unwrap()
                    .find_procedure_root(procedure.as_word())
                    .is_some()
            );
        }
    }

    #[tokio::test]
    async fn queued_snapshot_cannot_undo_a_patch() {
        let cache = ProcessorCodeCache::default();
        let patch = procedure(1);
        let expected = root(&patch);
        let empty = cache.confirmed.borrow().root();
        // Queue both writes before either can publish. Tokio's mutex admits them in FIFO order.
        let guard = cache.height.lock().await;
        let newer = cache.install(BlockNumber::ONE, expected, ConfirmedCode::Patch(patch));
        let older = cache.install(
            BlockNumber::GENESIS,
            empty,
            ConfirmedCode::Snapshot(MastForest::default()),
        );
        tokio::pin!(newer, older);
        let mut cx = Context::from_waker(Waker::noop());
        assert!(newer.as_mut().poll(&mut cx).is_pending());
        assert!(older.as_mut().poll(&mut cx).is_pending());
        drop(guard);
        let (newer, older) = tokio::join!(newer, older);
        newer.unwrap();
        let error = older.unwrap_err();
        assert_eq!(error.code(), tonic::Code::FailedPrecondition);
        assert_eq!(error.message(), "confirmed code height 0 is older than current height 1");
        assert_eq!(cache.confirmed.borrow().root(), expected);
        assert_eq!(*cache.height.lock().await, Some(BlockNumber::ONE));
    }
}
