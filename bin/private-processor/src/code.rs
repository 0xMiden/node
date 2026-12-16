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
    update: Arc<Mutex<()>>,
}

impl Default for ProcessorCodeCache {
    fn default() -> Self {
        Self {
            confirmed: watch::channel(Arc::new(CodeRegistry::with_history(0))).0,
            pending: RwLock::new(None),
            update: Arc::default(),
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
    Patch(BlockNumber, BlockCodePatch),
}

#[tonic::async_trait]
impl api::SyncConfirmedCode for PrivateProcessor {
    const DECODE_EXECUTION: DecodeExecution = DecodeExecution::Blocking;
    type Input = (CodeTreeRoot, ConfirmedCode);
    type Output = ();
    fn decode(request: wire::SyncConfirmedCodeRequest) -> tonic::Result<Self::Input> {
        use wire::sync_confirmed_code_request::Update;
        let expected = CodeTreeRoot::from_raw(decode_word(request.code_tree_root)?);
        let update =
            match request.update.ok_or_else(|| Status::invalid_argument("missing code update"))? {
                Update::Snapshot(bytes) => ConfirmedCode::Snapshot(decode_forest(&bytes)?),
                Update::Patch(bytes) => {
                    let patch = BlockCodePatch::new(Arc::new(decode_forest(&bytes)?))
                        .map_err(|_| Status::invalid_argument("invalid block code patch"))?;
                    ConfirmedCode::Patch(request.block_num.into(), patch)
                },
            };
        Ok((expected, update))
    }
    fn encode((): ()) -> tonic::Result<wire::SyncConfirmedCodeResponse> {
        Ok(wire::SyncConfirmedCodeResponse {})
    }
    async fn handle(
        &self,
        (expected, update): Self::Input,
        _: &MetadataMap,
        _: &Extensions,
    ) -> tonic::Result<()> {
        let lock = Arc::clone(&self.code.update).lock_owned().await;
        let sender = self.code.confirmed.clone();
        miden_node_tracing::spawn::spawn_blocking_in_current_span(move || {
            let _guard = lock;
            let registry = match update {
                ConfirmedCode::Snapshot(forest) => Arc::new(
                    CodeRegistry::from_forest(forest, 0)
                        .map_err(|_| Status::invalid_argument("invalid code tree"))?,
                ),
                ConfirmedCode::Patch(height, patch) => {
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
