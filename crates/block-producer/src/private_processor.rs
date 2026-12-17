//! Node-side connection to a private processor. Only global code updates cross this boundary.
use std::num::NonZeroU32;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

#[cfg(test)]
mod tests;

use miden_node_proto::DecodeMessage;
use miden_node_proto::clients::{Builder, PrivateProcessorClient};
use miden_node_proto::generated::miden::processor::v1::sync_confirmed_code_request::Update;
use miden_node_proto::generated::miden::processor::v1::{self as wire};
use miden_node_proto::generated::miden::validator::v1::StoreValidatedPrivateRecordRequest;
use miden_node_proto::generated::submission::{
    ProvenTransactionSubmission,
    TransactionEncryptionKey,
};
use miden_node_proto::prost::Message;
use miden_node_store::state::State;
use miden_node_tracing::spawn::spawn_blocking_in_current_span;
use miden_node_tracing::warn;
use miden_node_utils::shutdown::CancellationToken;
use miden_protocol::block::BlockNumber;
use miden_protocol::block::code_tree::CodeTreeRoot;
use miden_protocol::utils::serde::Serializable;
use miden_protocol::{MastForest, Word};
use tokio::sync::{Mutex, watch};
use tonic::Status;
use url::Url;

#[derive(Debug, Clone)]
struct Pending {
    height: BlockNumber,
    commitment: Word,
    forest: Arc<MastForest>,
}

/// Share the confirmed cursor and the latest proposal across RPC and fee collection.
#[derive(Clone, Debug)]
pub struct Processor {
    client: PrivateProcessorClient,
    synced: Arc<Mutex<Option<BlockNumber>>>,
    // Replay can start concurrently. Only the first miss from a generation must restore the
    // registry.
    generation: Arc<AtomicU64>,
    snapshot_limit: usize,
    pending: watch::Sender<Option<Pending>>,
    publish_pending: bool,
}

impl Processor {
    pub fn new(url: Url, timeout: Duration, size: usize) -> anyhow::Result<Self> {
        let client = Builder::new(url)
            .max_decoding_message_size(size)
            .with_tls()?
            .with_timeout(timeout)
            .without_metadata_version()
            .without_metadata_genesis()
            .with_otel_context_injection()
            .connect_lazy::<PrivateProcessorClient>();
        Ok(Self {
            client,
            synced: Arc::default(),
            generation: Arc::default(),
            snapshot_limit: miden_node_proto::PROCESSOR_CODE_LIMIT,
            pending: watch::channel(None).0,
            publish_pending: true,
        })
    }

    /// Replicas can hydrate confirmed code, but only the sequencer owns the pending overlay.
    #[must_use]
    pub fn confirmed_only(mut self) -> Self {
        self.publish_pending = false;
        self
    }

    pub async fn encryption_key(&self) -> tonic::Result<TransactionEncryptionKey> {
        self.client
            .clone()
            .get_transaction_encryption_key(wire::GetTransactionEncryptionKeyRequest {})
            .await?
            .into_inner()
            .key
            .ok_or_else(|| Status::internal("missing processor encryption key"))
    }

    /// Only an explicit code miss permits a second replay. Transport failures are ambiguous.
    pub async fn process(
        &self,
        state: &State,
        submission: ProvenTransactionSubmission,
    ) -> tonic::Result<StoreValidatedPrivateRecordRequest> {
        let transaction = submission.transaction.clone();
        let request = wire::ProcessPrivateTransactionRequest { submission: Some(submission) };
        let mut client = self.client.clone();
        let generation = self.generation.load(Ordering::Acquire);
        let response = match client.process_private_transaction(request.clone()).await {
            Err(error) => {
                let Some(root) = code_sync_root(&error) else {
                    return Err(error);
                };
                self.hydrate(state, Some((root, generation))).await.map_err(|error| {
                    warn!(error, "Could not hydrate private processor");
                    Status::unavailable("Private processor code sync unavailable")
                })?;
                client.process_private_transaction(request).await?
            },
            Ok(response) => response,
        };
        let result = response
            .into_inner()
            .result
            .ok_or_else(|| Status::internal("missing processor result"))?;
        let transaction =
            transaction.ok_or_else(|| Status::invalid_argument("missing transaction"))?;
        Ok(StoreValidatedPrivateRecordRequest {
            transaction: Some(transaction),
            result: Some(result),
        })
    }

    pub(crate) fn propose(&self, height: BlockNumber, commitment: Word, forest: Arc<MastForest>) {
        self.pending.send_replace(Some(Pending { height, commitment, forest }));
    }

    /// Push a snapshot at startup, then wake only for committed blocks or new proposals.
    pub async fn run(self, state: Arc<State>, shutdown: CancellationToken) -> anyhow::Result<()> {
        let mut tip = state.subscribe_committed_tip();
        let mut pending = self.pending.subscribe();
        let updates = async {
            loop {
                let through = *tip.borrow_and_update();
                pending.mark_unchanged();
                if let Err(error) = self.sync(&state, through, NonZeroU32::new(32).unwrap()).await {
                    warn!(error, "Private processor code push failed");
                }
                tokio::select! {
                    result = tip.changed() => result?,
                    result = pending.changed() => result?,
                }
            }
        };
        tokio::select! {
            () = shutdown.cancelled() => Ok(()),
            result = updates => result,
        }
    }

    async fn sync(
        &self,
        state: &State,
        through: BlockNumber,
        page_size: NonZeroU32,
    ) -> anyhow::Result<()> {
        let mut synced = self.synced.lock().await;
        let Some(start) = *synced else {
            return self.snapshot(state, &mut synced, state.code_snapshot()).await;
        };
        if let Err(error) = self.push_patches(state, start.as_u64() + 1, through, page_size).await {
            *synced = None;
            if error
                .downcast_ref::<Status>()
                .is_some_and(|status| status.code() == tonic::Code::FailedPrecondition)
            {
                return self.snapshot(state, &mut synced, state.code_snapshot()).await;
            }
            return Err(error);
        }
        *synced = Some(start.max(through));
        self.push_pending(state).await
    }

    async fn push_patches(
        &self,
        state: &State,
        mut next: u64,
        through: BlockNumber,
        page_size: NonZeroU32,
    ) -> anyhow::Result<Option<Word>> {
        let mut last = None;
        'pages: while next <= u64::from(through.as_u32()) {
            let patches = state.code_patches(next, page_size).await?;
            if patches.is_empty() {
                break;
            }
            for patch in patches {
                if patch.block_num > through {
                    break 'pages;
                }
                self.client
                    .clone()
                    .sync_confirmed_code(wire::SyncConfirmedCodeRequest {
                        block_num: patch.block_num.as_u32(),
                        code_tree_root: Some(patch.root.as_word().into()),
                        update: Some(Update::Patch(patch.patch.mast().to_bytes())),
                    })
                    .await?;
                next = patch.block_num.as_u64() + 1;
                last = Some(patch.root.as_word());
            }
        }
        Ok(last)
    }

    pub(crate) async fn hydrate(
        &self,
        state: &State,
        miss: Option<(Word, u64)>,
    ) -> anyhow::Result<()> {
        let mut synced = self.synced.lock().await;
        let snapshot = state.code_snapshot();
        let (tip, confirmed, _) = snapshot;
        // A matching root proves no snapshot is needed for this retry. It says nothing about the
        // last applied height, so leave the incremental sync cursor alone.
        if let Some((root, observed)) = miss
            && (root == confirmed.as_word()
                || (observed != self.generation.load(Ordering::Acquire)
                    && synced.is_some_and(|height| height >= tip)))
        {
            return self.push_pending(state).await;
        }
        self.snapshot(state, &mut synced, snapshot).await
    }

    async fn snapshot(
        &self,
        state: &State,
        synced: &mut Option<BlockNumber>,
        (height, root, forest): (BlockNumber, CodeTreeRoot, Arc<MastForest>),
    ) -> anyhow::Result<()> {
        // A restarted processor may have lost everything. On cancellation or a partial transfer the
        // next background sync must resume recovery, even if there are no new patches.
        *synced = None;
        let limit = self.snapshot_limit;
        let expected = root.as_word();
        let request = spawn_blocking_in_current_span(move || {
            snapshot_request(height, expected, &forest, limit)
        })
        .await?;
        if let Some(request) = request {
            self.client.clone().sync_confirmed_code(request).await?;
        } else {
            self.restore_from_patches(state, height, expected).await?;
        }
        self.generation.fetch_add(1, Ordering::Release);
        *synced = Some(height);
        self.push_pending(state).await
    }

    /// Resume from the processor's confirmed root after a restart or interrupted transfer. Each
    /// message contains at most one published block patch.
    async fn restore_from_patches(
        &self,
        state: &State,
        height: BlockNumber,
        expected: Word,
    ) -> anyhow::Result<()> {
        use miden_protocol::block::code_tree::CodeTree;
        let mut client = self.client.clone();
        let current: Word = client
            .status(wire::StatusRequest {})
            .await?
            .into_inner()
            .confirmed_code_tree_root
            .ok_or_else(|| Status::internal("missing processor code root"))?
            .decode_fields()?;
        let empty: CodeTree = CodeTree::default();
        let next = if current == empty.root().as_word() {
            0
        } else {
            let cursor = state.code_patch_height(CodeTreeRoot::from_raw(current)).await?;
            cursor
                .ok_or_else(|| anyhow::anyhow!("unknown processor code root {current}"))?
                .as_u64()
                + 1
        };
        let actual = self
            .push_patches(state, next, height, NonZeroU32::MIN)
            .await?
            .unwrap_or(current);
        anyhow::ensure!(
            actual == expected,
            "processor code root mismatch at block {height}: expected {expected}, got {actual}"
        );
        Ok(())
    }

    async fn push_pending(&self, state: &State) -> anyhow::Result<()> {
        if !self.publish_pending {
            return Ok(());
        }
        let pending = self
            .pending
            .borrow()
            .as_ref()
            .filter(|p| p.height > state.committed_tip())
            .map(|p| wire::PendingCode {
                block_commitment: Some(p.commitment.into()),
                forest: p.forest.to_bytes(),
            });
        self.client
            .clone()
            .set_pending_code(wire::SetPendingCodeRequest { pending })
            .await?;
        Ok(())
    }
}

fn snapshot_request(
    height: BlockNumber,
    root: Word,
    forest: &MastForest,
    limit: usize,
) -> Option<wire::SyncConfirmedCodeRequest> {
    if forest.get_size_hint() > limit {
        return None;
    }
    let request = wire::SyncConfirmedCodeRequest {
        block_num: height.as_u32(),
        code_tree_root: Some(root.into()),
        update: Some(Update::Snapshot(forest.to_bytes())),
    };
    (request.encoded_len() <= limit).then_some(request)
}

fn code_sync_root(error: &Status) -> Option<Word> {
    if error.code() != tonic::Code::Unavailable || error.message() != "CodeSyncRequired" {
        return None;
    }
    wire::CodeSyncRequired::decode(error.details())
        .ok()?
        .confirmed_code_tree_root?
        .decode_fields()
        .ok()
}
