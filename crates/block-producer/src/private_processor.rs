//! Node-side connection to a private processor. Only global code updates cross this boundary.
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

mod results;
#[cfg(test)]
mod tests;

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
use miden_protocol::utils::serde::Serializable;
use miden_protocol::{MastForest, Word};
use tokio::sync::{Mutex, OnceCell, watch};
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
    journal: Arc<OnceCell<Arc<results::Journal>>>,
    synced: Arc<Mutex<Option<BlockNumber>>>,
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
            journal: Arc::default(),
            synced: Arc::default(),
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

    async fn journal(&self, state: &State) -> anyhow::Result<&Arc<results::Journal>> {
        let journal = self
            .journal
            .get_or_try_init(|| async {
                let path = state.processor_results_path();
                spawn_blocking_in_current_span(move || results::Journal::open(path).map(Arc::new))
                    .await?
            })
            .await?;
        let path = state.processor_results_path();
        anyhow::ensure!(
            journal.path == path,
            "processor journal already open at {}, requested {}",
            journal.path.display(),
            path.display()
        );
        Ok(journal)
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
        let response = match client.process_private_transaction(request.clone()).await {
            Err(error) if sync_required(&error) => {
                self.hydrate(state).await.map_err(|error| {
                    warn!(error, "Could not hydrate private processor");
                    Status::unavailable("Private processor code sync unavailable")
                })?;
                client.process_private_transaction(request).await
            },
            other => other,
        }?;
        let result = response
            .into_inner()
            .result
            .ok_or_else(|| Status::internal("missing processor result"))?;
        let transaction =
            transaction.ok_or_else(|| Status::invalid_argument("missing transaction"))?;
        let result = async { self.journal(state).await?.retain(state, transaction, result).await }
            .await
            .map_err(|error| {
                warn!(error, "Could not retain signed processor result");
                if let Some(recovery) = error.downcast_ref::<results::InvalidJournalEntry>() {
                    return Status::data_loss(recovery.to_string());
                }
                Status::internal("Could not retain signed processor result")
            })?;
        Ok(result)
    }

    pub(crate) fn propose(&self, height: BlockNumber, commitment: Word, forest: Arc<MastForest>) {
        self.pending.send_replace(Some(Pending { height, commitment, forest }));
    }

    /// Push a snapshot at startup, then wake only for committed blocks or new proposals.
    pub async fn run(self, state: Arc<State>, shutdown: CancellationToken) -> anyhow::Result<()> {
        self.journal(&state).await?;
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
            return self.snapshot(state, &mut synced).await;
        };
        let mut next = u64::from(start.as_u32()) + 1;
        'pages: while next <= u64::from(through.as_u32()) {
            let patches = state.code_patches(next, page_size).await?;
            if patches.is_empty() {
                break;
            }
            for patch in patches {
                if patch.block_num > through {
                    break 'pages;
                }
                let response = self
                    .client
                    .clone()
                    .sync_confirmed_code(wire::SyncConfirmedCodeRequest {
                        block_num: patch.block_num.as_u32(),
                        code_tree_root: Some(patch.root.as_word().into()),
                        update: Some(Update::Patch(patch.patch.mast().to_bytes())),
                    })
                    .await;
                if let Err(error) = response {
                    *synced = None;
                    if error.code() == tonic::Code::FailedPrecondition {
                        return self.snapshot(state, &mut synced).await;
                    }
                    return Err(error.into());
                }
                next = u64::from(patch.block_num.as_u32()) + 1;
            }
        }
        *synced = Some(start.max(through));
        self.push_pending(state).await
    }

    pub(crate) async fn hydrate(&self, state: &State) -> anyhow::Result<()> {
        let mut synced = self.synced.lock().await;
        self.snapshot(state, &mut synced).await
    }

    async fn snapshot(
        &self,
        state: &State,
        synced: &mut Option<BlockNumber>,
    ) -> anyhow::Result<()> {
        let (height, root, forest) = state.code_snapshot();
        let bytes = spawn_blocking_in_current_span(move || forest.to_bytes()).await?;
        self.client
            .clone()
            .sync_confirmed_code(wire::SyncConfirmedCodeRequest {
                block_num: height.as_u32(),
                code_tree_root: Some(root.as_word().into()),
                update: Some(Update::Snapshot(bytes)),
            })
            .await?;
        *synced = Some(height);
        self.push_pending(state).await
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

fn sync_required(error: &Status) -> bool {
    error.code() == tonic::Code::Unavailable
        && error.message() == "CodeSyncRequired"
        && wire::CodeSyncRequired::decode(error.details())
            .is_ok_and(|d| d.confirmed_code_tree_root.is_some())
}
