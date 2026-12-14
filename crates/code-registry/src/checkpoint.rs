use std::collections::VecDeque;
use std::future::Future;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use crc32c::crc32c;
use miden_node_persistence::generated;
use miden_node_persistence::miden_protobuf::DecodeMessage;
use miden_node_persistence::prost::Message;
use miden_node_tracing::spawn::spawn_blocking_in_current_span;
use miden_node_tracing::{instrument, miden_span_record, warn};
use miden_protocol::MastForest;
use miden_protocol::utils::serde::{Deserializable, Serializable};
use tokio::task::JoinHandle;

use crate::CodeRegistry;
use crate::history::{History, TreeChange};

const CHECKPOINT_INTERVAL: Duration = Duration::from_hours(1);

/// A shared snapshot of the executable forest and its witness history.
///
/// The file stores the protobuf payload followed by its little-endian CRC32C.
#[derive(Clone, Debug)]
pub struct RegistryCheckpoint {
    pub(super) forest: Arc<MastForest>,
    pub(super) history: Arc<History>,
}

impl RegistryCheckpoint {
    #[instrument(name = "read_checkpoint", level = "info")]
    pub(super) fn read(path: &Path) -> io::Result<(MastForest, VecDeque<TreeChange>)> {
        let bytes = fs_err::read(path)?;
        miden_span_record!(code_registry.checkpoint.size_bytes = bytes.len());
        let (payload, checksum) = bytes.split_last_chunk::<4>().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "code registry checkpoint checksum missing")
        })?;
        if crc32c(payload).to_le_bytes() != *checksum {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "code registry checkpoint checksum mismatch",
            ));
        }
        let checkpoint = generated::CodeRegistryCheckpoint::decode(payload)?;
        let history_bytes = checkpoint.history.as_ref().map_or(0, Message::encoded_len);
        let checkpoint = checkpoint
            .decode_fields()
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        let changes = checkpoint
            .history
            .changes
            .into_inner()
            .into_iter()
            .map(TreeChange::from_decoded)
            .collect::<Result<_, _>>()?;
        let forest = MastForest::read_from_bytes(&checkpoint.forest.encoded)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        miden_span_record!(
            code_registry.node_count = forest.num_nodes(),
            code_registry.checkpoint.history_bytes = history_bytes,
        );
        Ok((forest, changes))
    }

    /// Writes the forest and its witness history using atomic replacement.
    #[instrument(
        name = "code_registry.save",
        level = "info",
        err(level = "warn"),
        fields(
            path = path,
            code_registry.node_count = self.forest.num_nodes(),
            code_registry.procedure_count = self.forest.num_procedures(),
        ),
    )]
    pub fn save(&self, path: &Path) -> io::Result<()> {
        let directory =
            path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
        let history = self.history.to_proto();
        let history_bytes = history.encoded_len();
        let message = generated::CodeRegistryCheckpoint {
            forest: Some(generated::MastForest { encoded: self.forest.to_bytes() }),
            history: Some(history),
        };
        let bytes = message.encode_to_vec();
        let checksum = crc32c(&bytes).to_le_bytes();
        let mut file = tempfile::NamedTempFile::new_in(directory)?;
        miden_span_record!(
            code_registry.checkpoint.size_bytes = bytes.len() + checksum.len(),
            code_registry.checkpoint.history_bytes = history_bytes,
        );
        file.write_all(&bytes)?;
        file.write_all(&checksum)?;
        file.as_file().sync_all()?;
        file.persist(path)?;
        fs_err::File::open(directory)?.sync_all()
    }
}

/// Starts a periodic checkpoint task for the latest committed registry.
///
/// The initial snapshot is the state restored at startup. The task waits between attempts and
/// retries failed saves on its next check. Shutdown lets a save in progress finish. Startup
/// replays committed patches after the last saved checkpoint.
pub fn spawn_checkpoint_task(
    path: PathBuf,
    latest: impl Fn() -> Arc<CodeRegistry> + Send + 'static,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> JoinHandle<()> {
    let mut saved_root = latest().root();
    tokio::spawn(async move {
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                biased;
                () = &mut shutdown => break,
                () = tokio::time::sleep(CHECKPOINT_INTERVAL) => {},
            }
            let registry = latest();
            let root = registry.root();
            if root == saved_root {
                continue;
            }

            let checkpoint = registry.checkpoint();
            drop(registry);
            let path = path.clone();
            match spawn_blocking_in_current_span(move || checkpoint.save(&path)).await {
                Ok(Ok(())) => saved_root = root,
                Ok(Err(_)) => {}, // The save span logs the I/O error.
                Err(err) => warn!(&err, "code registry checkpoint save task failed"),
            }
        }
    })
}
