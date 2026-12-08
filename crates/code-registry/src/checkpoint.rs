use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crc32c::crc32c;
use miden_node_persistence::generated;
use miden_node_persistence::prost::Message;
use miden_node_tracing::spawn::spawn_blocking_in_current_span;
use miden_node_tracing::{instrument, miden_span_record};
use miden_protocol::MastForest;
use miden_protocol::utils::serde::{Deserializable, Serializable};
use tokio::sync::watch;
use tokio::task::JoinHandle;

/// A shared reference to the executable forest that can be saved as a checkpoint.
///
/// The file stores the protobuf payload followed by its little-endian CRC32C.
#[derive(Clone, Debug)]
pub struct RegistryCheckpoint {
    pub(super) forest: Arc<MastForest>,
}

impl RegistryCheckpoint {
    #[instrument(name = "read_checkpoint_forest", level = "info")]
    pub(super) fn read_forest(path: &Path) -> io::Result<MastForest> {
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
        let forest = generated::MastForest::decode(payload)?;
        let forest = MastForest::read_from_bytes(&forest.encoded)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        miden_span_record!(code_registry.node_count = forest.num_nodes());
        Ok(forest)
    }

    /// Writes the forest to a durable checkpoint file using atomic replacement.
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
        let message = generated::MastForest { encoded: self.forest.to_bytes() };
        let bytes = message.encode_to_vec();
        let checksum = crc32c(&bytes).to_le_bytes();
        let mut file = tempfile::NamedTempFile::new_in(directory)?;
        miden_span_record!(code_registry.checkpoint.size_bytes = bytes.len() + checksum.len());
        file.write_all(&bytes)?;
        file.write_all(&checksum)?;
        file.as_file().sync_all()?;
        file.persist(path)?;
        fs_err::File::open(directory)?.sync_all()
    }
}

/// Publishes committed registry updates to one background filesystem writer.
pub struct CheckpointWriter {
    updates: watch::Sender<RegistryCheckpoint>,
}

impl CheckpointWriter {
    /// Starts a task that waits for a published checkpoint and atomically replaces the file in
    /// an existing directory.
    ///
    /// The task coalesces pending updates while a save is in progress. Use one writer per path.
    /// Dropping the writer and awaiting the task flushes the most recent update. A write error
    /// terminates the task and is returned through its handle.
    pub fn spawn(path: PathBuf) -> (Self, JoinHandle<io::Result<()>>) {
        let (updates, mut receiver) = watch::channel(RegistryCheckpoint { forest: Arc::default() });
        let task = tokio::spawn(async move {
            while receiver.changed().await.is_ok() {
                let checkpoint = receiver.borrow_and_update().clone();
                let path = path.clone();
                spawn_blocking_in_current_span(move || checkpoint.save(&path)).await??;
            }
            Ok(())
        });
        (Self { updates }, task)
    }

    /// Queues the latest committed forest for persistence.
    pub fn publish(&self, checkpoint: RegistryCheckpoint) -> io::Result<()> {
        self.updates.send(checkpoint).map_err(|_| {
            io::Error::new(io::ErrorKind::BrokenPipe, "code registry checkpoint writer stopped")
        })
    }
}
