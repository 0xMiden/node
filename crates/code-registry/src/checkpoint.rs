use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use miden_node_persistence::generated;
use miden_node_persistence::prost::Message;
use miden_node_tracing::spawn::spawn_blocking_in_current_span;
use miden_protocol::MastForest;
use miden_protocol::utils::serde::{Deserializable, Serializable};
use tokio::sync::watch;
use tokio::task::JoinHandle;

/// A merged executable forest queued for persistence.
#[derive(Clone, Debug)]
pub struct RegistryCheckpoint {
    pub(super) forest: Arc<MastForest>,
}

impl RegistryCheckpoint {
    pub(super) fn read_forest(path: &Path) -> io::Result<Option<MastForest>> {
        let bytes = match fs_err::read(path) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            result => result?,
        };
        let forest = generated::MastForest::decode(bytes.as_slice())?;
        let forest = MastForest::read_from_bytes(&forest.encoded)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        Ok(Some(forest))
    }

    fn persist(&self, path: &Path) -> io::Result<()> {
        let directory =
            path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
        let message = generated::MastForest { encoded: self.forest.to_bytes() };
        let mut file = tempfile::NamedTempFile::new_in(directory)?;
        file.write_all(&message.encode_to_vec())?;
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
    /// Run one writer per path. Drop the writer and await the task to flush the latest published
    /// checkpoint. A write error terminates the task and is returned through its handle.
    pub fn spawn(path: PathBuf) -> (Self, JoinHandle<io::Result<()>>) {
        let (updates, mut receiver) = watch::channel(RegistryCheckpoint { forest: Arc::default() });
        let task = tokio::spawn(async move {
            while receiver.changed().await.is_ok() {
                let checkpoint = receiver.borrow_and_update().clone();
                let path = path.clone();
                spawn_blocking_in_current_span(move || checkpoint.persist(&path)).await??;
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
