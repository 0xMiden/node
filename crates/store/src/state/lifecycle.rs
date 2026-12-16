//! Store lifecycle: loading the state, starting its write worker, and stopping the store.

use std::num::NonZeroUsize;
use std::path::Path;
use std::sync::Arc;

use miden_node_code_registry::{CodeRegistry, spawn_checkpoint_task};
use miden_node_tracing::spawn::spawn_blocking_in_current_span;
use miden_node_tracing::{ErrorReport, instrument, warn};
use miden_node_utils::clap::StorageOptions;
use miden_node_utils::shutdown::CancellationToken;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tracing::Instrument;

use crate::accounts::AccountTreeWithHistory;
use crate::blocks::BlockStore;
use crate::db::Db;
use crate::errors::StateInitializationError;
use crate::proven_tip::ProvenTipWriter;
use crate::state::loader::{
    ACCOUNT_STATE_FOREST_STORAGE_DIR,
    ACCOUNT_TREE_STORAGE_DIR,
    NULLIFIER_TREE_STORAGE_DIR,
    load_account_state_forest,
    load_account_tree,
    load_mmr,
    load_nullifier_tree,
    open_account_state_forest_storage,
    open_tree_storage,
    sync_trees_to_tip,
    verify_account_state_forest_consistency,
    verify_tree_consistency,
};
use crate::state::writer::{WriteRequest, WriteWorker, WriterTask};
use crate::state::{
    BlockCache,
    BlockWriter,
    ProofCache,
    ProofWriter,
    RecentSnapshots,
    State,
    StateSnapshot,
};
use crate::{DataDirectory, DatabaseOptions};

/// Awaits a spawned load task, forwarding its result.
///
/// The load tasks are never aborted, so a join error is a panic from the task; it is resumed on
/// the caller so panics keep propagating as panics.
async fn join_load_task<T>(
    handle: JoinHandle<Result<T, StateInitializationError>>,
) -> Result<T, StateInitializationError> {
    match handle.await {
        Ok(result) => result,
        Err(err) => std::panic::resume_unwind(err.into_panic()),
    }
}

/// Number of recent committed blocks held in the in-memory cache for replica subscriptions.
const BLOCK_CACHE_CAPACITY: NonZeroUsize = NonZeroUsize::new(512).unwrap();

/// Number of recent block proofs held in the in-memory cache for replica subscriptions.
const PROOF_CACHE_CAPACITY: NonZeroUsize = NonZeroUsize::new(512).unwrap();

// LOADED STATE
// ================================================================================================

/// A loaded store state whose write worker has not been started yet.
///
/// Returned by [`State::load`]. [`Self::start`] spawns the writer and yields the read-only
/// [`State`] together with the write capabilities; since this is the only way to obtain a
/// [`BlockWriter`], [`BlockWriter::apply_block`] can always make progress.
#[must_use = "call `start` to spawn the write worker and obtain the state"]
pub struct LoadedState {
    state: State,
    writer: WriteWorker,
    write_tx: mpsc::Sender<WriteRequest>,
}

impl LoadedState {
    /// Spawns the write worker onto the current runtime and returns the read-only state together
    /// with the write capabilities and the writer task's handle.
    ///
    /// [`Arc<State>`] is the read-only view shared with every component that queries or
    /// subscribes; it exposes no mutating methods. [`BlockWriter`] and [`ProofWriter`] are the
    /// only handles able to mutate the store — hand them to the single task driving each write
    /// path (block production or sync, and proof scheduling or sync respectively). The
    /// capabilities expose no read access: tasks that both read and write receive the
    /// [`Arc<State>`] alongside their capability.
    ///
    /// The writer exits once `shutdown` is cancelled or the [`BlockWriter`] (holding the only
    /// request sender) is dropped — an in-flight block write always completes first. Awaiting the
    /// returned handle after either event guarantees the writer has released the tree storage it
    /// owns; a join error carries a writer panic.
    ///
    /// Callers without a token to cancel should pass [`CancellationToken::new`] and stop the store
    /// via [`BlockWriter::stop`] instead of dropping and joining by hand.
    pub fn start(
        self,
        shutdown: CancellationToken,
    ) -> (Arc<State>, BlockWriter, ProofWriter, WriterTask) {
        let snapshots = Arc::clone(&self.state.snapshots);
        let checkpoint_shutdown = shutdown.child_token();
        let stop_checkpoint = checkpoint_shutdown.clone().drop_guard();
        let checkpoint_task = spawn_checkpoint_task(
            self.state.data_directory.code_registry_checkpoint_path(),
            move || Arc::clone(&snapshots.latest().code_registry),
            checkpoint_shutdown.cancelled_owned(),
        );
        let writer_task = tokio::spawn(async move {
            self.writer.run(shutdown).await;
            drop(stop_checkpoint);
            if let Err(err) = checkpoint_task.await {
                warn!(&err, "code registry checkpoint task failed");
            }
        });
        let state = Arc::new(self.state);
        let block_writer = BlockWriter {
            block_store: Arc::clone(&state.block_store),
            write_tx: self.write_tx,
        };
        let proof_writer = ProofWriter { state: Arc::clone(&state) };
        (state, block_writer, proof_writer, WriterTask(writer_task))
    }
}

// LOAD
// ================================================================================================

impl State {
    /// Loads the state from the data directory.
    ///
    /// The loaded state owns all store data structures and exposes subscription methods for
    /// sequencer and replica tasks. Call [`LoadedState::start`] on the result to spawn the block
    /// writer and obtain the usable [`State`].
    #[instrument]
    pub async fn load(
        data_path: &Path,
        storage_options: StorageOptions,
    ) -> Result<LoadedState, StateInitializationError> {
        Self::load_with_database_options(data_path, storage_options, DatabaseOptions::default())
            .await
    }

    /// Loads the state from the data directory using explicit database options.
    ///
    /// The loaded state owns all store data structures and exposes subscription methods for
    /// sequencer and replica tasks. Call [`LoadedState::start`] on the result to spawn the block
    /// writer and obtain the usable [`State`].
    #[instrument]
    pub async fn load_with_database_options(
        data_path: &Path,
        storage_options: StorageOptions,
        database_options: DatabaseOptions,
    ) -> Result<LoadedState, StateInitializationError> {
        let data_directory = DataDirectory::load(data_path.to_path_buf())
            .map_err(StateInitializationError::DataDirectoryLoadError)?;

        let block_store = Arc::new(
            BlockStore::load(data_directory.block_store_dir())
                .map_err(StateInitializationError::BlockStoreLoadError)?,
        );

        let database_filepath = data_directory.database_path();
        let db = Arc::new(
            Db::load_with_pool_size(
                database_filepath.clone(),
                database_options.connection_pool_size,
            )
            .await
            .map_err(StateInitializationError::DatabaseLoadError)?,
        );

        let genesis_header = db
            .select_genesis_block_header()
            .await?
            .ok_or(StateInitializationError::GenesisBlockMissing)?;
        let genesis_protocol_config_commitment = genesis_header.protocol_config_commitment();
        if db
            .select_protocol_config_by_commitment(genesis_protocol_config_commitment)
            .await?
            .is_none()
        {
            return Err(StateInitializationError::GenesisProtocolConfigMissing {
                commitment: genesis_protocol_config_commitment,
            });
        }

        // The chain tip drives forest loading and the account tree history below; `load_mmr`'s
        // consistency check also pins the chain MMR to this header.
        let latest_header = db
            .select_chain_tip()
            .await?
            .ok_or(StateInitializationError::GenesisBlockMissing)?;
        let latest_block_num = latest_header.block_num();

        let code_registry_checkpoint = data_directory.code_registry_checkpoint_path();
        let code_registry =
            CodeRegistry::restore(&code_registry_checkpoint, db.as_ref(), &latest_header)
                .await
                .map_err(StateInitializationError::CodeRegistryRestore)?;

        let apply_block_thread_priority = storage_options.apply_block_thread_priority;

        let (account_storage_config, nullifier_storage_config, forest_storage_config) = (
            storage_options.account_tree.into(),
            storage_options.nullifier_tree.into(),
            storage_options.account_state_forest.into(),
        );

        // The four structures live in independent storages and the database pool supports
        // concurrent readers, so open and load them concurrently. Each branch is a spawned task
        // because loading has long synchronous sections (RocksDB opens, MMR hashing, SMT top
        // reconstruction) that would serialize if polled from a single task. Spawning is eager, so
        // all four run from this point; the join below only collects their results.
        let mmr_task = tokio::spawn(
            {
                let db = Arc::clone(&db);
                async move { load_mmr(&db).await }
            }
            .in_current_span(),
        );
        let account_tree_task = tokio::spawn(
            {
                let (db, path) = (Arc::clone(&db), data_path.to_path_buf());
                async move {
                    let storage = join_load_task(spawn_blocking_in_current_span(move || {
                        open_tree_storage(&path, &account_storage_config, ACCOUNT_TREE_STORAGE_DIR)
                    }))
                    .await?;
                    load_account_tree(storage, &db).await
                }
            }
            .in_current_span(),
        );
        let nullifier_tree_task = tokio::spawn(
            {
                let (db, path) = (Arc::clone(&db), data_path.to_path_buf());
                async move {
                    let storage = join_load_task(spawn_blocking_in_current_span(move || {
                        open_tree_storage(
                            &path,
                            &nullifier_storage_config,
                            NULLIFIER_TREE_STORAGE_DIR,
                        )
                    }))
                    .await?;
                    load_nullifier_tree(storage, &db).await
                }
            }
            .in_current_span(),
        );
        let forest_task = tokio::spawn(
            {
                let (db, path) = (Arc::clone(&db), data_path.to_path_buf());
                async move {
                    let storage = join_load_task(spawn_blocking_in_current_span(move || {
                        open_account_state_forest_storage(
                            &path,
                            &forest_storage_config,
                            ACCOUNT_STATE_FOREST_STORAGE_DIR,
                        )
                    }))
                    .await?;
                    load_account_state_forest(storage, &db, latest_block_num).await
                }
            }
            .in_current_span(),
        );
        let (blockchain, mut account_tree, mut nullifier_tree, mut forest) = tokio::try_join!(
            join_load_task(mmr_task),
            join_load_task(account_tree_task),
            join_load_task(nullifier_tree_task),
            join_load_task(forest_task),
        )?;

        sync_trees_to_tip(
            &db,
            &block_store,
            &latest_header,
            &mut account_tree,
            &mut nullifier_tree,
            &mut forest,
        )
        .await?;

        verify_tree_consistency(account_tree.root(), nullifier_tree.root(), &latest_header)?;
        verify_account_state_forest_consistency(&forest, &db).await?;

        let account_tree = AccountTreeWithHistory::new(account_tree, latest_block_num);

        // Initialize the proven tip from the block store.
        let proven_tip_init = block_store
            .load_proven_tip()
            .map_err(StateInitializationError::ProvenTipLoadError)?;
        let (proven_tip, _rx) = ProvenTipWriter::new(proven_tip_init);

        // Committed-tip watch: fires after each successful apply_block.
        let (committed_tip_tx, _rx) = watch::channel(latest_block_num);
        let committed_tip_tx = Arc::new(committed_tip_tx);

        let block_cache = BlockCache::new(BLOCK_CACHE_CAPACITY);
        let proof_cache = ProofCache::new(PROOF_CACHE_CAPACITY);

        // Create the initial snapshot from reader views of the just-loaded trees.
        let initial_snapshot = Arc::new(StateSnapshot::new(
            nullifier_tree
                .reader()
                .map_err(|e| StateInitializationError::NullifierTreeIoError(e.as_report()))?,
            blockchain.clone(),
            account_tree.reader(),
            forest
                .reader()
                .map_err(|e| StateInitializationError::AccountStateForestIoError(e.as_report()))?,
            latest_header.validator_config().quorum(),
            Arc::clone(&code_registry),
        ));
        let snapshots = Arc::new(RecentSnapshots::new(latest_block_num, initial_snapshot));

        // Assemble the write worker. It owns the writable trees and processes write requests
        // serially, publishing a new snapshot after each committed block. The caller runs it; it
        // exits when the shutdown token is cancelled or the `BlockWriter` (holding the only request
        // sender) is dropped.
        let (write_tx, write_rx) = mpsc::channel(1);
        let block_writer = WriteWorker::new(
            Arc::clone(&db),
            Arc::clone(&block_store),
            Arc::clone(&snapshots),
            Arc::clone(&committed_tip_tx),
            block_cache.clone(),
            write_rx,
            nullifier_tree,
            account_tree,
            blockchain,
            forest,
            code_registry,
            apply_block_thread_priority,
        );
        let state = Self {
            data_directory,
            db,
            block_store,
            snapshots,
            proven_tip,
            committed_tip_tx,
            block_cache,
            proof_cache,
        };

        Ok(LoadedState { state, writer: block_writer, write_tx })
    }

    /// Loads the state with default options and starts its write worker, detaching the worker
    /// task.
    ///
    /// Test-only helper for tests in sibling crates that don't manage the writer's lifecycle:
    /// the detached writer exits once the returned [`BlockWriter`] is dropped. Hidden from public
    /// docs and not part of the stable API.
    ///
    /// # Panics
    ///
    /// Panics if the state fails to load.
    #[doc(hidden)]
    pub async fn for_tests(data_path: &Path) -> (Arc<Self>, BlockWriter, ProofWriter) {
        let (state, block_writer, proof_writer, _writer_task) =
            Self::load(data_path, StorageOptions::default())
                .await
                .expect("state should load")
                .start(CancellationToken::new());
        (state, block_writer, proof_writer)
    }
}

#[cfg(test)]
mod tests {
    use std::time::UNIX_EPOCH;

    use miden_node_code_registry::CodeRegistry;
    use miden_node_db::sqlite::DbWriter;
    use miden_node_utils::clap::StorageOptions;
    use miden_node_utils::fee::{test_fee_params, test_protocol_config};
    use miden_node_utils::shutdown::CancellationToken;
    use miden_protocol::block::ValidatorConfig;
    use miden_protocol::testing::random_secret_key::random_secret_key;

    use super::State;
    use crate::DataDirectory;
    use crate::errors::{DatabaseError, StateInitializationError};
    use crate::genesis::GenesisState;

    async fn bootstrap_store(path: &std::path::Path) -> miden_protocol::Word {
        let signer = random_secret_key();
        let genesis = GenesisState::new(
            Vec::new(),
            test_fee_params(),
            0,
            ValidatorConfig::new(vec![signer.public_key()], 1).unwrap(),
            test_protocol_config(),
        )
        .into_block_with_empty_registry()
        .unwrap();
        let commitment = genesis.protocol_config().to_commitment();
        State::bootstrap(genesis, path).await.unwrap();
        commitment
    }

    fn database_writer(path: &std::path::Path) -> DbWriter {
        let database_path = DataDirectory::load(path.to_path_buf()).unwrap().database_path();
        let (writer, _reader) = miden_node_db::sqlite::open(&database_path).unwrap();
        writer
    }

    #[tokio::test]
    async fn startup_recreates_a_missing_genesis_checkpoint() {
        let temp_dir = tempfile::tempdir().unwrap();
        bootstrap_store(temp_dir.path()).await;
        let path = DataDirectory::load(temp_dir.path().to_path_buf())
            .unwrap()
            .code_registry_checkpoint_path();
        let initial = CodeRegistry::from_checkpoint(&path, 0).unwrap();
        assert_eq!(initial.root(), CodeRegistry::default().root());

        fs_err::remove_file(&path).unwrap();
        let (_, writer, _, task) = State::load(temp_dir.path(), StorageOptions::default())
            .await
            .unwrap()
            .start(CancellationToken::new());
        writer.stop(task).await;
        assert_eq!(CodeRegistry::from_checkpoint(&path, 0).unwrap().root(), initial.root());
    }

    #[tokio::test]
    async fn startup_reuses_the_empty_checkpoint_without_a_genesis_patch() {
        let temp_dir = tempfile::tempdir().unwrap();
        bootstrap_store(temp_dir.path()).await;
        database_writer(temp_dir.path())
            .write::<_, DatabaseError, _>("remove genesis patch", |tx| {
                tx.execute("DELETE FROM block_code_patches", &[])?;
                Ok(())
            })
            .await
            .unwrap();
        let path = DataDirectory::load(temp_dir.path().to_path_buf())
            .unwrap()
            .code_registry_checkpoint_path();
        fs_err::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(UNIX_EPOCH)
            .unwrap();

        let (_, writer, _, task) = State::load(temp_dir.path(), StorageOptions::default())
            .await
            .unwrap()
            .start(CancellationToken::new());
        writer.stop(task).await;

        assert_eq!(fs_err::metadata(&path).unwrap().modified().unwrap(), UNIX_EPOCH);
    }

    #[tokio::test]
    async fn startup_recovers_from_a_corrupt_code_registry_checkpoint() {
        let temp_dir = tempfile::tempdir().unwrap();
        bootstrap_store(temp_dir.path()).await;
        let path = DataDirectory::load(temp_dir.path().to_path_buf())
            .unwrap()
            .code_registry_checkpoint_path();
        fs_err::write(&path, [0xff]).unwrap();

        let (state, writer, _, task) = State::load(temp_dir.path(), StorageOptions::default())
            .await
            .unwrap()
            .start(CancellationToken::new());
        assert_eq!(state.committed_tip(), miden_protocol::block::BlockNumber::GENESIS);
        writer.stop(task).await;
        assert_eq!(
            CodeRegistry::from_checkpoint(&path, 0).unwrap().root(),
            CodeRegistry::default().root()
        );
    }

    #[tokio::test]
    async fn startup_recovers_from_an_unreadable_code_registry_checkpoint() {
        let temp_dir = tempfile::tempdir().unwrap();
        bootstrap_store(temp_dir.path()).await;
        let path = DataDirectory::load(temp_dir.path().to_path_buf())
            .unwrap()
            .code_registry_checkpoint_path();
        fs_err::remove_file(&path).unwrap();
        fs_err::create_dir(path).unwrap();

        let (state, writer, _, task) = State::load(temp_dir.path(), StorageOptions::default())
            .await
            .unwrap()
            .start(CancellationToken::new());
        assert_eq!(state.committed_tip(), miden_protocol::block::BlockNumber::GENESIS);
        writer.stop(task).await;
    }

    #[tokio::test]
    async fn load_rejects_missing_genesis_protocol_config() {
        let temp_dir = tempfile::tempdir().unwrap();
        let commitment = bootstrap_store(temp_dir.path()).await;
        database_writer(temp_dir.path())
            .write::<_, DatabaseError, _>("delete genesis protocol config", move |tx| {
                tx.execute("DELETE FROM protocol_configs WHERE commitment = ?1", &[&commitment])?;
                Ok(())
            })
            .await
            .unwrap();

        let error = State::load(temp_dir.path(), StorageOptions::default())
            .await
            .err()
            .expect("state load should fail");
        assert!(matches!(
            error,
            StateInitializationError::GenesisProtocolConfigMissing { commitment: actual }
                if actual == commitment
        ));
    }

    #[tokio::test]
    async fn load_rejects_corrupt_genesis_protocol_config() {
        let temp_dir = tempfile::tempdir().unwrap();
        let commitment = bootstrap_store(temp_dir.path()).await;
        let mut bytes = miden_node_persistence::encode(&test_protocol_config());
        bytes.push(0xff);
        database_writer(temp_dir.path())
            .write::<_, DatabaseError, _>("corrupt genesis protocol config", move |tx| {
                tx.execute(
                    "UPDATE protocol_configs SET protocol_config = ?1 WHERE commitment = ?2",
                    &[&bytes, &commitment],
                )?;
                Ok(())
            })
            .await
            .unwrap();

        let error = State::load(temp_dir.path(), StorageOptions::default())
            .await
            .err()
            .expect("state load should fail");
        assert!(matches!(
            error,
            StateInitializationError::DatabaseError(DatabaseError::Persistence(_))
        ));
    }

    #[tokio::test]
    async fn read_times_out_waiting_for_an_unpublished_tree_snapshot() {
        use std::time::Duration;

        let (directory, state, _writer) = crate::read::tests::state().await;
        let block = crate::read::tests::next_block(&state).await;
        // Advance the SQL tip while the published trees stay at genesis.
        database_writer(directory.path())
            .write("insert block header", move |tx| {
                crate::db::queries::insert_block_header(tx, block.header(), block.signatures())
            })
            .await
            .unwrap();

        tokio::time::pause();
        let start = tokio::time::Instant::now();
        let read = state.read(|_| -> Result<(), DatabaseError> {
            panic!("a read requires matching database and tree snapshots")
        });
        let result = tokio::time::timeout(Duration::from_secs(2), read).await.unwrap();
        assert!(matches!(result, Err(DatabaseError::ReadSnapshotUnavailable)));
        assert!(start.elapsed() >= Duration::from_millis(500));
    }

    #[tokio::test]
    async fn loaded_state_reads_the_genesis_protocol_config() {
        let temp_dir = tempfile::tempdir().unwrap();
        let commitment = bootstrap_store(temp_dir.path()).await;

        let loaded = State::load(temp_dir.path(), StorageOptions::default()).await.unwrap();
        let protocol_config = loaded
            .state
            .read(move |view| view.select_protocol_config(commitment))
            .await
            .unwrap();

        assert_eq!(protocol_config, Some(test_protocol_config()));
    }
}

#[cfg(test)]
mod read_acquisition_tests {
    use std::time::Duration;

    use miden_protocol::block::BlockNumber;

    use crate::DatabaseError;

    #[tokio::test]
    async fn cancelling_a_read_during_snapshot_acquisition_skips_the_caller() {
        use tokio::sync::{mpsc, oneshot};

        let (_directory, state, _writer) = crate::read::tests::state().await;
        let (request_snapshot, mut requests) = mpsc::unbounded_channel();
        let (called, invocation) = oneshot::channel();
        let mut read = Box::pin(crate::read::acquire::read(
            state.db.reader(),
            move |_| {
                let (publish, snapshot) = oneshot::channel();
                request_snapshot.send(publish).unwrap();
                snapshot.blocking_recv().unwrap()
            },
            state.subscribe_committed_tip(),
            move |_| {
                called.send(()).unwrap();
                Ok::<_, DatabaseError>(())
            },
        ));

        // The worker owns the SQLite transaction while it waits for the matching tree snapshot.
        let publish = tokio::select! {
            request = requests.recv() => request.unwrap(),
            result = &mut read => panic!("read finished before acquiring its snapshot: {result:?}"),
        };
        drop(read);
        assert!(publish.send(state.snapshots.latest()).is_ok());
        assert!(invocation.await.is_err(), "cancelled read invoked its caller");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn read_waits_for_tree_publication_and_invokes_the_caller_once() {
        let (_directory, mut state, mut writer) = crate::read::tests::state().await;
        let old = state.snapshots.latest();
        let block = crate::read::tests::next_block(&state).await;
        writer.apply_block(block, None).await.unwrap();
        // Recreate the commit/publication gap while retaining both real tree generations.
        let published = state.snapshots.latest();
        std::sync::Arc::get_mut(&mut state).unwrap().snapshots =
            std::sync::Arc::new(crate::state::RecentSnapshots::new(BlockNumber::GENESIS, old));
        state.committed_tip_tx.send_replace(BlockNumber::GENESIS);
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let observed_calls = std::sync::Arc::clone(&calls);
        let read = state.read(move |view| -> Result<(), DatabaseError> {
            observed_calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            assert_eq!(view.block_num(), BlockNumber::from(1));
            let header = view.select_block_header(view.block_num())?.unwrap();
            assert_eq!(view.blockchain().as_mmr().get(1).unwrap(), header.commitment());
            Ok(())
        });
        tokio::pin!(read);
        assert!(tokio::time::timeout(Duration::from_millis(100), &mut read).await.is_err());
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert!(state.snapshots.push(1.into(), published).is_none());
        state.committed_tip_tx.send_replace(1.into());
        tokio::time::timeout(Duration::from_secs(5), read).await.unwrap().unwrap();
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }
}

#[cfg(test)]
mod retained_snapshot_tests {
    use miden_protocol::block::BlockNumber;

    use crate::DatabaseError;

    #[tokio::test(flavor = "multi_thread")]
    async fn read_uses_a_retained_generation_when_newer_trees_are_published() {
        let (_directory, state, mut writer) = crate::read::tests::state().await;
        let block = crate::read::tests::next_block(&state).await;
        writer.apply_block(block, None).await.unwrap();
        assert_eq!(state.snapshots.latest().latest_block_num(), BlockNumber::from(1));
        // Model an SQL view that predates the latest tree publication. The empty block has no
        // dependent rows, so removing its header leaves the visible tip at genesis.
        state
            .db
            .writer()
            .write("restore older SQL view", |tx| -> Result<(), DatabaseError> {
                tx.execute("DELETE FROM block_headers WHERE block_num = 1", &[])?;
                Ok(())
            })
            .await
            .unwrap();
        state
            .read(|view| -> Result<(), DatabaseError> {
                assert_eq!(view.block_num(), BlockNumber::GENESIS);
                assert_eq!(view.blockchain().chain_tip(), Some(BlockNumber::GENESIS));
                let header = view.select_block_header(BlockNumber::GENESIS)?.unwrap();
                assert_eq!(view.blockchain().as_mmr().get(0).unwrap(), header.commitment());
                assert_eq!(view.select_block_header(1.into())?, None);
                Ok(())
            })
            .await
            .unwrap();
    }
}
