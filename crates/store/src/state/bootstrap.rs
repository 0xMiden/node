use std::path::Path;
use std::sync::Arc;

use anyhow::Context;
use miden_node_code_registry::CodeRegistry;
use miden_node_tracing::{debug, instrument};
use miden_protocol::block::BlockNumber;

use crate::DataDirectory;
use crate::blocks::BlockStore;
use crate::db::Db;
use crate::genesis::GenesisBlock;
use crate::state::State;

impl State {
    /// Bootstraps the store with the genesis block, database state, and code registry checkpoint.
    #[instrument(name = "bootstrap", err)]
    pub async fn bootstrap(genesis: GenesisBlock, data_directory: &Path) -> anyhow::Result<()> {
        let mut code_registry = Arc::new(CodeRegistry::default());
        let block = genesis.inner();
        code_registry
            .apply_patch(
                BlockNumber::GENESIS,
                block.body().code_patch(),
                block.header().code_tree_root(),
            )
            .context("failed to initialize the genesis code registry")?;
        Self::bootstrap_with_registry(genesis, data_directory, &code_registry).await
    }

    /// Bootstraps a store for a protocol `MockChain` with its library and public account code.
    ///
    /// The mock chain commits its initial code in the genesis header. The checkpoint supplies
    /// that code when the fixture opens the store.
    #[doc(hidden)]
    pub async fn bootstrap_mock_genesis(
        genesis: GenesisBlock,
        data_directory: &Path,
        code_registry: &miden_protocol::code::CodeRegistry,
    ) -> anyhow::Result<()> {
        let registry = CodeRegistry::from_forest(
            code_registry.mast().as_ref().clone(),
            CodeRegistry::DEFAULT_HISTORY_DEPTH,
        )?;
        anyhow::ensure!(
            registry.root() == genesis.inner().header().code_tree_root(),
            "mock genesis code root does not match the preloaded code registry"
        );
        Self::bootstrap_with_registry(genesis, data_directory, &registry).await
    }

    async fn bootstrap_with_registry(
        genesis: GenesisBlock,
        data_directory: &Path,
        code_registry: &CodeRegistry,
    ) -> anyhow::Result<()> {
        let data_directory =
            DataDirectory::load(data_directory.to_path_buf()).with_context(|| {
                format!("failed to load data directory at {}", data_directory.display())
            })?;
        debug!("Data directory loaded", path = data_directory);
        let block_store_path = data_directory.block_store_dir();
        let _block_store =
            BlockStore::bootstrap(block_store_path.clone(), &genesis).with_context(|| {
                format!("failed to bootstrap block store at {}", block_store_path.display())
            })?;
        debug!("Block store created", path = block_store_path);

        let database_filepath = data_directory.database_path();
        Db::bootstrap(database_filepath.clone(), genesis).await.with_context(|| {
            format!("failed to bootstrap database at {}", database_filepath.display())
        })?;
        debug!("Database created", path = database_filepath);

        let checkpoint_path = data_directory.code_registry_checkpoint_path();
        code_registry.checkpoint().save(&checkpoint_path).with_context(|| {
            format!(
                "failed to save the genesis code registry checkpoint at {}",
                checkpoint_path.display()
            )
        })?;

        Ok(())
    }
}
