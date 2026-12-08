use std::collections::BTreeSet;
use std::path::Path;
use std::sync::{Arc, OnceLock};

use anyhow::Context;
use miden_node_code_registry::CodeRegistry;
use miden_node_tracing::{debug, instrument};
use miden_protocol::assembly::mast::SparseMastForest;
use miden_protocol::block::BlockNumber;
use miden_protocol::block::code_tree::CodePatch;
use miden_protocol::transaction::TransactionKernel;
use miden_protocol::vm::{AdviceMap, PackageExport};
use miden_protocol::{CoreLibrary, MastForest, ProtocolLib};
use miden_standards::StandardsLib;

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
        // TODO(#2999): Use block.code_patch() when the protocol exposes it.
        code_registry
            .apply_patch(
                BlockNumber::GENESIS,
                &CodePatch::default(),
                block.header().code_tree_root(),
            )
            .context("failed to initialize the genesis code registry")?;
        Self::bootstrap_with_registry(genesis, data_directory, &code_registry).await
    }

    /// Bootstraps a store for a protocol `MockChain` with its preloaded library code.
    ///
    /// The mock chain commits its initial code in the genesis header. The checkpoint supplies
    /// that code when the fixture opens the store.
    #[doc(hidden)]
    pub async fn bootstrap_mock_genesis(
        genesis: GenesisBlock,
        data_directory: &Path,
    ) -> anyhow::Result<()> {
        static REGISTRY: OnceLock<CodeRegistry> = OnceLock::new();
        let registry = REGISTRY.get_or_init(|| {
            mock_genesis_registry().expect("the protocol mock genesis registry should build")
        });
        anyhow::ensure!(
            registry.root() == genesis.inner().header().code_tree_root(),
            "mock genesis code root does not match the preloaded code registry"
        );
        Self::bootstrap_with_registry(genesis, data_directory, registry).await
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

/// Builds the executable forest for the roots committed by the protocol mock genesis.
fn mock_genesis_registry() -> anyhow::Result<CodeRegistry> {
    let kernel = TransactionKernel::package();
    let kernel_entry = kernel
        .get_procedure_root_by_path("$kernel::exec_kernel_proc")
        .context("transaction kernel should export exec_kernel_proc")?;
    let libraries = [
        CoreLibrary::default().package(),
        ProtocolLib::default().package(),
        StandardsLib::default().package(),
    ];
    let roots = libraries
        .iter()
        .flat_map(|package| package.manifest.exports().filter_map(PackageExport::as_procedure))
        .map(|export| export.digest)
        .chain([kernel_entry])
        .collect::<BTreeSet<_>>();
    let forests = libraries
        .iter()
        .chain([&kernel])
        .map(|package| package.mast_forest().as_ref().clone().with_advice_map(AdviceMap::default()))
        .collect::<Vec<_>>();
    let (forest, _) = MastForest::merge(&forests)?;
    let roots = roots
        .into_iter()
        .map(|root| forest.find_procedure_root(root).context("mock genesis procedure is missing"))
        .collect::<Result<Vec<_>, _>>()?;
    let selected = SparseMastForest::from_procedure_roots(&forest, &roots)?;
    let (forest, _) = MastForest::merge([&selected])?;
    Ok(CodeRegistry::from_forest(forest, CodeRegistry::DEFAULT_HISTORY_DEPTH)?)
}
