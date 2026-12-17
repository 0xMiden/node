use std::num::{NonZeroU32, NonZeroUsize};
use std::path::PathBuf;

use clap::{Parser, Subcommand};
use miden_node_tracing::OpenTelemetry;
use seeding::seed_store;
use store::{
    bench_account_vault_and_map,
    bench_sync_chain_mmr,
    bench_sync_notes,
    bench_sync_nullifiers,
    bench_sync_transactions,
    load_state,
};

mod seeding;
mod store;

#[derive(Parser)]
#[command(version)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    /// Create and store blocks into the store. Create a given number of accounts, where each
    /// account consumes a note created from a faucet.
    SeedStore {
        /// Directory in which to store the database and raw block data. If the directory contains a
        /// database dump file, it will be replaced.
        #[arg(short, long, value_name = "DATA_DIRECTORY")]
        data_directory: PathBuf,

        /// Number of accounts to create.
        #[arg(short, long, value_name = "NUM_ACCOUNTS")]
        num_accounts: NonZeroUsize,

        /// Percentage of accounts that will be created as public accounts. The rest will be private
        /// accounts.
        #[arg(
            short,
            long,
            value_name = "PUBLIC_ACCOUNTS_PERCENTAGE",
            default_value = "0",
            value_parser = clap::value_parser!(u8).range(0..=100)
        )]
        public_accounts_percentage: u8,

        /// Number of entries to add to a deterministic storage map on every public account.
        #[arg(long, value_name = "STORAGE_MAP_ENTRIES", default_value = "0")]
        storage_map_entries: u32,

        /// Number of distinct vault assets to add to every public account.
        #[arg(long, value_name = "VAULT_ENTRIES", default_value = "1")]
        vault_entries: NonZeroUsize,

        /// Number of post-initialization blocks containing public account updates.
        #[arg(long, value_name = "ACCOUNT_UPDATE_BLOCKS", default_value = "0")]
        account_update_blocks: usize,
    },

    /// Benchmark read latency under concurrent write load.
    ///
    /// Seeds the store like `seed-store` while concurrent reader tasks continuously request the
    /// latest block header (with its MMR proof) from the same in-process state. Reports read
    /// latency percentiles alongside the usual seeding metrics, capturing how reads behave while
    /// blocks are being applied.
    BenchmarkMixed {
        /// Directory in which to store the database and raw block data. If the directory contains a
        /// database dump file, it will be replaced.
        #[arg(short, long, value_name = "DATA_DIRECTORY")]
        data_directory: PathBuf,

        /// Number of accounts to create.
        #[arg(short, long, value_name = "NUM_ACCOUNTS")]
        num_accounts: NonZeroUsize,

        /// Percentage of accounts that will be created as public accounts. The rest will be private
        /// accounts.
        #[arg(
            short,
            long,
            value_name = "PUBLIC_ACCOUNTS_PERCENTAGE",
            default_value = "0",
            value_parser = clap::value_parser!(u8).range(0..=100)
        )]
        public_accounts_percentage: u8,

        /// Number of entries to add to a deterministic storage map on every public account.
        #[arg(long, value_name = "STORAGE_MAP_ENTRIES", default_value = "0")]
        storage_map_entries: u32,

        /// Number of distinct vault assets to add to every public account.
        #[arg(long, value_name = "VAULT_ENTRIES", default_value = "1")]
        vault_entries: NonZeroUsize,

        /// Number of post-initialization blocks containing public account updates.
        #[arg(long, value_name = "ACCOUNT_UPDATE_BLOCKS", default_value = "0")]
        account_update_blocks: usize,

        /// Number of concurrent reader tasks measuring read latency during seeding.
        #[arg(short, long, value_name = "READERS", default_value = "8")]
        readers: NonZeroUsize,
    },

    /// Benchmark the performance of the store endpoints.
    BenchmarkStore {
        /// Store endpoint to test against.
        #[command(subcommand)]
        endpoint: Endpoint,

        /// Directory that contains the database dump file.
        #[arg(short, long, value_name = "DATA_DIRECTORY")]
        data_directory: PathBuf,

        /// Iterations of the sync request.
        #[arg(short, long, value_name = "ITERATIONS", default_value = "10000")]
        iterations: usize,

        /// Concurrency level of the sync request. Represents the number of request that can be sent
        /// in parallel.
        #[arg(short, long, value_name = "CONCURRENCY", default_value = "1")]
        concurrency: usize,
    },
}

#[derive(Subcommand, Clone)]
pub enum Endpoint {
    #[command(name = "sync-nullifiers")]
    SyncNullifiers {
        /// Number of prefixes to send in each request.
        #[arg(short, long, value_name = "PREFIXES", default_value = "10")]
        prefixes: usize,
    },
    #[command(name = "sync-notes")]
    SyncNotes,
    #[command(name = "sync-transactions")]
    SyncTransactions {
        /// Number of accounts to sync transactions for in each request.
        #[arg(short, long, value_name = "ACCOUNTS", default_value = "5")]
        accounts: usize,
        /// Number of blocks to query per request, capped at the number of available blocks.
        #[arg(short, long, value_name = "BLOCK_RANGE", default_value = "100")]
        block_range: NonZeroU32,
    },
    #[command(name = "sync-chain-mmr")]
    SyncChainMmr,
    #[command(name = "load-state")]
    LoadState {
        /// Number of times to load the state. The first iteration may pay `RocksDB` WAL recovery
        /// and a cold OS page cache; later iterations measure a clean warm restart.
        #[arg(long, value_name = "LOAD_ITERATIONS", default_value = "3")]
        load_iterations: NonZeroUsize,
    },
    /// Read the full vault and one storage map of a public account.
    #[command(name = "account-vault-and-map")]
    AccountVaultAndMap {
        /// Storage slot name to request with all entries.
        #[arg(long, value_name = "SLOT_NAME", default_value = seeding::BENCHMARK_STORAGE_MAP_SLOT_NAME)]
        storage_map_slot: String,
    },
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();

    // Configure tracing with optional OpenTelemetry exporting support.
    miden_node_tracing::setup_tracing(OpenTelemetry::Disabled).unwrap();

    match cli.command {
        Command::SeedStore {
            data_directory,
            num_accounts,
            public_accounts_percentage,
            storage_map_entries,
            vault_entries,
            account_update_blocks,
        } => {
            Box::pin(seed_store(
                data_directory,
                num_accounts.get(),
                public_accounts_percentage,
                storage_map_entries,
                vault_entries.get(),
                account_update_blocks,
            ))
            .await;
        },
        Command::BenchmarkMixed {
            data_directory,
            num_accounts,
            public_accounts_percentage,
            storage_map_entries,
            vault_entries,
            account_update_blocks,
            readers,
        } => {
            Box::pin(seeding::seed_store_with_readers(
                data_directory,
                num_accounts.get(),
                public_accounts_percentage,
                storage_map_entries,
                vault_entries.get(),
                account_update_blocks,
                readers.get(),
            ))
            .await;
        },
        Command::BenchmarkStore {
            endpoint,
            data_directory,
            iterations,
            concurrency,
        } => match endpoint {
            Endpoint::SyncNullifiers { prefixes } => {
                bench_sync_nullifiers(data_directory, iterations, concurrency, prefixes).await;
            },
            Endpoint::SyncNotes => {
                bench_sync_notes(data_directory, iterations, concurrency).await;
            },
            Endpoint::SyncTransactions { accounts, block_range } => {
                bench_sync_transactions(
                    data_directory,
                    iterations,
                    concurrency,
                    accounts,
                    block_range,
                )
                .await;
            },
            Endpoint::SyncChainMmr => {
                bench_sync_chain_mmr(data_directory, iterations, concurrency).await;
            },
            Endpoint::LoadState { load_iterations } => {
                load_state(&data_directory, load_iterations.get()).await;
            },
            Endpoint::AccountVaultAndMap { storage_map_slot } => {
                bench_account_vault_and_map(
                    data_directory,
                    iterations,
                    concurrency,
                    storage_map_slot,
                )
                .await;
            },
        },
    }
}
