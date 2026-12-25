//! Runs benchmarks.
//!
//! Each subcommand's implementation lives in its own module.

use std::num::{NonZeroU32, NonZeroUsize};
use std::time::Duration;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use miden_node_proto::clients::{Builder, RpcClient};
use miden_node_proto::domain::encryption::{
    TransactionInputsSealer,
    TrustedTransactionEncryptionState,
};
use miden_node_proto::generated::miden::node::v1::GetBlockHeaderByNumberRequest;
use miden_node_proto::{DecodeMessageExt, VerifyWith};
use miden_protocol::Word;
use miden_protocol::block::{BlockHeader, BlockNumber};
use miden_protocol::crypto::dsa::ecdsa_k256_keccak::PublicKey as ValidatorPublicKey;
use url::Url;

mod artifacts;
mod code_registry;
mod create_proofs;
mod inclusion;
mod prover;
mod rpc_state;
mod submit;
mod summary;

// SHARED CONSTANTS
// ================================================================================================

pub(crate) const PROOFS_DIR: &str = "./benchmark-proofs";

// COMMANDS
// ================================================================================================

#[derive(Parser)]
#[command(version, about, long_about = None)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    /// Measures code registry updates and startup replay from a populated SQLite database.
    CodeRegistry {
        /// Number of non-empty block code patches to persist.
        #[arg(long, default_value = "256")]
        patches: NonZeroU32,
        /// Number of new procedures in each patch.
        #[arg(long, default_value = "16", value_parser = clap::value_parser!(u32).range(1..=512))]
        procedures_per_patch: u32,
        /// Number of push and drop pairs in each synthetic procedure.
        #[arg(long, default_value = "64")]
        procedure_size: NonZeroU32,
    },
    CreateProofs {
        #[command(flatten)]
        grpc: miden_node_utils::clap::GrpcMessageSizeOptions,
        /// RPC endpoint of the target miden node — used to discover the genesis commitment that the
        /// generated proofs are bound to. Must match the node you intend to submit the proofs
        /// against.
        #[arg(long, default_value = "http://127.0.0.1:57291")]
        rpc_url: Url,
        /// Number of mint + consume transaction pairs to generate. Each pair takes seconds of real
        /// STARK proving, so start small.
        #[arg(long, default_value_t = 10)]
        num_transactions: u64,
        /// If set, proofs are produced by the remote prover at this URL instead of locally.
        /// Dispatch is rate-limited: starts at 1 req/s, bumps by 1 req/s every 3 minutes up to 10
        /// req/s, and freezes at the current step if the prover returns a retryable error
        /// (resource-exhausted, unavailable, or deadline-exceeded). If unset, proving runs locally
        /// with `LocalTransactionProver`.
        #[arg(long)]
        remote_prover_url: Option<String>,
    },
    RunBenchmark {
        #[command(flatten)]
        grpc: miden_node_utils::clap::GrpcMessageSizeOptions,
        /// RPC endpoint of the target miden node.
        #[arg(long, default_value = "http://127.0.0.1:57291")]
        rpc_url: Url,
        /// Maximum number of concurrent consume submissions. Must be at least 1.
        #[arg(long, default_value = "32")]
        concurrency: NonZeroUsize,
        /// Number of independent gRPC connections to spread concurrent submissions across.
        ///
        /// A single tonic channel multiplexes every request over one HTTP/2 socket and pins them to
        /// one backend replica behind a load balancer, so a high `--concurrency` over a single
        /// connection head-of-line blocks and times out. Submissions are round-robined across this
        /// many connections, capping per-connection streams at roughly `concurrency / connections`
        /// and letting a load balancer fan requests out across replicas.
        #[arg(long, default_value_t = 8)]
        connections: usize,
        /// Maximum number of blocks past the submission point to scan before giving up. The scan
        /// exits early as soon as every submitted tx has been seen on-chain, so this is an upper
        /// bound on the wait, not a fixed delay. Bump this when running large batches that may take
        /// many blocks to fully include.
        #[arg(long, default_value_t = 30)]
        wait_blocks: u32,
        /// Exit with an error if no transactions were generated, a submission fails, or a consume
        /// transaction is not included within the block limit.
        #[arg(long)]
        fail_on_error: bool,
        /// `0x`-prefixed hex validator signing public key trusted to attest the transaction
        /// encryption key.
        #[arg(long)]
        validator_signing_public_key: String,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    miden_node_utils::install_tls_provider()?;
    let cli = Cli::parse();
    cli.run().await
}

impl Cli {
    async fn run(self) -> Result<()> {
        match self.command {
            Command::CodeRegistry {
                patches,
                procedures_per_patch,
                procedure_size,
            } => {
                code_registry::run(patches.get(), procedures_per_patch, procedure_size.get())
                    .await?;
            },
            Command::CreateProofs {
                grpc,
                rpc_url,
                num_transactions,
                remote_prover_url,
            } => {
                create_proofs::run(
                    rpc_url,
                    num_transactions,
                    remote_prover_url,
                    grpc.max_decoding_message_size.get(),
                )
                .await;
            },
            Command::RunBenchmark {
                grpc,
                rpc_url,
                concurrency,
                connections,
                wait_blocks,
                fail_on_error,
                validator_signing_public_key,
            } => {
                submit::run(
                    rpc_url,
                    concurrency.get(),
                    connections,
                    wait_blocks,
                    validator_signing_public_key,
                    fail_on_error,
                    grpc.max_decoding_message_size.get(),
                )
                .await?;
            },
        }
        Ok(())
    }
}

// SHARED INFRA
// ================================================================================================

/// Build a single RPC client over its own gRPC connection, optionally carrying the genesis
/// commitment in request metadata.
async fn build_rpc_client(
    rpc_url: &Url,
    timeout: Duration,
    genesis: Option<Word>,
    max_decoding_message_size: usize,
) -> Result<RpcClient> {
    let use_tls = rpc_url.scheme() == "https";

    let tls_stage =
        Builder::new(rpc_url.clone()).max_decoding_message_size(max_decoding_message_size);
    let timeout_stage = if use_tls {
        tls_stage.with_tls().context("Failed to configure TLS for RPC client")?
    } else {
        tls_stage.without_tls()
    };
    let genesis_stage = timeout_stage.with_timeout(timeout).without_metadata_version();
    let otel_stage = match genesis {
        Some(genesis) => genesis_stage.with_metadata_genesis(genesis),
        None => genesis_stage.without_metadata_genesis(),
    };
    otel_stage
        .without_otel_context_injection()
        .connect()
        .await
        .context("Failed to connect to RPC server")
}

/// Discover the genesis commitment of the node at `rpc_url`. This is the value write RPCs such as
/// `SubmitProvenTransaction` expect echoed back in request metadata.
async fn discover_genesis(
    rpc_url: &Url,
    timeout: Duration,
    max_decoding_message_size: usize,
) -> Result<Word> {
    let mut rpc = build_rpc_client(rpc_url, timeout, None, max_decoding_message_size)
        .await
        .context("Failed to create RPC client for genesis discovery")?;

    let response = rpc
        .get_block_header_by_number(get_genesis_header_request())
        .await
        .context("Failed to get genesis block header from RPC")?
        .into_inner();

    let genesis_block_header = response
        .block_header
        .ok_or_else(|| anyhow::anyhow!("No block header in response"))?;

    let genesis_header: BlockHeader = genesis_block_header
        // SAFETY: Genesis has no parent. This benchmark trusts the configured RPC for genesis.
        .decode_and_build_unchecked()
        .context("Failed to build block header")?;

    Ok(genesis_header.commitment())
}

/// Create an RPC client configured with the correct genesis metadata in the `Accept` header so that
/// write RPCs such as `SubmitProvenTransaction` are accepted by the node.
pub(crate) async fn create_genesis_aware_rpc_client(
    rpc_url: &Url,
    timeout: Duration,
    max_decoding_message_size: usize,
) -> Result<RpcClient> {
    let genesis = discover_genesis(rpc_url, timeout, max_decoding_message_size).await?;
    build_rpc_client(rpc_url, timeout, Some(genesis), max_decoding_message_size).await
}

/// Create a pool of `size` genesis-aware RPC clients, each on its own gRPC connection.
///
/// Genesis is discovered once and reused. Because every client owns a distinct channel, concurrent
/// submissions spread across this pool ride separate HTTP/2 sockets (and, behind a load balancer,
/// separate backend replicas) instead of multiplexing over a single connection.
///
/// The discovered genesis commitment is returned alongside the pool because submissions need it to
/// seal their transaction inputs.
pub(crate) async fn create_genesis_aware_rpc_client_pool(
    rpc_url: &Url,
    timeout: Duration,
    size: usize,
    trusted_validator_signing_key: ValidatorPublicKey,
    max_decoding_message_size: usize,
) -> Result<(Vec<RpcClient>, TransactionInputsSealer)> {
    let size = size.max(1);
    let genesis = discover_genesis(rpc_url, timeout, max_decoding_message_size).await?;
    let mut pool = Vec::with_capacity(size);
    for _ in 0..size {
        pool.push(
            build_rpc_client(rpc_url, timeout, Some(genesis), max_decoding_message_size).await?,
        );
    }
    let key = pool[0]
        .clone()
        .get_transaction_encryption_key(
            miden_node_proto::generated::miden::node::v1::GetTransactionEncryptionKeyRequest {},
        )
        .await
        .context("Failed to fetch the transaction encryption key")?
        .into_inner()
        .key
        .ok_or_else(|| tonic::Status::internal("missing transaction encryption key"))?;
    let trusted_keys = [trusted_validator_signing_key];
    let verified = key
        .verify_with(TrustedTransactionEncryptionState::new(genesis, &trusted_keys))
        .context("Untrusted transaction encryption key")?;

    Ok((pool, TransactionInputsSealer::new(verified)))
}

pub(crate) fn get_genesis_header_request() -> GetBlockHeaderByNumberRequest {
    GetBlockHeaderByNumberRequest {
        block_num: Some(BlockNumber::GENESIS.as_u32()),
        include_mmr_proof: None,
        include_protocol_config: None,
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser;
    use clap::error::ErrorKind;

    use super::{Cli, Command};

    fn parse_concurrency(args: &[&str]) -> Result<usize, clap::Error> {
        let cli = Cli::try_parse_from(
            ["miden-benchmark", "run-benchmark", "--validator-signing-public-key", "0x00"]
                .into_iter()
                .chain(args.iter().copied()),
        )?;
        let Command::RunBenchmark { concurrency, .. } = cli.command else {
            panic!("expected run-benchmark command");
        };
        Ok(concurrency.get())
    }

    #[test]
    fn run_benchmark_rejects_zero_concurrency() {
        let err = parse_concurrency(&["--concurrency", "0"]).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ValueValidation);
    }

    #[test]
    fn run_benchmark_accepts_concurrency_of_one() {
        assert_eq!(parse_concurrency(&["--concurrency", "1"]).unwrap(), 1);
    }

    #[test]
    fn run_benchmark_defaults_to_32_concurrent_submissions() {
        assert_eq!(parse_concurrency(&[]).unwrap(), 32);
    }
}
