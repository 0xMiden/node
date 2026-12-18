use std::num::NonZeroUsize;
use std::time::Duration;

use miden_node_block_producer::{
    DEFAULT_BATCH_INTERVAL,
    DEFAULT_BATCH_WORKERS,
    DEFAULT_BLOCK_INTERVAL,
    DEFAULT_FEE_PROVER_TIMEOUT,
    DEFAULT_MAX_BATCHES_PER_BLOCK,
    DEFAULT_MAX_CONCURRENT_PROOFS,
    DEFAULT_MAX_TXS_PER_BATCH,
    DEFAULT_SIGNATURE_COLLECTION_WINDOW,
};
use miden_node_utils::clap::HumanDuration;
use miden_protocol::account::AccountId;
use url::Url;

// BLOCK PRODUCTION
// ================================================================================================

#[derive(clap::Args, Clone, Debug)]
pub struct BlockProducerOptions {
    #[command(flatten)]
    pub builder: BuilderOptions,

    #[command(flatten)]
    pub batch: BatchOptions,

    #[command(flatten)]
    pub block: BlockOptions,

    #[command(flatten)]
    pub block_prover: BlockProverOptions,

    #[command(flatten)]
    pub batch_prover: BatchProverOptions,

    #[command(flatten)]
    pub fee_prover: FeeProverOptions,

    #[command(flatten)]
    pub mempool: MempoolOptions,
}

impl BlockProducerOptions {
    pub fn validate(&self) -> anyhow::Result<()> {
        if Duration::from(self.block.interval).is_zero() {
            anyhow::bail!("block.interval must be greater than zero");
        }

        if Duration::from(self.fee_prover.timeout).is_zero() {
            anyhow::bail!("fee-prover.timeout must be greater than zero");
        }

        if self.block.max_batches.get() > miden_protocol::MAX_BATCHES_PER_BLOCK {
            anyhow::bail!(
                "block.max-batches cannot exceed protocol limit of {}",
                miden_protocol::MAX_BATCHES_PER_BLOCK
            );
        }

        if self.batch.max_txs.get() > miden_protocol::MAX_ACCOUNTS_PER_BATCH {
            anyhow::bail!(
                "batch.max-txs cannot exceed protocol limit of {}",
                miden_protocol::MAX_ACCOUNTS_PER_BATCH
            );
        }

        if self.batch.max_txs.get() < 2 {
            anyhow::bail!("batch.max-txs must be at least 2 to include the batch fee transaction");
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroUsize;
    use std::time::Duration;

    use super::{
        BatchOptions,
        BatchProverOptions,
        BlockOptions,
        BlockProducerOptions,
        BlockProverOptions,
        BuilderOptions,
        FeeProverOptions,
        MempoolOptions,
    };
    use crate::commands::block_producer::{
        DEFAULT_BATCH_INTERVAL,
        DEFAULT_BLOCK_INTERVAL,
        DEFAULT_MAX_TXS_PER_BATCH,
    };

    fn options(max_batches: usize, max_txs: usize) -> BlockProducerOptions {
        BlockProducerOptions {
            builder: BuilderOptions {
                wallet_account_id: miden_protocol::account::AccountId::from_hex(
                    "0xcc0000000000dd010000ee000000ff",
                )
                .unwrap(),
            },
            batch: BatchOptions {
                interval: DEFAULT_BATCH_INTERVAL.into(),
                max_txs: NonZeroUsize::new(max_txs).unwrap(),
                workers: miden_node_block_producer::DEFAULT_BATCH_WORKERS,
            },
            block: BlockOptions {
                interval: DEFAULT_BLOCK_INTERVAL.into(),
                signature_collection_window:
                    miden_node_block_producer::DEFAULT_SIGNATURE_COLLECTION_WINDOW.into(),
                max_batches: NonZeroUsize::new(max_batches).unwrap(),
                max_concurrent_proofs: miden_node_block_producer::DEFAULT_MAX_CONCURRENT_PROOFS,
            },
            block_prover: BlockProverOptions { url: None },
            batch_prover: BatchProverOptions { url: None },
            fee_prover: FeeProverOptions {
                url: None,
                timeout: miden_node_block_producer::DEFAULT_FEE_PROVER_TIMEOUT.into(),
            },
            mempool: MempoolOptions {
                tx_capacity: miden_node_block_producer::DEFAULT_MEMPOOL_TX_CAPACITY,
            },
        }
    }

    #[test]
    fn rejects_zero_block_interval() {
        let mut options =
            options(miden_protocol::MAX_BATCHES_PER_BLOCK, DEFAULT_MAX_TXS_PER_BATCH.get());
        options.block.interval = Duration::ZERO.into();

        let err = options
            .validate()
            .expect_err("a zero block interval would panic in tokio::time::interval");

        assert!(err.to_string().contains("block.interval"));
    }

    #[test]
    fn rejects_zero_fee_prover_timeout() {
        let mut options =
            options(miden_protocol::MAX_BATCHES_PER_BLOCK, DEFAULT_MAX_TXS_PER_BATCH.get());
        options.fee_prover.timeout = Duration::ZERO.into();

        let err = options.validate().expect_err("a zero deadline can never be met");

        assert!(err.to_string().contains("fee-prover.timeout"));
    }

    #[test]
    fn rejects_too_large_max_batches_per_block() {
        let too_large = miden_protocol::MAX_BATCHES_PER_BLOCK + 1;
        let err = options(too_large, DEFAULT_MAX_TXS_PER_BATCH.get())
            .validate()
            .expect_err("protocol limit should be enforced");

        assert!(err.to_string().contains("block.max-batches"));
    }

    #[test]
    fn rejects_too_large_max_txs_per_batch() {
        let too_large = miden_protocol::MAX_ACCOUNTS_PER_BATCH + 1;
        let err = options(miden_protocol::MAX_BATCHES_PER_BLOCK, too_large)
            .validate()
            .expect_err("protocol limit should be enforced");

        assert!(err.to_string().contains("batch.max-txs"));
    }

    #[test]
    fn rejects_max_txs_without_room_for_a_user_transaction() {
        let err = options(miden_protocol::MAX_BATCHES_PER_BLOCK, 1)
            .validate()
            .expect_err("the batch must include a user transaction");

        assert!(err.to_string().contains("batch.max-txs"));
    }
}

#[derive(clap::Args, Clone, Debug)]
pub struct BuilderOptions {
    /// Wallet account ID that receives the batch builder's fees.
    #[arg(
        long = "batch.builder.wallet-account-id",
        env = "MIDEN_NODE_BATCH_BUILDER_WALLET_ACCOUNT_ID",
        value_name = "ACCOUNT_ID",
        value_parser = AccountId::from_hex,
        help_heading = super::section::BLOCK_PRODUCTION_HELP_HEADING
    )]
    pub wallet_account_id: AccountId,
}

#[derive(clap::Args, Clone, Debug)]
pub struct BatchOptions {
    /// Maximum delay before pending transactions are selected for a partial batch.
    #[arg(
        id = "batch.interval",
        long = "batch.interval",
        env = "MIDEN_NODE_BATCH_INTERVAL",
        default_value_t = DEFAULT_BATCH_INTERVAL.into(),
        value_name = "DURATION",
        help_heading = super::section::BLOCK_PRODUCTION_HELP_HEADING
    )]
    pub interval: HumanDuration,

    /// Maximum number of transactions per batch.
    #[arg(
        id = "batch.max-txs",
        long = "batch.max-txs",
        env = "MIDEN_NODE_BATCH_MAX_TXS",
        value_name = "NUM",
        default_value_t = DEFAULT_MAX_TXS_PER_BATCH,
        help_heading = super::section::BLOCK_PRODUCTION_HELP_HEADING
    )]
    pub max_txs: NonZeroUsize,

    /// Number of concurrent batch-builder workers.
    ///
    /// Each worker can prove one batch at a time, so this caps how many batch
    /// proofs the block-producer keeps in flight.
    #[arg(
        id = "batch.workers",
        long = "batch.workers",
        env = "MIDEN_NODE_BATCH_WORKERS",
        value_name = "NUM",
        default_value_t = DEFAULT_BATCH_WORKERS,
        help_heading = super::section::BLOCK_PRODUCTION_HELP_HEADING
    )]
    pub workers: NonZeroUsize,
}

#[derive(clap::Args, Clone, Debug)]
pub struct BlockOptions {
    /// Interval at which to produce blocks.
    #[arg(
        id = "block.interval",
        long = "block.interval",
        env = "MIDEN_NODE_BLOCK_INTERVAL",
        default_value_t = DEFAULT_BLOCK_INTERVAL.into(),
        value_name = "DURATION",
        help_heading = super::section::BLOCK_PRODUCTION_HELP_HEADING
    )]
    pub interval: HumanDuration,

    /// Time from the start of signing to collect extra signatures. If quorum is still missing, the
    /// sequencer keeps waiting up to the validator timeout.
    #[arg(
        long = "block.signature-collection-window",
        env = "MIDEN_NODE_BLOCK_SIGNATURE_COLLECTION_WINDOW",
        default_value_t = HumanDuration::from(DEFAULT_SIGNATURE_COLLECTION_WINDOW),
        value_name = "DURATION",
        help_heading = super::section::BLOCK_PRODUCTION_HELP_HEADING
    )]
    pub signature_collection_window: HumanDuration,

    /// Maximum number of batches per block.
    #[arg(
        id = "block.max-batches",
        long = "block.max-batches",
        env = "MIDEN_NODE_BLOCK_MAX_BATCHES",
        value_name = "NUM",
        default_value_t = DEFAULT_MAX_BATCHES_PER_BLOCK,
        help_heading = super::section::BLOCK_PRODUCTION_HELP_HEADING
    )]
    pub max_batches: NonZeroUsize,

    /// Maximum number of concurrent block proofs to be scheduled.
    #[arg(
        id = "block.max-concurrent-proofs",
        long = "block.max-concurrent-proofs",
        env = "MIDEN_NODE_BLOCK_MAX_CONCURRENT_PROOFS",
        default_value_t = DEFAULT_MAX_CONCURRENT_PROOFS,
        value_name = "NUM",
        help_heading = super::section::BLOCK_PRODUCTION_HELP_HEADING
    )]
    pub max_concurrent_proofs: NonZeroUsize,
}

#[derive(clap::Args, Clone, Debug)]
pub struct BlockProverOptions {
    /// The remote block prover gRPC URL. If not provided, a local block prover will be used.
    #[arg(
        id = "block-prover.url",
        long = "block-prover.url",
        env = "MIDEN_NODE_BLOCK_PROVER_URL",
        value_name = "URL",
        help_heading = super::section::BLOCK_PRODUCTION_HELP_HEADING
    )]
    pub url: Option<Url>,
}

#[derive(clap::Args, Clone, Debug)]
pub struct BatchProverOptions {
    /// The remote batch prover gRPC URL. If not provided, batches are proved locally.
    #[arg(
        id = "batch-prover.url",
        long = "batch-prover.url",
        env = "MIDEN_NODE_BATCH_PROVER_URL",
        value_name = "URL",
        help_heading = super::section::BLOCK_PRODUCTION_HELP_HEADING
    )]
    pub url: Option<Url>,
}

#[derive(clap::Args, Clone, Debug)]
pub struct FeeProverOptions {
    /// The remote transaction prover gRPC URL for fee collection transactions. If not provided,
    /// they are proved locally.
    #[arg(
        id = "fee-prover.url",
        long = "fee-prover.url",
        env = "MIDEN_NODE_FEE_PROVER_URL",
        value_name = "URL",
        help_heading = super::section::BLOCK_PRODUCTION_HELP_HEADING
    )]
    pub url: Option<Url>,

    /// Timeout for one remote fee collection proof.
    ///
    /// The transaction is proved locally when the remote prover fails or exceeds this timeout.
    #[arg(
        id = "fee-prover.timeout",
        long = "fee-prover.timeout",
        env = "MIDEN_NODE_FEE_PROVER_TIMEOUT",
        default_value_t = DEFAULT_FEE_PROVER_TIMEOUT.into(),
        value_name = "DURATION",
        help_heading = super::section::BLOCK_PRODUCTION_HELP_HEADING
    )]
    pub timeout: HumanDuration,
}

#[derive(clap::Args, Clone, Debug)]
pub struct MempoolOptions {
    /// Maximum number of uncommitted transactions allowed in the mempool.
    #[arg(
        id = "mempool.tx-capacity",
        long = "mempool.tx-capacity",
        default_value_t = miden_node_block_producer::DEFAULT_MEMPOOL_TX_CAPACITY,
        env = "MIDEN_NODE_MEMPOOL_TX_CAPACITY",
        value_name = "NUM",
        help_heading = super::section::BLOCK_PRODUCTION_HELP_HEADING
    )]
    pub tx_capacity: NonZeroUsize,
}
