use std::time::Duration;

use miden_node_block_producer::{
    DEFAULT_VALIDATOR_BLOCK_REQUEST_TIMEOUT,
    DEFAULT_VALIDATOR_TIMEOUT,
    DEFAULT_VALIDATOR_TRANSACTION_REQUEST_TIMEOUT,
    ValidatorTimeouts,
};
use miden_node_utils::clap::duration_to_human_readable_string;

// VALIDATOR TIMEOUTS
// ================================================================================================

/// Deadlines for submitting transactions to validators.
#[derive(clap::Args, Clone, Copy, Debug)]
pub struct ValidatorSubmissionTimeoutOptions {
    /// Total timeout for a validator operation, including retries.
    ///
    /// Each request to a validator is limited by its request timeout. Transient failures and
    /// expired requests are retried until this timeout expires.
    #[arg(
        id = "validator.timeout",
        long = "validator.timeout",
        env = "MIDEN_NODE_VALIDATOR_TIMEOUT",
        default_value = duration_to_human_readable_string(DEFAULT_VALIDATOR_TIMEOUT),
        value_parser = humantime::parse_duration,
        value_name = "DURATION"
    )]
    pub timeout: Duration,

    /// Timeout for one transaction submission to a validator.
    ///
    /// The validator verifies the proof and re-executes the transaction before responding, so this
    /// must cover the largest transactions the network accepts. Cannot exceed `validator.timeout`.
    #[arg(
        id = "validator.transaction-request-timeout",
        long = "validator.transaction-request-timeout",
        env = "MIDEN_NODE_VALIDATOR_TRANSACTION_REQUEST_TIMEOUT",
        default_value = duration_to_human_readable_string(DEFAULT_VALIDATOR_TRANSACTION_REQUEST_TIMEOUT),
        value_parser = humantime::parse_duration,
        value_name = "DURATION"
    )]
    pub transaction_request_timeout: Duration,
}

impl ValidatorSubmissionTimeoutOptions {
    /// Checks that every deadline is positive and that no request outlives the total timeout.
    pub fn validate(&self) -> anyhow::Result<()> {
        if self.timeout.is_zero() {
            anyhow::bail!("validator.timeout must be greater than zero");
        }
        check_request_timeout(
            "validator.transaction-request-timeout",
            self.transaction_request_timeout,
            self.timeout,
        )
    }
}

/// Deadlines for submitting transactions to validators and collecting block signatures.
#[derive(clap::Args, Clone, Copy, Debug)]
pub struct ValidatorTimeoutOptions {
    #[command(flatten)]
    pub submission: ValidatorSubmissionTimeoutOptions,

    /// Timeout for one block-signing request to a validator.
    ///
    /// A short timeout lets the sequencer replace a hung validator connection and retry within
    /// `validator.timeout`. Cannot exceed `validator.timeout`.
    #[arg(
        id = "validator.block-request-timeout",
        long = "validator.block-request-timeout",
        env = "MIDEN_NODE_VALIDATOR_BLOCK_REQUEST_TIMEOUT",
        default_value = duration_to_human_readable_string(DEFAULT_VALIDATOR_BLOCK_REQUEST_TIMEOUT),
        value_parser = humantime::parse_duration,
        value_name = "DURATION"
    )]
    pub block_request_timeout: Duration,
}

impl ValidatorTimeoutOptions {
    /// Checks that every deadline is positive and that no request outlives the total timeout.
    pub fn validate(&self) -> anyhow::Result<()> {
        self.submission.validate()?;
        check_request_timeout(
            "validator.block-request-timeout",
            self.block_request_timeout,
            self.submission.timeout,
        )
    }

    /// Returns the configured deadline for every validator operation.
    ///
    /// The values are not checked here, so startup must run [`Self::validate`] first.
    pub fn timeouts(&self) -> ValidatorTimeouts {
        ValidatorTimeouts {
            total: self.submission.timeout,
            block_request: self.block_request_timeout,
            transaction_request: self.submission.transaction_request_timeout,
        }
    }
}

/// Requires a request timeout to be positive and no longer than the total operation timeout.
///
/// A longer request timeout would be silently cut short by the total timeout.
fn check_request_timeout(name: &str, request: Duration, total: Duration) -> anyhow::Result<()> {
    if request.is_zero() {
        anyhow::bail!("{name} must be greater than zero");
    }
    if request > total {
        anyhow::bail!(
            "{name} ({}) cannot exceed validator.timeout ({})",
            humantime::format_duration(request),
            humantime::format_duration(total),
        );
    }
    Ok(())
}
