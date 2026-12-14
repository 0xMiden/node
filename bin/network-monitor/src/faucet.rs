//! Faucet testing functionality.
//!
//! This module contains the logic for periodically testing faucet functionality
//! by requesting proof-of-work challenges, solving them, and submitting token requests.

use std::time::{Duration, Instant};

use anyhow::Context;
use hex;
use miden_node_tracing::spawn::spawn_blocking_in_current_span;
use miden_node_tracing::{Span, debug, info, instrument, trace, warn};
use miden_node_utils::http::Client;
use miden_protocol::note::NoteId;
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use url::Url;

use crate::deploy::wallet::create_wallet_account;
use crate::funding::FaucetClient;
use crate::http_client::{decode_json, read_body};
use crate::service::{Service, check_span, endpoint};
use crate::status::{ServiceDetails, ServiceStatus};

// CONSTANTS
// ================================================================================================

/// Maximum number of attempts to solve a `PoW` challenge.
const MAX_CHALLENGE_ATTEMPTS: u64 = 100_000_000;

// FAUCET TEST TYPES
// ================================================================================================

/// Details of a faucet test.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FaucetTestDetails {
    pub url: String,
    pub test_duration_ms: u64,
    pub success_count: u64,
    pub failure_count: u64,
    pub last_note_id: Option<String>,
    pub faucet_metadata: Option<GetMetadataResponse>,
}

/// Response from the faucet's `/pow` endpoint.
///
/// Only the fields the monitor uses are declared. Other fields, including ones added by newer
/// faucet releases, are ignored.
#[derive(Debug, Deserialize)]
struct PowChallengeResponse {
    challenge: String,
    target: u64,
}

/// Response from the faucet's `/get_tokens` endpoint.
#[derive(Debug, Deserialize)]
pub(crate) struct GetTokensResponse {
    /// The ID of the note that holds the minted tokens.
    #[serde(deserialize_with = "deserialize_note_id")]
    pub(crate) note_id: NoteId,
}

/// Parses a hex-encoded note ID, so that a malformed ID fails the faucet check.
fn deserialize_note_id<'de, D: Deserializer<'de>>(deserializer: D) -> Result<NoteId, D::Error> {
    let hex = String::deserialize(deserializer)?;
    NoteId::try_from_hex(&hex).map_err(serde::de::Error::custom)
}

/// Response from the faucet's `/get_metadata` endpoint.
///
/// Mirrors the faucet's `GetMetadataResponse`. Unknown fields are ignored so that a faucet release
/// adding a field does not break the faucet check.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GetMetadataResponse {
    pub version: String,
    pub id: String,
    pub decimals: u8,
    pub explorer_url: Option<String>,
    pub pow_load_difficulty: u64,
    pub base_amount: u64,
    /// The token amounts, in base units, that the faucet offers.
    #[serde(default)]
    pub token_amounts: Vec<u64>,
    /// The remaining balance of the funding account in base units. It is `None` when the funding
    /// service did not answer.
    pub balance: Option<u64>,
}

// FAUCET TEST TASK
// ================================================================================================

pub struct FaucetService {
    faucet: FaucetClient,
    interval: Duration,
    /// A valid public account ID used as the recipient for faucet token requests. Generated once at
    /// construction from a throwaway wallet account; the minted tokens are never spent.
    account_id: String,
    /// Amount of tokens, in base units, requested by each check.
    mint_amount: u64,
    success_count: u64,
    failure_count: u64,
    last_note_id: Option<String>,
    faucet_metadata: Option<GetMetadataResponse>,
}

impl FaucetService {
    pub fn new(url: Url, interval: Duration, request_timeout: Duration, mint_amount: u64) -> Self {
        let (wallet_account, _secret_key) =
            create_wallet_account().expect("failed to create faucet recipient account");
        Self {
            faucet: FaucetClient::new(url, request_timeout),
            interval,
            account_id: wallet_account.id().to_string(),
            mint_amount,
            success_count: 0,
            failure_count: 0,
            last_note_id: None,
            faucet_metadata: None,
        }
    }
}

impl Service for FaucetService {
    fn name(&self) -> &'static str {
        "Faucet"
    }

    fn interval(&self) -> Duration {
        self.interval
    }

    fn initial_status(&self) -> ServiceStatus {
        ServiceStatus::unknown(
            self.name(),
            ServiceDetails::FaucetTest(FaucetTestDetails {
                url: self.faucet.url().to_string(),
                test_duration_ms: 0,
                success_count: 0,
                failure_count: 0,
                last_note_id: None,
                faucet_metadata: None,
            }),
        )
    }

    fn check_span(&self) -> Span {
        check_span!(self.name(), endpoint(self.faucet.url()))
    }

    async fn check(&mut self) -> ServiceStatus {
        let start_time = std::time::Instant::now();

        // Fetch metadata independently of the mint test so that token info (account id, version, …)
        // is shown on the card even when minting is failing. We only overwrite the stored metadata
        // on a successful fetch, so a transient metadata errors doesn't wipe the last-known values
        // from the card.
        match self.faucet.metadata().await {
            Ok(metadata) => self.faucet_metadata = Some(metadata),
            Err(e) => warn!(&e, "Failed to fetch faucet metadata"),
        }

        let mint_result = self.faucet.request_tokens(&self.account_id, self.mint_amount).await;
        let last_error = match mint_result {
            Ok(minted_tokens) => {
                self.success_count += 1;
                self.last_note_id = Some(minted_tokens.note_id.to_hex());
                info!("Faucet test successful", note.id = minted_tokens.note_id);
                None
            },
            Err(e) => {
                self.failure_count += 1;
                warn!(&e, "Faucet test failed");
                Some(format!("{e:#}"))
            },
        };

        let details = ServiceDetails::FaucetTest(FaucetTestDetails {
            url: self.faucet.url().to_string(),
            test_duration_ms: start_time.elapsed().as_millis() as u64,
            success_count: self.success_count,
            failure_count: self.failure_count,
            last_note_id: self.last_note_id.clone(),
            faucet_metadata: self.faucet_metadata.clone(),
        });

        match last_error {
            Some(err) => ServiceStatus::unhealthy(self.name(), err, details),
            None => ServiceStatus::healthy(self.name(), details),
        }
    }
}

/// Fetches the faucet's metadata from the `/get_metadata` endpoint.
#[instrument(
    parent = None,
    name = "fetch_faucet_metadata",
    level = "info",
    err,
)]
pub(crate) async fn fetch_faucet_metadata(
    client: &Client,
    faucet_url: &Url,
) -> anyhow::Result<GetMetadataResponse> {
    let metadata_url = faucet_url.join("/get_metadata")?;

    let response_text = read_body(client.get(metadata_url))
        .await
        .context("/get_metadata request failed")?;

    decode_json(&response_text).context("unexpected response from /get_metadata")
}

/// Requests `amount` base units from the faucet for `account_id`, solving the required
/// proof-of-work challenge (`/pow`, solve, `/get_tokens`). The tokens arrive as a public P2ID note
/// whose ID is returned. Used by the faucet health check and by [`crate::funding`].
#[instrument(
    parent = None,
    name = "request_tokens",
    level = "info",
    err,
)]
pub(crate) async fn request_tokens(
    client: &Client,
    faucet_url: &Url,
    account_id: &str,
    amount: u64,
    solve_timeout: Duration,
) -> anyhow::Result<GetTokensResponse> {
    debug!(
        "Using recipient account ID",
        account.id = account_id,
        account.id.length = account_id.len()
    );

    // Step 1: Request PoW challenge
    let mut pow_url = faucet_url.join("/pow")?;
    pow_url
        .query_pairs_mut()
        .append_pair("account_id", account_id)
        .append_pair("amount", &amount.to_string());

    let response_text = read_body(client.get(pow_url)).await.context("/pow request failed")?;
    debug!("Faucet PoW response received");

    let challenge_response: PowChallengeResponse =
        decode_json(&response_text).context("unexpected response from /pow")?;

    debug!("Received PoW challenge", pow.target = challenge_response.target);

    // Step 2: Solve the PoW challenge off the async runtime; hashing is CPU-bound and would
    // otherwise stall every other checker task scheduled on this worker thread.
    let challenge = challenge_response.challenge.clone();
    let target = challenge_response.target;
    let nonce = spawn_blocking_in_current_span(move || {
        solve_pow_challenge(&challenge, target, solve_timeout)
    })
    .await
    .context("PoW solver task panicked")?
    .context("Failed to solve PoW challenge")?;

    debug!("Solved PoW challenge", pow.nonce = nonce);

    // Step 3: Request tokens with the solution
    let mut tokens_url = faucet_url.join("/get_tokens")?;
    tokens_url
        .query_pairs_mut()
        .append_pair("account_id", account_id)
        .append_pair("asset_amount", &amount.to_string())
        .append_pair("challenge", &challenge_response.challenge)
        .append_pair("nonce", &nonce.to_string());

    let response_text =
        read_body(client.get(tokens_url)).await.context("/get_tokens request failed")?;
    debug!("Faucet token response received");

    let tokens_response: GetTokensResponse =
        decode_json(&response_text).context("unexpected response from /get_tokens")?;

    Ok(tokens_response)
}

/// Solves a proof-of-work challenge using SHA-256 hashing.
///
/// This is CPU-bound and must run on a blocking thread (see the `spawn_blocking` call site).
///
/// # Arguments
///
/// * `challenge` - The challenge string in hexadecimal format.
/// * `target` - The target value. A solution is valid if H(challenge, nonce) < target.
/// * `timeout` - Wall-clock cap; checked every 100k attempts so a pathological difficulty cannot
///   pin the blocking thread indefinitely.
///
/// # Returns
///
/// The nonce that solves the challenge, or an error if no solution is found within the attempt
/// and time bounds.
#[instrument(
    parent = None,
    name = "solve_pow_challenge",
    level = "info",
    err,
)]
fn solve_pow_challenge(challenge: &str, target: u64, timeout: Duration) -> anyhow::Result<u64> {
    let challenge_bytes =
        hex::decode(challenge).map_err(|_| anyhow::anyhow!("invalid hex in faucet challenge"))?;
    let started = Instant::now();

    // Try up to 100 million nonces.
    for nonce in 0..MAX_CHALLENGE_ATTEMPTS {
        let mut hasher = Sha256::new();
        hasher.update(&challenge_bytes);
        hasher.update(nonce.to_be_bytes());
        let hash_result = hasher.finalize();

        // Convert first 8 bytes of hash to u64 for comparison with target
        let hash_as_u64 = u64::from_be_bytes(hash_result[..8].try_into().unwrap());

        if hash_as_u64 < target {
            trace!(
                "PoW solution found",
                pow.nonce = nonce,
                pow.hash = hash_as_u64,
                pow.target = target,
                pow.target.leading_zero_bits = target.leading_zeros()
            );
            return Ok(nonce);
        }

        // Check the deadline and log progress every 100k attempts
        if nonce % 100_000 == 0 && nonce > 0 {
            let elapsed = started.elapsed();
            if elapsed >= timeout {
                anyhow::bail!(
                    "Failed to solve PoW challenge within {timeout:?} ({nonce} attempts, target \
                     {target})"
                );
            }
            trace!(
                "PoW solve progress",
                pow.nonce = nonce,
                pow.hash = hash_as_u64,
                pow.target = target,
                pow.target.leading_zero_bits = target.leading_zeros()
            );
        }
    }

    anyhow::bail!("Failed to solve PoW challenge within 100M attempts")
}

#[cfg(test)]
mod tests {
    use axum::Router;
    use axum::http::StatusCode;
    use axum::routing::get;

    use super::*;

    #[rstest::rstest]
    #[case::http(StatusCode::FORBIDDEN, "/pow request failed", "HTTP 403")]
    #[case::invalid_json(StatusCode::OK, "unexpected response from /pow", "invalid JSON response")]
    #[tokio::test]
    async fn faucet_errors_omit_provider_text(
        #[case] status: StatusCode,
        #[case] endpoint: &str,
        #[case] diagnostic: &str,
    ) {
        let app =
            Router::new().route(
                "/pow",
                get(move || async move {
                    (status, r#"{"challenge":"aa","target":"secret-provider-key"}"#)
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let err = request_tokens(&Client::new(), &url, "account", 1, Duration::from_secs(1))
            .await
            .unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains(endpoint));
        assert!(msg.contains(diagnostic));
        assert!(!msg.contains("secret-provider-key"));
    }
}
