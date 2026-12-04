//! Limits for RPC and store parameters and payload sizes.
//!
//! # Rationale
//! - Parameter limits are kept across all multi-value RPC parameters. This caps worst-case SQL `IN`
//!   clauses and keeps responses comfortably under the 4 MiB payload budget enforced in the store.
//! - Limits are enforced both at the RPC boundary and inside the store to prevent bypasses and to
//!   avoid expensive queries even if validation is skipped earlier in the stack.
//! - `MAX_PAGINATED_PAYLOAD_BYTES` is set to 4 MiB (e.g. 1000 nullifier rows at ~36 B each, 1000
//!   transactions summaries streamed in chunks).
//!
//! Add new limits here so callers share the same values and rationale.

/// Basic request limit.
pub const GENERAL_REQUEST_LIMIT: usize = 1000;

#[expect(missing_docs)]
#[derive(Debug, thiserror::Error)]
#[error("parameter {which} exceeded limit {limit}: {size}")]
pub struct QueryLimitError {
    which: &'static str,
    size: usize,
    limit: usize,
}

/// Checks limits against the desired query parameters, per query parameter and bails if they exceed
/// a defined value.
pub trait QueryParamLimiter {
    /// Name of the parameter to mention in the error.
    const PARAM_NAME: &'static str;
    /// Limit that causes a bail if exceeded.
    const LIMIT: usize;
    /// Do the actual check.
    fn check(size: usize) -> Result<(), QueryLimitError> {
        if size > Self::LIMIT {
            Err(QueryLimitError {
                which: Self::PARAM_NAME,
                size,
                limit: Self::LIMIT,
            })?;
        }
        Ok(())
    }
}

/// Maximum payload size (in bytes) for paginated responses returned by the store.
pub const MAX_RESPONSE_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;

/// Used for the following RPC endpoints:
/// * `sync_transactions`
///
/// Capped at 1000 account IDs to keep SQL `IN` clauses bounded and response payloads under the
/// 4 MB budget.
pub struct QueryParamAccountIdLimit;
impl QueryParamLimiter for QueryParamAccountIdLimit {
    const PARAM_NAME: &str = "account_id";
    const LIMIT: usize = GENERAL_REQUEST_LIMIT;
}

/// Bounds the accounts in one `GetAccountInfos` request.
///
/// Each result can carry a full storage header. With 255 slots and 255-byte slot names, one
/// header encodes to about 76 KiB, so this limit keeps a response of worst-case accounts within
/// the 4 MiB message budget.
pub struct QueryParamAccountInfoLimit;
impl QueryParamLimiter for QueryParamAccountInfoLimit {
    const PARAM_NAME: &str = "account_id";
    const LIMIT: usize = 50;
}

/// Used for the following RPC endpoints:
/// * `sync_nullifiers`
///
/// Capped at 1000 prefixes to keep queries and responses comfortably within the 4 MB payload
/// budget and to avoid unbounded prefix scans.
pub struct QueryParamNullifierPrefixLimit;
impl QueryParamLimiter for QueryParamNullifierPrefixLimit {
    const PARAM_NAME: &str = "nullifier_prefix";
    const LIMIT: usize = GENERAL_REQUEST_LIMIT;
}

/// Used for the following RPC endpoints
/// * `sync_notes`
///
/// Capped at 1000 tags so note sync responses remain within the 4 MB payload budget.
pub struct QueryParamNoteTagLimit;
impl QueryParamLimiter for QueryParamNoteTagLimit {
    const PARAM_NAME: &str = "note_tag";
    const LIMIT: usize = GENERAL_REQUEST_LIMIT;
}

/// Used for the following RPC endpoints
/// `select_notes_by_id`
///
/// The limit is set to 100 notes to keep responses within the 4 MiB payload cap because individual
/// notes are bounded to roughly 32 KiB.
pub struct QueryParamNoteIdLimit;
impl QueryParamLimiter for QueryParamNoteIdLimit {
    const PARAM_NAME: &str = "note_id";
    const LIMIT: usize = 100;
}

/// Bounds the number of procedure inclusion or exclusion proofs per `GetCodeWitnesses` request.
pub struct QueryParamProcedureRootLimit;
impl QueryParamLimiter for QueryParamProcedureRootLimit {
    const PARAM_NAME: &str = "procedure_root";
    const LIMIT: usize = 512;
}

/// Used for internal queries retrieving note inclusion proofs by commitment.
///
/// Capped at 1000 commitments to keep internal proof lookups bounded and responses under the 4 MB
/// payload cap.
pub struct QueryParamNoteCommitmentLimit;
impl QueryParamLimiter for QueryParamNoteCommitmentLimit {
    const PARAM_NAME: &str = "note_commitment";
    const LIMIT: usize = GENERAL_REQUEST_LIMIT;
}

/// Only used internally, not exposed via public RPC.
///
/// Capped at 1000 block headers to bound internal batch operations and keep payloads below the
/// 4 MB limit.
pub struct QueryParamBlockLimit;
impl QueryParamLimiter for QueryParamBlockLimit {
    const PARAM_NAME: &str = "block_header";
    const LIMIT: usize = GENERAL_REQUEST_LIMIT;
}

/// Used for the following RPC endpoints
/// * `get_account`
///
/// Capped at 64 total storage map keys across all slots to limit the number of SMT proofs
/// returned.
pub struct QueryParamStorageMapKeyTotalLimit;
impl QueryParamLimiter for QueryParamStorageMapKeyTotalLimit {
    const PARAM_NAME: &str = "storage_map_key";
    const LIMIT: usize = 64;
}

/// Used for the following RPC endpoints
/// * `get_account`
///
/// Capped at the maximum number of storage slots an account can have
/// ([`AccountStorage::MAX_NUM_STORAGE_SLOTS`]). An explicit storage request can never legitimately
/// reference more distinct slots than that, so this bounds the per-request work (forest lookups and
/// database reconstructions) regardless of how many `all-entries` slots are requested. Without this
/// cap, `all-entries` requests are otherwise uncounted by
/// [`QueryParamStorageMapKeyTotalLimit`] and could be repeated without bound.
pub struct QueryParamStorageMapSlotLimit;
impl QueryParamLimiter for QueryParamStorageMapSlotLimit {
    const PARAM_NAME: &str = "storage_maps";
    const LIMIT: usize = miden_protocol::account::AccountStorage::MAX_NUM_STORAGE_SLOTS;
}

/// Bounds the number of asset proofs returned by `GetAccount`.
///
/// Uses the same cap of 64 proofs as storage map queries to bound proof generation and response
/// size. The cap applies to requested asset IDs, including absent assets, regardless of vault size.
pub struct QueryParamVaultAssetLimit;
impl QueryParamLimiter for QueryParamVaultAssetLimit {
    const PARAM_NAME: &str = "vault_asset";
    const LIMIT: usize = 64;
}

/// Maximum transaction IDs in a target-pinned lookup, bounding SQL IN clauses and server work.
pub struct QueryParamTransactionIdLimit;
impl QueryParamLimiter for QueryParamTransactionIdLimit {
    const PARAM_NAME: &str = "transaction_id";
    const LIMIT: usize = GENERAL_REQUEST_LIMIT;
}
