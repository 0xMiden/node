//! Records a transaction that this validator has re-executed and validated, together with its
//! encrypted private record and block-validation metadata.

use std::io;

use miden_node_db::DatabaseError;
use miden_node_db::sqlite::WriteTx;

use crate::StoredPrivateRecord;
use crate::db::{ReadTransaction, ValidatedTransactionMetadata, queries};

const SQL_INSERT_RECORD: &str = include_str!("insert_validated_private_transaction.sql");
const SQL_UPSERT_METADATA: &str = include_str!("upsert_validated_transaction_metadata.sql");

/// Outcome of persisting a validated transaction and its block-validation metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InsertValidatedTransactionResult {
    /// Persisted the transaction record (if new) and recorded the exact metadata variant.
    ///
    /// `inserted_count` is `1` when the transaction ID was inserted for the first time and `0`
    /// when it already existed. `variants` is the authoritative set of metadata variants stored
    /// for this transaction ID.
    Stored {
        inserted_count: usize,
        variants: Vec<ValidatedTransactionMetadata>,
    },
    /// The submission's reference block is no longer canonical in SQLite (for example, a pending
    /// block was replaced while proof verification was running).
    StaleReferenceBlock,
    /// The submission expired relative to the confirmed chain tip before the write committed.
    Expired,
}

/// Inserts a validated transaction without block-validation metadata using `ON CONFLICT DO NOTHING`.
///
/// Production code calls this from [`insert_validated_transaction`]; tests also call it directly
/// to model rows created before migration 010.
pub fn insert_validated_private_transaction(
    tx: &WriteTx<'_>,
    record: &StoredPrivateRecord,
) -> Result<usize, DatabaseError> {
    let context = record.context();
    let transaction_id = context.transaction_id();
    let validator_id = record.record_id().validator_id().to_vec();
    let chain_id = context.chain_id().as_bytes().to_vec();
    let key_epoch = context.key_epoch().as_bytes().to_vec();
    let setup_context_id = record.setup_context_id().to_vec();
    let format_version = i64::from(context.format_version().as_u32());
    let nonce = record.nonce().to_vec();
    let encrypted_record = record.encrypted_record().to_vec();
    let encrypted_record_key = record.encrypted_record_key().to_vec();

    tx.execute(
        SQL_INSERT_RECORD,
        &[
            &transaction_id,
            &validator_id,
            &chain_id,
            &key_epoch,
            &setup_context_id,
            &format_version,
            &nonce,
            &encrypted_record,
            &encrypted_record_key,
        ],
    )
}

/// Persists a validated transaction's encrypted private record (if new) and records its exact
/// block-validation metadata variant against the writer's current chain snapshot.
///
/// The encrypted forensic record in `validated_transactions` is intentionally immutable once
/// written: `PrivateRecordId` is keyed by `(transaction_id, validator_id)` without a version, so
/// overwriting `encrypted_record_key` would invalidate already-issued Golden decryption shares and
/// mutate evidence linked to pending or confirmed blocks. Renewals for the same `TransactionId`
/// share the same account state transition, notes, and fee, and add their exact
/// `(ref_block_num, ref_block_commitment, expiration_block_num)` tuple to
/// `validated_transaction_metadata` so both block validation and idempotent retries remain exact.
pub fn insert_validated_transaction(
    tx: &WriteTx<'_>,
    record: &StoredPrivateRecord,
    metadata: ValidatedTransactionMetadata,
) -> Result<InsertValidatedTransactionResult, DatabaseError> {
    let transaction_id = record.context().transaction_id();
    let Some(chain) = ReadTransaction::new(tx).select_chain_state()? else {
        return Err(DatabaseError::deserialization(
            "ChainState",
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("chain state is missing while persisting transaction {transaction_id}"),
            ),
        ));
    };

    let ref_header = queries::load_block_header(tx, metadata.ref_block_num)?;
    if ref_header.is_none_or(|header| header.commitment() != metadata.ref_block_commitment) {
        return Ok(InsertValidatedTransactionResult::StaleReferenceBlock);
    }
    if metadata.expiration_block_num <= chain.tip.block_num() {
        return Ok(InsertValidatedTransactionResult::Expired);
    }

    let inserted_count = insert_validated_private_transaction(tx, record)?;
    tx.execute(
        SQL_UPSERT_METADATA,
        &[
            &transaction_id,
            &metadata.ref_block_num,
            &metadata.ref_block_commitment,
            &metadata.account_id,
            &metadata.expiration_block_num,
        ],
    )?;

    let variants = queries::load_validated_transactions(tx, std::slice::from_ref(&transaction_id))?
        .remove(&transaction_id)
        .filter(|variants| variants.contains(&metadata))
        .ok_or_else(|| {
            DatabaseError::deserialization(
                "ValidatedTransactionMetadata",
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "persisted transaction {transaction_id} is missing its upserted metadata \
                         variant"
                    ),
                ),
            )
        })?;
    Ok(InsertValidatedTransactionResult::Stored { inserted_count, variants })
}
