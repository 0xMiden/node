//! Records a transaction that a trusted processor validated, together with its encrypted private
//! record and block-validation metadata.

use std::io;

use miden_node_db::DatabaseError;
use miden_node_db::sqlite::WriteTx;
use miden_protocol::Word;

use crate::StoredPrivateRecord;
use crate::db::{ReadTransaction, ValidatedTransactionMetadata};

const SQL_INSERT_RECORD: &str = include_str!("insert_validated_private_transaction.sql");
const SQL_UPSERT_METADATA: &str = include_str!("upsert_validated_transaction_metadata.sql");

/// Outcome of persisting a validated transaction and its block-validation metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InsertValidatedTransactionResult {
    /// Persisted the transaction record (if new) and recorded the exact metadata variant.
    ///
    /// `inserted_count` is `1` when the transaction ID was inserted for the first time and `0`
    /// when it already existed.
    Stored { inserted_count: usize },
    /// The validator may still receive this block.
    FutureReferenceBlock,
    /// The requested block is missing below the latest known height.
    UnknownReferenceBlock,
    /// The submission's reference block is no longer canonical in SQLite (for example, a pending
    /// block was replaced while proof verification was running).
    StaleReferenceBlock,
    /// The submission expired relative to the confirmed chain tip before the write committed.
    Expired,
}

/// Keep the canonical digest with the ciphertext across the retry check and both writes.
pub struct RecordInsert<'a> {
    record: &'a StoredPrivateRecord,
    hash: Word,
}

impl<'a> RecordInsert<'a> {
    pub fn new(record: &'a StoredPrivateRecord) -> Self {
        Self { record, hash: record.record_hash() }
    }

    /// Only a new transaction ID increments the admission counter.
    pub fn insert(self, tx: &WriteTx<'_>) -> Result<usize, DatabaseError> {
        let Self { record, hash } = self;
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

        let known = crate::db::queries::transaction_exists(tx, transaction_id)?;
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
                &hash,
            ],
        )?;
        Ok(usize::from(!known))
    }
}

/// Check chain state before accepting any new combination of metadata and encrypted record.
///
/// Replays can consume unbounded storage before mempool admission. Rate-limit submissions at
/// ingress. Capping variants per transaction can strand a quorum if validators fill their slots
/// with different ciphertexts. Keep every accepted variant so previously issued shares remain usable.
pub fn insert_validated_transaction(
    tx: &WriteTx<'_>,
    record: &StoredPrivateRecord,
    metadata: ValidatedTransactionMetadata,
) -> Result<InsertValidatedTransactionResult, DatabaseError> {
    let transaction_id = record.context().transaction_id();
    let insert = RecordInsert::new(record);
    let hash = insert.hash;
    let read = ReadTransaction::new(tx);
    // Acknowledging a retry also promises that the original ciphertext is still recoverable.
    let stored = crate::db::queries::load_private_record(tx, transaction_id, hash)?;
    if read.existing_record(transaction_id, metadata, hash)? {
        stored.ok_or_else(|| crate::db::missing_record(transaction_id, hash))?;
        return Ok(InsertValidatedTransactionResult::Stored { inserted_count: 0 });
    }
    let Some(chain) = read.select_chain_state()? else {
        return Err(DatabaseError::deserialization(
            "ChainState",
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("chain state is missing while persisting transaction {transaction_id}"),
            ),
        ));
    };

    let Some(header) = read.select_block_header(metadata.ref_block_num)? else {
        let latest = chain.pending.as_ref().unwrap_or(&chain.tip);
        return Ok(if metadata.ref_block_num > latest.block_num() {
            InsertValidatedTransactionResult::FutureReferenceBlock
        } else {
            InsertValidatedTransactionResult::UnknownReferenceBlock
        });
    };
    if header.commitment() != metadata.ref_block_commitment {
        return Ok(InsertValidatedTransactionResult::StaleReferenceBlock);
    }
    if metadata.expiration_block_num <= chain.tip.block_num() {
        return Ok(InsertValidatedTransactionResult::Expired);
    }

    let inserted_count = insert.insert(tx)?;
    let metadata_inserted = tx.execute(
        SQL_UPSERT_METADATA,
        &[
            &transaction_id,
            &metadata.ref_block_num,
            &metadata.ref_block_commitment,
            &metadata.account_id,
            &metadata.expiration_block_num,
            &hash,
        ],
    )?;

    if metadata_inserted == 0 {
        return Err(DatabaseError::deserialization(
            "ValidatedTransactionMetadata",
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "persisted transaction {transaction_id} is missing its upserted metadata variant"
                ),
            ),
        ));
    }
    Ok(InsertValidatedTransactionResult::Stored { inserted_count })
}
