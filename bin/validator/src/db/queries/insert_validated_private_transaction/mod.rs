//! Records a transaction that this validator has re-executed and validated, together with its
//! encrypted private record and block-validation metadata.

use miden_node_db::DatabaseError;
use miden_node_db::sqlite::WriteTx;
use miden_protocol::block::BlockNumber;
use miden_protocol::transaction::TransactionId;

use crate::StoredPrivateRecord;
use crate::db::{ReadTransaction, ValidatedTransactionMetadata, queries};

#[cfg(test)]
const SQL_WITHOUT_METADATA: &str = include_str!("insert_validated_private_transaction.sql");
const SQL_INSERT_WITH_METADATA: &str =
    include_str!("insert_validated_transaction_with_metadata.sql");
const SQL_UPDATE_WITH_METADATA: &str =
    include_str!("update_validated_transaction_with_metadata.sql");
const SQL_BLOCK_LINK_HEIGHT: &str =
    "SELECT block_num FROM block_transactions WHERE transaction_id = ?1;";

/// Inserts a validated transaction without block-validation metadata. Only tests use this helper to
/// model rows created before migration 010.
#[cfg(test)]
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
        SQL_WITHOUT_METADATA,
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

/// Inserts or reconciles a validated transaction, its encrypted private record, and its
/// block-validation metadata.
///
/// Returns `(inserted_count, authoritative_metadata)`. When the transaction ID already exists:
/// - If it is already linked to a confirmed block, the stored forensic record and metadata are
///   preserved unchanged.
/// - Otherwise, the stored record and metadata are replaced only when the existing row had legacy
///   `NULL` metadata, its stored reference block is no longer canonical, or the new submission
///   strictly extends `expiration_block_num`.
pub fn insert_validated_transaction(
    tx: &WriteTx<'_>,
    record: &StoredPrivateRecord,
    metadata: ValidatedTransactionMetadata,
) -> Result<(usize, Option<ValidatedTransactionMetadata>), DatabaseError> {
    let context = record.context();
    let transaction_id = context.transaction_id();
    let existing = queries::load_validated_transactions(tx, std::slice::from_ref(&transaction_id))?;

    if let Some(stored_meta) = existing.get(&transaction_id).copied() {
        if is_linked_to_confirmed_block(tx, transaction_id)? {
            return Ok((0, stored_meta));
        }
        let should_replace = match stored_meta {
            None => true,
            Some(stored) => {
                let stored_ref_valid = queries::load_block_header(tx, stored.ref_block_num)?
                    .is_some_and(|header| header.commitment() == stored.ref_block_commitment);
                !stored_ref_valid || metadata.expiration_block_num > stored.expiration_block_num
            },
        };
        if !should_replace {
            return Ok((0, stored_meta));
        }

        let validator_id = record.record_id().validator_id().to_vec();
        let chain_id = context.chain_id().as_bytes().to_vec();
        let key_epoch = context.key_epoch().as_bytes().to_vec();
        let setup_context_id = record.setup_context_id().to_vec();
        let format_version = i64::from(context.format_version().as_u32());
        let nonce = record.nonce().to_vec();
        let encrypted_record = record.encrypted_record().to_vec();
        let encrypted_record_key = record.encrypted_record_key().to_vec();
        tx.execute(
            SQL_UPDATE_WITH_METADATA,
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
                &metadata.account_id,
                &metadata.ref_block_num,
                &metadata.ref_block_commitment,
                &metadata.expiration_block_num,
            ],
        )?;
        return Ok((0, Some(metadata)));
    }

    let validator_id = record.record_id().validator_id().to_vec();
    let chain_id = context.chain_id().as_bytes().to_vec();
    let key_epoch = context.key_epoch().as_bytes().to_vec();
    let setup_context_id = record.setup_context_id().to_vec();
    let format_version = i64::from(context.format_version().as_u32());
    let nonce = record.nonce().to_vec();
    let encrypted_record = record.encrypted_record().to_vec();
    let encrypted_record_key = record.encrypted_record_key().to_vec();
    tx.execute(
        SQL_INSERT_WITH_METADATA,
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
            &metadata.account_id,
            &metadata.ref_block_num,
            &metadata.ref_block_commitment,
            &metadata.expiration_block_num,
        ],
    )?;
    Ok((1, Some(metadata)))
}

/// Returns whether `transaction_id` is linked in `block_transactions` at or below the confirmed
/// chain tip.
fn is_linked_to_confirmed_block(
    tx: &WriteTx<'_>,
    transaction_id: TransactionId,
) -> Result<bool, DatabaseError> {
    let linked_height = tx
        .query(SQL_BLOCK_LINK_HEIGHT, &[&transaction_id], |row| row.get::<BlockNumber>(0))?
        .into_iter()
        .next();
    let Some(linked_height) = linked_height else {
        return Ok(false);
    };
    let Some(chain) = ReadTransaction::new(tx).select_chain_state()? else {
        return Ok(false);
    };
    Ok(linked_height <= chain.tip.block_num())
}
