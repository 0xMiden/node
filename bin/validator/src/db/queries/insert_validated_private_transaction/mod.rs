//! Records a transaction that this validator has re-executed and validated, together with its
//! encrypted private record and optional block-validation metadata.

use miden_node_db::DatabaseError;
use miden_node_db::sqlite::WriteTx;

use crate::StoredPrivateRecord;
use crate::db::ValidatedTransactionMetadata;

const SQL_WITHOUT_METADATA: &str = include_str!("insert_validated_private_transaction.sql");
const SQL_WITH_METADATA: &str = include_str!("insert_validated_transaction_with_metadata.sql");

/// Inserts a validated transaction and its encrypted private record.
///
/// Returns `(inserted_count, stored_metadata)` where `inserted_count` is `1` when a new row was
/// created and `0` when an existing row was kept or updated, and `stored_metadata` is the
/// authoritative metadata persisted after the upsert.
pub fn insert_validated_private_transaction(
    tx: &WriteTx<'_>,
    record: &StoredPrivateRecord,
    metadata: Option<ValidatedTransactionMetadata>,
) -> Result<(usize, Option<ValidatedTransactionMetadata>), DatabaseError> {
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

    match metadata {
        Some(meta) => {
            let existed = crate::db::queries::transaction_exists(tx, transaction_id)?;
            tx.execute(
                SQL_WITH_METADATA,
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
                    &meta.account_id,
                    &meta.ref_block_num,
                    &meta.ref_block_commitment,
                    &meta.expiration_block_num,
                ],
            )?;
            let authoritative = crate::db::queries::load_validated_transactions(
                tx,
                std::slice::from_ref(&transaction_id),
            )?
            .remove(&transaction_id)
            .flatten()
            .unwrap_or(meta);
            Ok((usize::from(!existed), Some(authoritative)))
        },
        None => {
            let inserted = tx.execute(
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
            )?;
            Ok((inserted, None))
        },
    }
}
