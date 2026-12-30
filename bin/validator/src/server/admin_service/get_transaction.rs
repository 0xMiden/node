//! Retrieval of one validated transaction's full sealed record by id.

use axum::Json;
use axum::extract::{Path, Query, State};
use miden_protocol::Word;
use miden_protocol::transaction::TransactionId;
use miden_protocol::utils::serde::{Deserializable, Serializable};
use serde::{Deserialize, Serialize};

use crate::StoredPrivateRecord;
use crate::server::admin_service::error::ApiError;
use crate::server::admin_service::{ValidatorAdminService, decode_hex};

/// The full record of one validated transaction, returned by the single-transaction endpoint.
#[derive(Debug, Deserialize, Serialize)]
pub(super) struct ValidatedPrivateTransaction {
    pub(super) transaction_id: String,
    pub(super) record_hash: String,
    pub(super) final_ciphertext: String,
    pub(super) cipher_nonce: String,
    pub(super) encrypted_record_key: String,
    pub(super) decryption_context: String,
}

impl ValidatedPrivateTransaction {
    fn new(record: &StoredPrivateRecord, hash: Word) -> Self {
        Self {
            record_hash: hex::encode(hash.as_bytes()),
            transaction_id: hex::encode(record.context().transaction_id().as_word().to_bytes()),
            final_ciphertext: hex::encode(record.encrypted_record()),
            cipher_nonce: hex::encode(record.nonce()),
            encrypted_record_key: hex::encode(record.encrypted_record_key()),
            decryption_context: hex::encode(record.context().to_bytes()),
        }
    }
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RecordQuery {
    pub(super) record_hash: Option<String>,
}

pub(super) async fn get_validated_private_transaction(
    State(service): State<ValidatorAdminService>,
    Path(transaction_id): Path<String>,
    Query(query): Query<RecordQuery>,
) -> Result<Json<ValidatedPrivateTransaction>, ApiError> {
    let (hash, record) =
        service.select_record(&transaction_id, query.record_hash.as_deref()).await?;
    Ok(Json(ValidatedPrivateTransaction::new(&record, hash)))
}

impl ValidatorAdminService {
    pub(super) async fn select_record(
        &self,
        transaction_id: &str,
        record_hash: Option<&str>,
    ) -> Result<(Word, StoredPrivateRecord), ApiError> {
        use crate::db::PrivateRecordSelection;
        let transaction_id = TransactionId::from_raw(parse_word("transaction_id", transaction_id)?);
        let hash = record_hash.map(|value| parse_word("record_hash", value)).transpose()?;
        match self.reader.select_private_record(transaction_id, hash, None).await? {
            PrivateRecordSelection::Found { hash, record } => Ok((hash, *record)),
            PrivateRecordSelection::Missing => Err(ApiError::not_found(match hash {
                Some(hash) => format!(
                    "private record {} not found for transaction {transaction_id}",
                    hex::encode(hash.as_bytes())
                ),
                None => "transaction not found".to_owned(),
            })),
            PrivateRecordSelection::Ambiguous(hashes) => {
                let mut error = ApiError::conflict("select a record_hash for this transaction");
                error.record_hashes =
                    hashes.into_iter().map(|hash| hex::encode(hash.as_bytes())).collect();
                Err(error)
            },
        }
    }
}

fn parse_word(field: &str, value: &str) -> Result<Word, ApiError> {
    let invalid = || ApiError::bad_request(format!("{field} must be a canonical 32-byte value"));
    let bytes: [u8; 32] = decode_hex(field, value)?.try_into().map_err(|_| invalid())?;
    Word::read_from_bytes(&bytes).map_err(|_| invalid())
}
