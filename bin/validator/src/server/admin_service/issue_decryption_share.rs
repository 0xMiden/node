//! Issuance of Golden decryption shares for threshold recovery.

use axum::Json;
use axum::extract::{Path, Query, State};
use rand_core_06::OsRng;
use serde::{Deserialize, Serialize};

use crate::PrivateRecordError;
use crate::server::admin_service::error::ApiError;
use crate::server::admin_service::{ValidatorAdminService, decode_hex};

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(super) struct IssueDecryptionShareRequest {
    pub(super) ciphertext: String,
    pub(super) decryption_context: String,
}

#[derive(Debug, Deserialize, Serialize)]
pub(super) struct IssueDecryptionShareResponse {
    pub(super) decryption_share: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) record_hash: Option<String>,
}

pub(super) async fn issue_stored_share(
    State(service): State<ValidatorAdminService>,
    Path(transaction_id): Path<String>,
    Query(query): Query<super::get_transaction::RecordQuery>,
    body: axum::body::Bytes,
) -> Result<Json<IssueDecryptionShareResponse>, ApiError> {
    if !body.is_empty() {
        return Err(ApiError::bad_request("share requests require an empty body"));
    }
    let (hash, record) =
        service.select_record(&transaction_id, query.record_hash.as_deref()).await?;
    let request = crate::PrivateRecordShareRequest::for_record(&record);
    let share = service
        .operator_key
        .issue_private_record_share(&mut OsRng, &request, &record)
        .map_err(|error| map_share_error(&error))?;
    Ok(Json(IssueDecryptionShareResponse {
        record_hash: Some(hex::encode(hash.as_bytes())),
        decryption_share: hex::encode(share),
    }))
}

pub(super) async fn issue_decryption_share(
    State(service): State<ValidatorAdminService>,
    Json(request): Json<IssueDecryptionShareRequest>,
) -> Result<Json<IssueDecryptionShareResponse>, ApiError> {
    let ciphertext = decode_hex("ciphertext", &request.ciphertext)?;
    let decryption_context = decode_hex("decryption_context", &request.decryption_context)?;

    let decryption_share = service
        .operator_key
        .issue_decryption_share(&mut OsRng, &ciphertext, &decryption_context)
        .map_err(|error| map_share_error(&error))?;

    Ok(Json(IssueDecryptionShareResponse {
        record_hash: None,
        decryption_share: hex::encode(decryption_share),
    }))
}

/// Maps a share-issuance failure onto a response.
///
/// Matched exhaustively rather than through a wildcard, so that a new [`PrivateRecordError`]
/// variant — or a `golden-ehtdh1` upgrade that introduces a new failure — has to be classified
/// here, instead of silently defaulting to an internal error that logs at ERROR and pages an
/// operator over what may be a malformed request.
///
/// The bad-request arm holds the failures that a request can cause. `issue_decryption_share`
/// rejects a ciphertext that does not decode, a wrapped content key of the wrong size, and a
/// ciphertext that is not bound to the supplied context. `MalformedDecryptionContext` and
/// `KeyEpochMismatch` come from the checks that the operator key makes on the context. The internal
/// arm holds `ShareGeneration`, which a request that passes these checks does not cause, and the
/// failures of sealing, share combination, and stored record decoding, which this endpoint does
/// not do.
fn map_share_error(error: &PrivateRecordError) -> ApiError {
    match error {
        PrivateRecordError::InvalidGoldenEncoding(_)
        | PrivateRecordError::InvalidEncryptedRecordKey
        | PrivateRecordError::MalformedDecryptionContext
        | PrivateRecordError::KeyEpochMismatch
        | PrivateRecordError::SetupContextMismatch
        | PrivateRecordError::DecryptionContextMismatch => ApiError::bad_request(error.to_string()),
        PrivateRecordError::RecordIdMismatch
        | PrivateRecordError::InvalidValidatorId(_)
        | PrivateRecordError::RecordEncryption
        | PrivateRecordError::ContentKeyEncryption(_)
        | PrivateRecordError::InvalidCombinerSetup(_)
        | PrivateRecordError::InvalidDecryptionShare(_)
        | PrivateRecordError::ShareGeneration(_)
        | PrivateRecordError::ShareCombination(_)
        | PrivateRecordError::UnsupportedFormat(_)
        | PrivateRecordError::InvalidNonceLength { .. }
        | PrivateRecordError::InvalidRecordCiphertext
        | PrivateRecordError::RecordDecryption => {
            ApiError::internal("failed to issue Golden decryption share", error)
        },
    }
}
