use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use miden_node_tracing::ErrorReport;
use serde::{Deserialize, Serialize};

/// The reason a funding request failed.
#[derive(Debug, thiserror::Error)]
pub enum RequestFundsError {
    /// The service could not complete the request for a reason the client cannot act on.
    #[error("internal error")]
    Internal(#[source] anyhow::Error),

    /// The account ID is not valid hexadecimal, or does not encode an account.
    #[error("the account ID is malformed")]
    InvalidAccountId,

    /// The request targets the funding account. The note would return to the funding account as a
    /// deposit, and the service would pay one fee to create it and another fee to collect it.
    #[error("the account ID is the funding account")]
    TargetIsFundingAccount,

    /// A note must hold a non-zero amount.
    #[error("the requested amount must not be zero")]
    InvalidAmount,

    /// The request asked for more than the configured maximum.
    #[error("the requested amount {requested} exceeds the maximum of {maximum}")]
    AmountExceedsMaximum { requested: u64, maximum: u64 },

    /// The funding account cannot cover the request and the fee of one transaction.
    #[error(
        "the funding account holds {balance} base units, which does not cover the requested \
         {requested} plus a fee reserve of {reserve}"
    )]
    InsufficientFunds {
        requested: u64,
        balance: u64,
        reserve: u64,
    },
}

impl RequestFundsError {
    /// The HTTP status code for this error.
    ///
    /// The codes tell a client whether to change the request, wait, or retry it unchanged.
    pub(crate) fn status_code(&self) -> StatusCode {
        match self {
            Self::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
            Self::InvalidAccountId
            | Self::TargetIsFundingAccount
            | Self::InvalidAmount
            | Self::AmountExceedsMaximum { .. } => StatusCode::BAD_REQUEST,
            Self::InsufficientFunds { .. } => StatusCode::PRECONDITION_FAILED,
        }
    }
}

/// The status endpoint could not read the service's state.
#[derive(Debug, thiserror::Error)]
#[error("internal error")]
pub struct StatusError(#[source] pub anyhow::Error);

impl IntoResponse for StatusError {
    fn into_response(self) -> Response {
        let error = ErrorResponse { error: self.to_string() };
        (StatusCode::INTERNAL_SERVER_ERROR, Json(error)).into_response()
    }
}

/// The body of a failed funding request.
#[derive(Debug, Deserialize, Serialize)]
pub struct ErrorResponse {
    /// The reason the request failed.
    pub error: String,
}

impl IntoResponse for RequestFundsError {
    fn into_response(self) -> Response {
        // An internal error may hold details about the service's own state, so the client only
        // receives a fixed message.
        let error = match &self {
            Self::Internal(_) => "internal error".to_owned(),
            other => other.as_report(),
        };

        (self.status_code(), Json(ErrorResponse { error })).into_response()
    }
}
