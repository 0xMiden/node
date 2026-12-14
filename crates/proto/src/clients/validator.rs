use std::time::Duration;

use miden_node_tracing::{info, instrument};
use miden_node_utils::formatting::format_endpoint;
use miden_node_utils::retry::{self, Retryable};
use miden_protocol::transaction::ProvenTransaction;
use thiserror::Error;
use url::Url;

use super::{Builder, GrpcClient, ValidatorClient};
use crate::domain::encryption::{
    TrustedTransactionEncryptionState,
    VerifiedTransactionEncryptionKey,
};
use crate::domain::validator::SignBlockResponse;
use crate::errors::ConversionError;
use crate::{DecodeMessageExt, SignBlockRequest, VerifyWith, generated as proto};

#[cfg(test)]
mod tests;

/// A transport or decoding failure while requesting a validator's block signature.
#[derive(Debug, Error)]
pub enum ValidatorClientError {
    #[error("gRPC transport error: {0}")]
    Transport(#[from] tonic::Status),
    #[error("failed to convert block signature response: {0}")]
    Conversion(#[from] ConversionError),
}

impl ValidatorClient {
    /// Creates a lazy validator connection with TLS support, tracing, and a total retry timeout.
    ///
    /// Use [`Builder`] to configure metadata or authentication for a different deployment.
    pub fn new(
        url: Url,
        timeout: Duration,
        max_decoding_message_size: usize,
    ) -> anyhow::Result<Self> {
        let endpoint = format_endpoint(&url);
        info!(
            "Initializing validator client",
            dependency.name = "validator",
            dependency.endpoint = endpoint.as_str()
        );
        Ok(Builder::new(url)
            .max_decoding_message_size(max_decoding_message_size)
            .with_tls()?
            .with_timeout(timeout)
            .without_metadata_version()
            .without_metadata_genesis()
            .with_otel_context_injection()
            .connect_lazy::<Self>())
    }

    /// Requests a block signature, retrying transient failures within the configured timeout. The
    /// caller must authenticate the signing key, block commitment, and signature against trusted
    /// chain state.
    ///
    /// Each attempt is bounded by `request_timeout`; see [`Self::retry_request`].
    #[instrument(
        name = "sign_block",
        fields(dependency.name = "validator", dependency.endpoint = self.endpoint()),
    )]
    pub async fn request_block_signature(
        &self,
        request: &SignBlockRequest,
        request_timeout: Duration,
    ) -> Result<SignBlockResponse, ValidatorClientError> {
        let request = proto::miden::validator::v1::SignBlockRequest::from(request);
        let response = self
            .retry_request(request_timeout, |mut client| {
                let request = request.clone();
                async move { client.sign_block(request).await }
            })
            .await?
            .into_inner();
        // SAFETY: The caller must verify the response against the expected block commitment and the
        // parent validator set before counting it towards quorum.
        response.decode_and_build_unchecked().map_err(ValidatorClientError::Conversion)
    }

    /// Fetches the shared encryption key and authenticates its validator attestation.
    #[instrument(
        name = "get_transaction_encryption_key",
        fields(dependency.name = "validator", dependency.endpoint = self.endpoint()),
        err,
    )]
    pub async fn transaction_encryption_key(
        &self,
        trusted: TrustedTransactionEncryptionState<'_>,
    ) -> anyhow::Result<VerifiedTransactionEncryptionKey> {
        let key = self
            .clone()
            .get_transaction_encryption_key(
                proto::miden::validator::v1::GetTransactionEncryptionKeyRequest {},
            )
            .await?
            .into_inner()
            .key
            .ok_or_else(|| tonic::Status::internal("missing transaction encryption key"))?;
        Ok(key.verify_with(trusted)?)
    }

    /// Submits a transaction and its sealed inputs, retrying transient failures within the timeout.
    ///
    /// Each attempt is bounded by `request_timeout`; see [`Self::retry_request`].
    #[instrument(
        name = "submit_proven_transaction",
        fields(dependency.name = "validator", dependency.endpoint = self.endpoint()),
        err,
    )]
    pub async fn submit_transaction(
        &self,
        transaction: &ProvenTransaction,
        sealed_inputs: &proto::submission::SealedTransactionInputs,
        request_timeout: Duration,
    ) -> Result<(), tonic::Status> {
        let submission = proto::submission::ProvenTransactionSubmission {
            transaction: Some(transaction.into()),
            sealed_transaction_inputs: Some(sealed_inputs.clone()),
        };
        self.submit_transaction_submission(&submission, request_timeout).await
    }

    /// Submits an encoded transaction, retrying transient failures within the configured timeout.
    ///
    /// Each attempt is bounded by `request_timeout`; see [`Self::retry_request`].
    pub async fn submit_transaction_submission(
        &self,
        submission: &proto::submission::ProvenTransactionSubmission,
        request_timeout: Duration,
    ) -> Result<(), tonic::Status> {
        self.retry_request(request_timeout, |mut client| {
            let submission = submission.clone();
            async move {
                client
                    .submit_proven_transaction(
                        proto::miden::validator::v1::SubmitProvenTransactionRequest {
                            submission: Some(submission),
                        },
                    )
                    .await
            }
        })
        .await?;
        Ok(())
    }

    /// Bounds each attempt by `request_timeout` and the complete retry loop, including backoff, by
    /// the client's timeout.
    ///
    /// Only transport failures, unavailability, and expired request deadlines are retried. An
    /// expired attempt also retires the shared connection, so the request timeout must cover the
    /// validator's processing time for the operation, not only the network round trip.
    async fn retry_request<T, F, Fut>(
        &self,
        request_timeout: Duration,
        mut request: F,
    ) -> Result<T, tonic::Status>
    where
        F: FnMut(Self) -> Fut,
        Fut: Future<Output = Result<T, tonic::Status>>,
    {
        let timeout = self.request_timeout();
        let client = self.clone().with_timeout(timeout.min(request_timeout));
        let retries = (|| request(client.clone()))
            .retry(retry::exponential(Duration::from_millis(10), Duration::from_millis(100)))
            .when(|error| {
                error.code() == tonic::Code::DeadlineExceeded
                    || retry::is_retryable_grpc_error(error)
            });
        tokio::time::timeout(timeout, retries)
            .await
            .map_err(|_| tonic::Status::deadline_exceeded("validator retry deadline expired"))?
    }
}
