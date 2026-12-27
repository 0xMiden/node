use miden_node_proto::domain::encryption::TrustedTransactionEncryptionState;
use miden_node_proto::{VerifyWith, generated as grpc};
use miden_node_tracing::{instrument, warn};

use super::ValidatorService;

#[tonic::async_trait]
impl grpc::server::miden_validator_v1_validator_service::EndorseTransactionEncryptionKey
    for ValidatorService
{
    type Input = grpc::submission::TransactionEncryptionKey;
    type Output = grpc::submission::ValidatorKeyAttestation;

    fn decode(
        request: grpc::miden::validator::v1::EndorseTransactionEncryptionKeyRequest,
    ) -> tonic::Result<Self::Input> {
        request
            .key
            .ok_or_else(|| tonic::Status::invalid_argument("missing processor key"))
    }

    fn encode(
        output: Self::Output,
    ) -> tonic::Result<grpc::miden::validator::v1::EndorseTransactionEncryptionKeyResponse> {
        Ok(grpc::miden::validator::v1::EndorseTransactionEncryptionKeyResponse {
            attestation: Some(output),
        })
    }

    #[instrument(name = "endorse_transaction_encryption_key")]
    async fn handle(
        &self,
        key: Self::Input,
        _metadata: &tonic::metadata::MetadataMap,
        _extensions: &tonic::codegen::http::Extensions,
    ) -> tonic::Result<Self::Output> {
        let verified = key
            .verify_with(TrustedTransactionEncryptionState::new(
                self.genesis_commitment,
                &self.private_records.processors,
            ))
            .map_err(|error| {
                warn!(error, "Rejected processor encryption key");
                tonic::Status::invalid_argument("Untrusted processor encryption key")
            })?;
        let signature = self
            .signer
            .sign_commitment(verified.info().attestation_commitment(self.genesis_commitment))
            .await
            .map_err(|error| {
                warn!(error, "Failed to sign encryption key endorsement");
                tonic::Status::internal("Failed to endorse encryption key")
            })?;
        Ok(grpc::submission::ValidatorKeyAttestation {
            validator_public_key: Some((&self.signer.public_key()).into()),
            signature: Some((&signature).into()),
        })
    }
}
