//! Node-side connection to a stateless private processor.
use std::time::Duration;

use miden_node_proto::clients::{Builder, PrivateProcessorClient};
use miden_node_proto::generated::miden::processor::v1::{self as wire};
use miden_node_proto::generated::miden::validator::v1::StoreValidatedPrivateRecordRequest;
use miden_node_proto::generated::submission::{
    ProvenTransactionSubmission,
    TransactionEncryptionKey,
};
use tonic::Status;
use url::Url;

#[derive(Clone, Debug)]
pub struct Processor {
    client: PrivateProcessorClient,
}

impl Processor {
    pub fn new(url: Url, timeout: Duration, size: usize) -> anyhow::Result<Self> {
        let client = Builder::new(url)
            .max_decoding_message_size(size)
            .with_tls()?
            .with_timeout(timeout)
            .without_metadata_version()
            .without_metadata_genesis()
            .with_otel_context_injection()
            .connect_lazy::<PrivateProcessorClient>();
        Ok(Self { client })
    }

    pub async fn encryption_key(&self) -> tonic::Result<TransactionEncryptionKey> {
        self.client
            .clone()
            .get_transaction_encryption_key(wire::GetTransactionEncryptionKeyRequest {})
            .await?
            .into_inner()
            .key
            .ok_or_else(|| Status::internal("missing processor encryption key"))
    }

    pub async fn process(
        &self,
        submission: ProvenTransactionSubmission,
    ) -> tonic::Result<StoreValidatedPrivateRecordRequest> {
        let transaction = submission.transaction.clone();
        let request = wire::ProcessPrivateTransactionRequest { submission: Some(submission) };
        let result = self
            .client
            .clone()
            .process_private_transaction(request)
            .await?
            .into_inner()
            .result
            .ok_or_else(|| Status::internal("missing processor result"))?;
        let transaction =
            transaction.ok_or_else(|| Status::invalid_argument("missing transaction"))?;
        Ok(StoreValidatedPrivateRecordRequest {
            transaction: Some(transaction),
            result: Some(result),
        })
    }
}
