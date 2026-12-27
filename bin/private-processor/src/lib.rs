//! Stateless private replay service.

#[cfg(test)]
mod logging;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod transport_test_utils;

use std::future::Future;
use std::sync::Arc;

use anyhow::Context;
use miden_node_private_record::{
    GoldenSealingBundle,
    LocalX25519TransactionInputDecrypter,
    PrivateRecordChainId,
    PrivateRecordSealer,
    SignedPrivateRecord,
    validate_transaction,
};
use miden_node_proto::domain::encryption::transaction_inputs_associated_data;
use miden_node_proto::generated::miden::processor::v1 as wire;
use miden_node_proto::generated::{self as proto};
use miden_node_proto::prost::Message;
use miden_node_proto::server::miden_processor_v1_private_processor_service as api;
use miden_node_proto::{DecodeMessageExt, ProvenTransactionSubmission};
use miden_node_tracing::spawn::spawn_blocking_in_current_span;
use miden_node_utils::clap::GrpcMessageSizeOptions;
use miden_node_utils::grpc;
use miden_protocol::Word;
use miden_protocol::crypto::dsa::ecdsa_k256_keccak::SigningKey;
use miden_protocol::crypto::dsa::eddsa_25519_sha512::KeyExchangeKey;
use miden_protocol::transaction::TransactionId;
use miden_protocol::utils::serde::Serializable;
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_util::task::TaskTracker;
use tonic::Status;
use tonic::codegen::http::Extensions;
use tonic::metadata::MetadataMap;
use zeroize::Zeroizing;

/// Private keys never cross the service boundary.
pub struct PrivateProcessor {
    genesis: Word,
    signer: Arc<SigningKey>,
    decrypter: Arc<LocalX25519TransactionInputDecrypter>,
    key: proto::submission::TransactionEncryptionKey,
    sealer: PrivateRecordSealer,
    permits: Arc<Semaphore>,
    replays: TaskTracker,
    message_size: GrpcMessageSizeOptions,
}

impl PrivateProcessor {
    pub fn new(
        genesis: Word,
        signer: SigningKey,
        encryption_key: KeyExchangeKey,
        bundle: &GoldenSealingBundle,
    ) -> anyhow::Result<Self> {
        let same_key = Zeroizing::new(signer.to_bytes())
            .as_slice()
            .ct_eq(&Zeroizing::new(encryption_key.to_bytes()));
        anyhow::ensure!(!bool::from(same_key), "use distinct signing and encryption keys");
        let decrypter = LocalX25519TransactionInputDecrypter::new(encryption_key);
        let info = decrypter.encryption_key();
        let signature = signer.sign(info.attestation_commitment(genesis));
        let key = proto::submission::TransactionEncryptionKey {
            scheme: info.scheme.as_i32(),
            key_id: info.key_id,
            public_key: info.public_key,
            next_key: None,
            attestations: vec![proto::submission::ValidatorKeyAttestation {
                validator_public_key: Some((&signer.public_key()).into()),
                signature: Some((&signature).into()),
            }],
        };
        let concurrency = std::thread::available_parallelism()
            .context("determining private replay concurrency")?
            .get()
            .saturating_sub(2)
            .max(1);
        Ok(Self {
            genesis,
            signer: Arc::new(signer),
            decrypter: Arc::new(decrypter),
            key,
            sealer: PrivateRecordSealer::from_sealing_key(bundle),
            permits: Arc::new(Semaphore::new(concurrency)),
            replays: TaskTracker::new(),
            message_size: GrpcMessageSizeOptions::default(),
        })
    }

    /// Match the node's submission limit.
    #[must_use]
    pub fn with_message_size(mut self, options: GrpcMessageSizeOptions) -> Self {
        self.message_size = options;
        self
    }

    /// Listen on the internal interface only.
    pub async fn serve(
        self,
        listener: TcpListener,
        shutdown: impl Future<Output = ()> + Send + 'static,
    ) -> anyhow::Result<()> {
        let limit = self.message_size.max_decoding_message_size.get();
        let replays = self.replays.clone();
        let result = grpc::server_builder()
            .add_service(api::service(self).max_decoding_message_size(limit))
            .serve_with_incoming_shutdown(grpc::tcp_incoming(listener), shutdown)
            .await;
        replays.close();
        replays.wait().await;
        result.context("serving private transactions")
    }

    async fn decode_submission(
        &self,
        decode: impl FnOnce() -> tonic::Result<ProvenTransactionSubmission> + Send + 'static,
    ) -> tonic::Result<(ProvenTransactionSubmission, OwnedSemaphorePermit)> {
        // Limit blocking decodes and replays together. A cancelled request leaves its permit with
        // the decoder until that worker exits.
        let permit = Arc::clone(&self.permits)
            .try_acquire_owned()
            .map_err(|_| Status::resource_exhausted("Private processor at capacity"))?;
        let worker = spawn_blocking_in_current_span(move || Ok((decode()?, permit)));
        self.observe(worker, None, "submission").await
    }

    async fn process(
        &self,
        submission: ProvenTransactionSubmission,
        permit: OwnedSemaphorePermit,
    ) -> tonic::Result<SignedPrivateRecord> {
        let tx = submission.transaction;
        let sealed = submission.sealed_transaction_inputs;
        if sealed.key_id != self.key.key_id {
            return Err(Status::failed_precondition(
                "Unknown encryption key. Fetch GetTransactionEncryptionKey and reseal the inputs",
            ));
        }
        let ad = transaction_inputs_associated_data(
            LocalX25519TransactionInputDecrypter::SCHEME.as_u32(),
            &self.key.key_id,
            self.genesis,
            tx.id(),
        );
        let decrypter = Arc::clone(&self.decrypter);
        let genesis = PrivateRecordChainId::new(self.genesis.as_bytes());
        let signer = Arc::clone(&self.signer);
        let record_sealer = self.sealer.clone();
        let id = tx.id();
        self.run_replay(id, permit, async move {
            let plaintext = decrypter
                .decrypt_transaction_inputs(&sealed.ciphertext, &ad)
                .await
                .map_err(|_| Status::invalid_argument("Failed to unseal the transaction inputs"))?;

            let inputs = spawn_blocking_in_current_span(move || {
                proto::transaction::TransactionInputs::decode(plaintext.as_slice())
                    .map_err(|_| Status::invalid_argument("Invalid transaction inputs"))?
                    // SAFETY: Replay checks the proof and binds these inputs to the public header.
                    .decode_and_build_unchecked()
                    .map_err(|_| Status::invalid_argument("Invalid transaction inputs"))
            })
            .await
            .map_err(|error| worker_failure(Some(id), "decode", &error))??;
            let validated = validate_transaction(tx, inputs).await.map_err(|error| {
                Status::invalid_argument(format!("Invalid transaction: {error}"))
            })?;
            spawn_blocking_in_current_span(move || {
                validated.seal_and_sign(genesis, &record_sealer, &signer)
            })
            .await
            .map_err(|error| worker_failure(Some(id), "seal", &error))?
            .map_err(|error| {
                miden_node_tracing::warn!(target: "miden::process", "Private record sealing failed",
                    transaction.id = id, error.kind = error.to_string() #[nonstandard]);
                Status::internal("Failed to protect transaction effects")
            })
        })
        .await
    }

    // A cancelled RPC must leave its permit with the worker until all blocking work completes.
    async fn run_replay(
        &self,
        id: TransactionId,
        permit: OwnedSemaphorePermit,
        work: impl Future<Output = tonic::Result<SignedPrivateRecord>> + Send + 'static,
    ) -> tonic::Result<SignedPrivateRecord> {
        let worker = tokio::spawn(async move {
            let _permit = permit;
            work.await
        });
        self.observe(worker, Some(id), "replay").await
    }

    // Keep observing the worker even if the caller stops waiting for its result.
    async fn observe<T: Send + 'static>(
        &self,
        worker: tokio::task::JoinHandle<tonic::Result<T>>,
        id: Option<TransactionId>,
        operation: &'static str,
    ) -> tonic::Result<T> {
        self.replays
            .spawn(
                async move { worker.await.map_err(|error| worker_failure(id, operation, &error))? },
            )
            .await
            .map_err(|error| worker_failure(id, "supervisor", &error))?
    }
}

fn worker_failure(
    id: Option<TransactionId>,
    operation: &'static str,
    error: &tokio::task::JoinError,
) -> Status {
    let reason = if error.is_panic() { "panic" } else { "cancelled" };
    if let Some(id) = id {
        miden_node_tracing::warn!(target: "miden::process", "Private processing task failed",
            transaction.id = id, operation.name = operation, error.kind = reason #[nonstandard]);
        Status::internal("Private processing task failed")
    } else {
        miden_node_tracing::warn!(target: "miden::process", "Private submission decoding failed",
            operation.name = operation, error.kind = reason #[nonstandard]);
        Status::internal("Private submission decoding failed")
    }
}

#[tonic::async_trait]
impl api::Status for PrivateProcessor {
    type Input = ();
    type Output = wire::StatusResponse;
    fn decode(_: wire::StatusRequest) -> tonic::Result<()> {
        Ok(())
    }
    fn encode(value: Self::Output) -> tonic::Result<wire::StatusResponse> {
        Ok(value)
    }
    async fn handle(&self, (): (), _: &MetadataMap, _: &Extensions) -> tonic::Result<Self::Output> {
        Ok(wire::StatusResponse {
            version: env!("CARGO_PKG_VERSION").into(),
            processor_public_key: Some((&self.signer.public_key()).into()),
        })
    }
}

#[tonic::async_trait]
impl api::GetTransactionEncryptionKey for PrivateProcessor {
    type Input = ();
    type Output = proto::submission::TransactionEncryptionKey;
    fn decode(_: wire::GetTransactionEncryptionKeyRequest) -> tonic::Result<()> {
        Ok(())
    }
    fn encode(key: Self::Output) -> tonic::Result<wire::GetTransactionEncryptionKeyResponse> {
        Ok(wire::GetTransactionEncryptionKeyResponse { key: Some(key) })
    }
    async fn handle(&self, (): (), _: &MetadataMap, _: &Extensions) -> tonic::Result<Self::Output> {
        Ok(self.key.clone())
    }
}

#[tonic::async_trait]
impl api::ProcessPrivateTransaction for PrivateProcessor {
    type Input = proto::submission::ProvenTransactionSubmission;
    type Output = SignedPrivateRecord;
    fn decode(request: wire::ProcessPrivateTransactionRequest) -> tonic::Result<Self::Input> {
        request.submission.ok_or_else(|| Status::invalid_argument("missing submission"))
    }
    fn encode(value: Self::Output) -> tonic::Result<wire::ProcessPrivateTransactionResponse> {
        Ok(wire::ProcessPrivateTransactionResponse { result: Some(value.into()) })
    }
    async fn handle(
        &self,
        value: Self::Input,
        _: &MetadataMap,
        _: &Extensions,
    ) -> tonic::Result<Self::Output> {
        let (submission, permit) = self
            .decode_submission(move || {
                // SAFETY: Replay verifies the proof and binds the inputs before signing.
                value
                    .decode_and_build_unchecked()
                    .map_err(miden_node_proto::errors::ConversionError::into_status)
            })
            .await?;
        if submission.sealed_transaction_inputs.ciphertext.is_empty() {
            return Err(Status::invalid_argument("Empty sealed transaction inputs ciphertext"));
        }
        self.process(submission, permit).await
    }
}
