//! Stateless private replay service. Published code is a disposable, in-memory cache.

mod code;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod transport_test_utils;

use std::future::Future;
use std::sync::Arc;

use anyhow::Context;
use code::ProcessorCodeCache;
use miden_node_private_record::{
    GoldenSealingBundle,
    LocalX25519TransactionInputDecrypter,
    PrivateRecordChainId,
    PrivateRecordSealer,
    SignedPrivateRecord,
    TransactionInputDecrypter,
    validate_transaction,
};
use miden_node_proto::domain::encryption::{
    TransactionEncryptionKeyInfo,
    transaction_inputs_associated_data,
};
use miden_node_proto::generated::miden::processor::v1 as wire;
use miden_node_proto::generated::{self as proto};
use miden_node_proto::prost::Message;
use miden_node_proto::server::miden_processor_v1_private_processor_service as api;
use miden_node_proto::{DecodeExecution, DecodeMessageExt, ProvenTransactionSubmission};
use miden_node_utils::clap::GrpcMessageSizeOptions;
use miden_protocol::Word;
use miden_protocol::crypto::dsa::ecdsa_k256_keccak::SigningKey;
use miden_protocol::crypto::dsa::eddsa_25519_sha512::KeyExchangeKey;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::Status;
use tonic::codegen::http::Extensions;
use tonic::metadata::MetadataMap;

/// Private keys never cross the service boundary.
pub struct PrivateProcessor {
    genesis: Word,
    signer: Arc<SigningKey>,
    decrypter: Arc<LocalX25519TransactionInputDecrypter>,
    info: TransactionEncryptionKeyInfo,
    sealer: PrivateRecordSealer,
    code: ProcessorCodeCache,
    permits: Arc<Semaphore>,
    message_size: GrpcMessageSizeOptions,
    code_limit: usize,
}

impl PrivateProcessor {
    pub async fn new(
        genesis: Word,
        signer: SigningKey,
        encryption_key: KeyExchangeKey,
        bundle: &GoldenSealingBundle,
    ) -> anyhow::Result<Self> {
        let decrypter = LocalX25519TransactionInputDecrypter::new(encryption_key);
        let info = decrypter.encryption_key().await?;
        let concurrency = std::thread::available_parallelism()
            .context("determining private replay concurrency")?
            .get()
            .saturating_sub(2)
            .max(1);
        Ok(Self {
            genesis,
            signer: Arc::new(signer),
            decrypter: Arc::new(decrypter),
            info,
            sealer: PrivateRecordSealer::from_sealing_key(bundle),
            code: ProcessorCodeCache::default(),
            permits: Arc::new(Semaphore::new(concurrency)),
            message_size: GrpcMessageSizeOptions::default(),
            code_limit: 256 * 1024 * 1024,
        })
    }

    /// Match the node's submission limit independently of the larger code transfers.
    #[must_use]
    pub fn with_message_size(mut self, options: GrpcMessageSizeOptions) -> Self {
        self.message_size = options;
        self
    }

    /// Listen on the internal interface only. Snapshots may exceed the unary gRPC default.
    pub async fn serve(
        self,
        listener: TcpListener,
        shutdown: impl Future<Output = ()> + Send + 'static,
    ) -> anyhow::Result<()> {
        // Tonic checks the frame length before allocating a message buffer or decoding protobuf.
        // Only code transfers can carry a whole forest. Replay uses the public submission limit.
        let replay_limit = self.message_size.max_decoding_message_size.get();
        let code_limit = self.code_limit;
        let service = api::service(self);
        let code = service.clone().max_decoding_message_size(code_limit);
        let name = api::service_name();
        let routes = tonic::service::Routes::default()
            .into_axum_router()
            .route_service(&format!("/{name}/SyncConfirmedCode"), code.clone())
            .route_service(&format!("/{name}/SetPendingCode"), code)
            .fallback_service(service.max_decoding_message_size(replay_limit));
        tonic::transport::Server::builder()
            .add_routes(routes.into())
            .serve_with_incoming_shutdown(TcpListenerStream::new(listener), shutdown)
            .await?;
        Ok(())
    }

    fn encryption_key(&self) -> proto::submission::TransactionEncryptionKey {
        let signature = self.signer.sign(self.info.attestation_commitment(self.genesis));
        proto::submission::TransactionEncryptionKey {
            scheme: self.info.scheme.as_i32(),
            key_id: self.info.key_id.clone(),
            public_key: self.info.public_key.clone(),
            next_key: None,
            attestations: vec![proto::submission::ValidatorKeyAttestation {
                validator_public_key: Some((&self.signer.public_key()).into()),
                signature: Some((&signature).into()),
            }],
        }
    }

    async fn process(
        &self,
        submission: ProvenTransactionSubmission,
    ) -> tonic::Result<SignedPrivateRecord> {
        let tx = submission.transaction;
        let sealed = submission.sealed_transaction_inputs;
        if sealed.key_id != self.info.key_id {
            return Err(Status::failed_precondition(
                "Unknown encryption key. Fetch GetTransactionEncryptionKey and reseal the inputs",
            ));
        }
        let ad = transaction_inputs_associated_data(
            self.info.scheme.as_u32(),
            &self.info.key_id,
            self.genesis,
            tx.id(),
        );
        let decrypter = Arc::clone(&self.decrypter);
        let permit = Arc::clone(&self.permits)
            .acquire_owned()
            .await
            .map_err(|_| Status::unavailable("processor shutting down"))?;
        let (confirmed, pending) = self.code.for_reference(tx.ref_block_commitment()).await;
        let genesis = PrivateRecordChainId::new(self.genesis.as_bytes());
        let signer = Arc::clone(&self.signer);
        let record_sealer = self.sealer.clone();
        // Keep the permit while the blocking verifier and VM run, even if the RPC is cancelled.
        let result = tokio::spawn(async move {
            let _permit = permit;
            let plaintext = decrypter
                .decrypt_transaction_inputs(&sealed.ciphertext, &ad)
                .await
                .map_err(|_| Status::invalid_argument("Failed to unseal the transaction inputs"))?;

            let inputs = miden_node_tracing::spawn::spawn_blocking_in_current_span(move || {
                proto::transaction::TransactionInputs::decode(plaintext.as_slice())
                    .map_err(|_| Status::invalid_argument("Invalid transaction inputs"))?
                    // SAFETY: Replay checks the proof and binds these inputs to the public header.
                    .decode_and_build_unchecked()
                    .map_err(|_| Status::invalid_argument("Invalid transaction inputs"))
            })
            .await
            .map_err(worker_failure)??;
            let validated = match validate_transaction(tx, inputs, confirmed, pending).await {
                Ok(value) => value,
                Err(error) if error.needs_code_sync() => return Ok(None),
                Err(error) => {
                    return Err(Status::invalid_argument(format!("Invalid transaction: {error}")));
                },
            };
            miden_node_tracing::spawn::spawn_blocking_in_current_span(move || {
                validated.seal_and_sign(genesis, &record_sealer, &signer)
            })
            .await
            .map_err(worker_failure)?
            .map(Some)
            .map_err(|_| Status::internal("Failed to protect transaction effects"))
        })
        .await
        .map_err(worker_failure)??;
        match result {
            Some(value) => Ok(value),
            None => Err(self.code.sync_required().await),
        }
    }
}

fn worker_failure(_: tokio::task::JoinError) -> Status {
    Status::internal("Private processing task failed")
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
        let state = self.code.state().await;
        Ok(wire::StatusResponse {
            version: env!("CARGO_PKG_VERSION").into(),
            processor_public_key: Some((&self.signer.public_key()).into()),
            confirmed_code_tree_root: state.confirmed_code_tree_root,
            pending_block_commitment: state.pending_block_commitment,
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
        Ok(self.encryption_key())
    }
}

#[tonic::async_trait]
impl api::ProcessPrivateTransaction for PrivateProcessor {
    const DECODE_EXECUTION: DecodeExecution = DecodeExecution::Blocking;
    type Input = ProvenTransactionSubmission;
    type Output = SignedPrivateRecord;
    fn decode(request: wire::ProcessPrivateTransactionRequest) -> tonic::Result<Self::Input> {
        let submission = request
            .submission
            .ok_or_else(|| Status::invalid_argument("missing submission"))?
            // SAFETY: The processor verifies the proof and replays the transaction before signing.
            .decode_and_build_unchecked()
            .map_err(miden_node_proto::errors::ConversionError::into_status)?;
        if submission.sealed_transaction_inputs.ciphertext.is_empty() {
            return Err(Status::invalid_argument("Empty sealed transaction inputs ciphertext"));
        }
        Ok(submission)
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
        self.process(value).await
    }
}
