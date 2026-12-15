//! Transaction proving.

use std::time::Duration;

use anyhow::{Context, Result};
use miden_node_proto::clients::{Builder, RemoteProverClient};
use miden_node_proto::generated::miden::remote_prover::v1::prove_request::Request as ProofRequestVariant;
use miden_node_proto::generated::miden::remote_prover::v1::{DecodedProveResponse, ProveRequest};
use miden_node_proto::{BuildUnchecked, DecodeMessage};
use miden_node_tracing::instrument;
use miden_node_tracing::spawn::spawn_blocking_in_current_span;
use miden_protocol::transaction::{ProvableTransaction, ProvenTransaction};
use miden_tx::LocalTransactionProver;
use url::Url;

// PROVER
// ================================================================================================

/// The prover the service is configured with.
#[derive(Clone)]
pub enum Prover {
    /// Proves in this process.
    Local(LocalProver),
    /// Proves through a remote prover only.
    Remote(Box<RemoteProver>),
}

impl Prover {
    /// Builds a local prover.
    pub fn local() -> Self {
        Self::Local(LocalProver)
    }

    /// Builds a prover which uses the remote prover at `url`.
    pub fn remote(url: Url, timeout: Duration, max_decoding_message_size: usize) -> Result<Self> {
        Ok(Self::Remote(Box::new(RemoteProver::new(
            url,
            timeout,
            max_decoding_message_size,
        )?)))
    }

    /// Proves one executed transaction.
    #[instrument(
        name = "prove",
        fields(
            transaction.id = executed_tx.executed_transaction().id(),
            prover.kind = if matches!(self, Self::Local(_)) { "local" } else { "remote" },
        ),
        err,
    )]
    pub async fn prove(&self, executed_tx: ProvableTransaction) -> Result<ProvenTransaction> {
        match self {
            Self::Local(prover) => prover.prove(executed_tx).await,
            Self::Remote(prover) => prover.prove(executed_tx).await,
        }
    }
}

// LOCAL PROVER
// ================================================================================================

/// Proves transactions in this process.
#[derive(Clone, Copy)]
pub struct LocalProver;

impl LocalProver {
    /// Proves one executed transaction in this process.
    #[instrument(
        name = "prove_local",
        fields(
            transaction.id = executed_tx.executed_transaction().id(),
        ),
        err,
    )]
    pub async fn prove(&self, executed_tx: ProvableTransaction) -> Result<ProvenTransaction> {
        // Proving is CPU bound and would block the runtime's worker thread.
        spawn_blocking_in_current_span(move || {
            LocalTransactionProver::default()
                .prove(executed_tx)
                .context("failed to prove the transaction locally")
        })
        .await
        .context("the local proving task failed")?
    }
}

// REMOTE PROVER
// ================================================================================================

/// Proves transactions through the remote prover service.
#[derive(Clone)]
pub struct RemoteProver {
    client: RemoteProverClient,
}

impl RemoteProver {
    /// Creates a prover with a lazy connection to the given gRPC endpoint.
    pub fn new(url: Url, timeout: Duration, max_decoding_message_size: usize) -> Result<Self> {
        let client = Builder::new(url)
            .max_decoding_message_size(max_decoding_message_size)
            .with_tls()
            .context("failed to configure TLS for the remote prover client")?
            .with_timeout(timeout)
            .without_metadata_version()
            .without_metadata_genesis()
            .without_auth_header()
            .with_otel_context_injection()
            .connect_lazy::<RemoteProverClient>();

        Ok(Self { client })
    }

    /// Proves one transaction on the remote prover.
    #[instrument(
        name = "prove_remote",
        fields(
            transaction.id = executed_tx.executed_transaction().id(),
        ),
        err,
    )]
    pub async fn prove(&self, executed_tx: ProvableTransaction) -> Result<ProvenTransaction> {
        let request = tonic::Request::new(ProveRequest {
            request: Some(ProofRequestVariant::Transaction(
                miden_protocol::transaction::TransactionWitness::from(executed_tx).into(),
            )),
        });

        let response = self
            .client
            .clone()
            .prove(request)
            .await
            .context("the remote prover rejected the transaction")?;

        response
            .into_inner()
            .decode_fields()
            .and_then(DecodedProveResponse::into_transaction)
            .context("failed to decode the response of the remote transaction prover")?
            .build_unchecked()
            .context("failed to build the response of the remote transaction prover")
    }
}
