use std::time::Duration;

use anyhow::Context;
use miden_node_proto::clients::{Builder, RemoteProverClient};
use miden_node_proto::generated::miden::remote_prover::v1::prove_request::Request;
use miden_node_proto::generated::miden::remote_prover::v1::{
    DecodedProveResponse,
    ProveRequest,
    ProveResponse,
};
use miden_node_proto::{BuildUnchecked, DecodeMessage};
use miden_node_tracing::spawn::spawn_blocking_in_current_span;
use miden_node_tracing::{instrument, miden_span_record, warn};
use miden_protocol::block::BlockNumber;
use miden_protocol::transaction::{
    ProvableTransaction,
    ProvenTransaction,
    TransactionId,
    TransactionVerifier,
    TransactionWitness,
};
use miden_protocol::{MIN_PROOF_SECURITY_LEVEL, Word};
use url::Url;

use super::FeeCollectorTransactionBuilder;

/// Proves fee collection transactions locally or through a remote prover.
///
/// A remote prover only shortens batch building. A failed, late, or invalid remote proof is
/// replaced by a local one, so a batch never depends on a prover that is down or overloaded.
#[derive(Clone)]
pub(crate) enum FeeCollectionProver {
    Local,
    Remote(Box<RemoteProverClient>),
}

impl FeeCollectionProver {
    /// Connects lazily to a remote transaction prover with the given deadline per request.
    pub(crate) fn remote(
        url: Url,
        timeout: Duration,
        max_decoding_message_size: usize,
    ) -> anyhow::Result<Self> {
        let client = Builder::new(url)
            .max_decoding_message_size(max_decoding_message_size)
            .with_tls()?
            .with_timeout(timeout)
            .without_metadata_version()
            .without_metadata_genesis()
            .without_auth_header()
            .with_otel_context_injection()
            .connect_lazy::<RemoteProverClient>();
        Ok(Self::Remote(Box::new(client)))
    }

    /// Proves the transaction, using the local prover when the remote prover fails.
    ///
    /// The remote prover gets one attempt. Retrying would take longer than the local proof that
    /// replaces it.
    #[instrument(name = "prove_fee_collection", err)]
    pub(crate) async fn prove(
        &self,
        transaction: ProvableTransaction,
    ) -> anyhow::Result<ProvenTransaction> {
        let witness = TransactionWitness::from(transaction);
        let remote = match self {
            Self::Local => None,
            Self::Remote(client) => prove_remote(client, &witness)
                .await
                .inspect_err(|err| {
                    warn!(err, "Remote fee collection proof failed, proving locally");
                })
                .ok(),
        };
        if let Some(proven) = remote {
            miden_span_record!(prover.kind = "remote");
            return Ok(proven);
        }
        miden_span_record!(prover.kind = "local");
        spawn_blocking_in_current_span(move || FeeCollectorTransactionBuilder::prove(witness))
            .await
            .context("fee collection proving task panicked")?
    }
}

/// The ID, reference block, and expiration block of the transaction that a proof attests to.
///
/// The transaction ID does not commit to either block, so they are compared separately.
type ProvenStatement = (TransactionId, BlockNumber, Word, BlockNumber);

/// Requests the proof from the remote prover and checks the response against the witness.
async fn prove_remote(
    client: &RemoteProverClient,
    witness: &TransactionWitness,
) -> anyhow::Result<ProvenTransaction> {
    let request = ProveRequest {
        request: Some(Request::Transaction(witness.into())),
    };
    let effects = witness.effects();
    let requested = (
        effects.transaction_id(),
        effects.ref_block_number(),
        effects.ref_block_commitment(),
        effects.expiration_block_num(),
    );
    let response = client
        .clone()
        .prove(request)
        .await
        .context("remote transaction proving request failed")?
        .into_inner();
    spawn_blocking_in_current_span(move || verify_response(response, requested))
        .await
        .context("remote proof verification task panicked")?
}

/// Builds the proven transaction from the response, requiring the requested transaction and a
/// valid proof.
///
/// Validators reject an invalid fee collection transaction, which rolls the whole batch back.
/// Checking the response first lets the caller recover with a local proof instead.
fn verify_response(
    response: ProveResponse,
    requested: ProvenStatement,
) -> anyhow::Result<ProvenTransaction> {
    let transaction = response
        .decode_fields()
        .and_then(DecodedProveResponse::into_transaction)
        .context("remote prover returned an invalid response")?
        .build_unchecked()
        .context("remote prover returned an invalid transaction")?;
    let proven = (
        transaction.id(),
        transaction.ref_block_num(),
        transaction.ref_block_commitment(),
        transaction.expiration_block_num(),
    );
    anyhow::ensure!(
        proven == requested,
        "remote prover returned a different transaction than requested",
    );
    // Batch proving settles the precompile claims that the transaction proof defers.
    let _outcome = TransactionVerifier::new(MIN_PROOF_SECURITY_LEVEL)
        .verify(&transaction)
        .context("remote prover returned an invalid proof")?;
    Ok(transaction)
}

#[cfg(test)]
mod tests;
