use std::error::Error;

use miden_protobuf::{BuildUnchecked, ConversionResultExt, Verify, VerifyWith};
use miden_protocol::MIN_PROOF_SECURITY_LEVEL;
use miden_protocol::batch::{ProposedBatch, ProvenBatch};
use miden_protocol::errors::ProposedBatchError;
use miden_protocol::transaction::ProvenTransaction;

use crate::errors::ConversionError;
use crate::generated as proto;

/// A decoded submission. Construction does not verify the transaction proof or chain state.
#[derive(Debug)]
pub struct ProvenTransactionSubmission {
    pub transaction: ProvenTransaction,
    pub sealed_transaction_inputs: proto::submission::SealedTransactionInputs,
}

impl BuildUnchecked for proto::submission::DecodedProvenTransactionSubmission {
    type Output = ProvenTransactionSubmission;
    type Error = ConversionError;

    /// Build the submission without verifying the proof, chain state, or sealed inputs. Receiving
    /// services must verify the proof and reference block, check spent nullifiers and expiration,
    /// and resolve input-note and account dependencies. The private processor decrypts the inputs
    /// and replays the transaction with the supplied code.
    fn build_unchecked(self) -> Result<Self::Output, Self::Error> {
        // SAFETY: This conversion checks structure only. The output remains unverified. Receiving
        // services are responsible for the proof, chain-state, and sealed-input checks.
        let transaction = self.transaction.build_unchecked().context("transaction")?;
        let sealed_transaction_inputs = self.sealed_transaction_inputs.into();
        Ok(ProvenTransactionSubmission { transaction, sealed_transaction_inputs })
    }
}

impl From<proto::submission::DecodedSealedTransactionInputs>
    for proto::submission::SealedTransactionInputs
{
    fn from(value: proto::submission::DecodedSealedTransactionInputs) -> Self {
        Self {
            key_id: value.key_id,
            ciphertext: value.ciphertext,
        }
    }
}

impl From<&ProvenTransactionSubmission> for proto::submission::ProvenTransactionSubmission {
    fn from(value: &ProvenTransactionSubmission) -> Self {
        Self {
            transaction: Some((&value.transaction).into()),
            sealed_transaction_inputs: Some(value.sealed_transaction_inputs.clone()),
        }
    }
}

#[derive(Debug)]
pub struct TransactionBatchSubmission {
    pub batch: ProvenBatch,
    pub proposed_batch: ProposedBatch,
    pub sealed_transaction_inputs: Vec<proto::submission::SealedTransactionInputs>,
}

/// Distinguishes malformed batch submissions from failures verifying their proof-bearing proposal.
#[derive(Debug)]
pub enum BatchSubmissionError {
    InvalidRequest(ConversionError),
    InvalidProof(ConversionError),
}

/// Verifies proposal structure and transaction proofs for both submission APIs.
///
/// The protocol verifier preserves the underlying domain error. Only a failed transaction
/// verification warrants asking the client to replace a proof.
pub(crate) fn verify_proposal(
    proposal: proto::transaction::DecodedProposedBatch,
    security_level: u32,
) -> Result<ProposedBatch, BatchSubmissionError> {
    proposal.verify_with(security_level).map_err(|err| {
        let invalid_proof = matches!(
            err.source().and_then(|source| source.downcast_ref::<ProposedBatchError>()),
            Some(ProposedBatchError::TransactionVerificationFailed { .. })
        );
        let err = ConversionError::new(err).context("proposed_batch");
        if invalid_proof {
            BatchSubmissionError::InvalidProof(err)
        } else {
            BatchSubmissionError::InvalidRequest(err)
        }
    })
}

impl TransactionBatchSubmission {
    /// Verifies the decoded proposal and batch and checks that every transaction has sealed inputs.
    ///
    /// The caller verifies the batch execution proof and authenticates the reference chain.
    pub fn verify_decoded(
        decoded: proto::submission::DecodedTransactionBatch,
    ) -> Result<Self, BatchSubmissionError> {
        use BatchSubmissionError::InvalidRequest;

        let batch_reference_num = decoded.batch.reference_block_num.block_num;
        let proposed_reference_num =
            decoded.proposed_batch.reference_block_header.block_num.block_num;
        if batch_reference_num != proposed_reference_num {
            return Err(InvalidRequest(ConversionError::message(
                "batch reference block number does not match proposal",
            )));
        }

        let proposed_batch = verify_proposal(decoded.proposed_batch, MIN_PROOF_SECURITY_LEVEL)?;
        let batch = decoded
            .batch
            .verify_with(&proposed_batch)
            .context("batch")
            .map_err(InvalidRequest)?;

        if decoded.sealed_transaction_inputs.as_slice().len() != proposed_batch.transactions().len()
        {
            return Err(InvalidRequest(ConversionError::message(format!(
                "sealed transaction input count {} does not match proposal transaction count {}",
                decoded.sealed_transaction_inputs.as_slice().len(),
                proposed_batch.transactions().len()
            ))));
        }

        Ok(Self {
            batch,
            proposed_batch,
            sealed_transaction_inputs: decoded.sealed_transaction_inputs.map(Into::into),
        })
    }
}

impl Verify for proto::submission::DecodedTransactionBatch {
    type Verified = TransactionBatchSubmission;
    type Error = ConversionError;

    fn verify(self) -> Result<Self::Verified, Self::Error> {
        TransactionBatchSubmission::verify_decoded(self).map_err(|err| match err {
            BatchSubmissionError::InvalidRequest(err) | BatchSubmissionError::InvalidProof(err) => {
                err
            },
        })
    }
}

impl From<&TransactionBatchSubmission> for proto::submission::TransactionBatch {
    fn from(value: &TransactionBatchSubmission) -> Self {
        Self {
            batch: Some((&value.batch).into()),
            proposed_batch: Some((&value.proposed_batch).into()),
            sealed_transaction_inputs: value.sealed_transaction_inputs.clone(),
        }
    }
}
