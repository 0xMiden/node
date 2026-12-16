//! Signed results of private transaction replay.

use miden_protocol::crypto::dsa::ecdsa_k256_keccak::{PublicKey, Signature, SigningKey};
use miden_protocol::transaction::ProvenTransaction;
use miden_protocol::{Hasher, Word};

use crate::{PrivateRecordChainId, PrivateRecordId, StorageKeyEpoch, StoredPrivateRecord};

/// The processor signs the exact bytes that validators persist and operators export.
#[derive(Clone, Debug)]
pub struct SignedPrivateRecord {
    pub record: Vec<u8>,
    pub signature: Signature,
    pub processor_public_key: PublicKey,
}

impl SignedPrivateRecord {
    /// Signs a record after replay and sealing.
    pub fn sign(tx: &ProvenTransaction, record: &StoredPrivateRecord, signer: &SigningKey) -> Self {
        let genesis = record.context().chain_id();
        let record = miden_node_persistence::encode(record);
        let signature = signer.sign(commitment(genesis, tx, &record));
        Self {
            record,
            signature,
            processor_public_key: signer.public_key(),
        }
    }

    /// Authenticates the result before decoding it or consulting the validator's retry state.
    pub fn verify(
        &self,
        tx: &ProvenTransaction,
        trusted: &[PublicKey],
        genesis: PrivateRecordChainId,
        key_epoch: StorageKeyEpoch,
        setup_context_id: [u8; 32],
    ) -> Result<StoredPrivateRecord, RecordVerificationError> {
        if !trusted.contains(&self.processor_public_key) {
            return Err(RecordVerificationError::UntrustedProcessor);
        }
        if !self
            .signature
            .verify(commitment(genesis, tx, &self.record), &self.processor_public_key)
        {
            return Err(RecordVerificationError::InvalidSignature);
        }
        let record: StoredPrivateRecord = miden_node_persistence::decode(&self.record)
            .map_err(|_| RecordVerificationError::InvalidRecord)?;
        if miden_node_persistence::encode(&record) != self.record {
            return Err(RecordVerificationError::InvalidRecord);
        }
        if record.record_id() != PrivateRecordId::new(tx.id(), &self.processor_public_key)
            || record.context().chain_id() != genesis
            || record.context().key_epoch() != key_epoch
            || record.setup_context_id() != &setup_context_id
        {
            return Err(RecordVerificationError::ContextMismatch);
        }
        record
            .verify_encrypted_record_key()
            .map_err(|_| RecordVerificationError::InvalidRecord)?;
        Ok(record)
    }
}

/// A transaction ID alone does not bind reference blocks, expiration or proof bytes. All fields
/// following the fixed domain tag are 32 bytes.
fn commitment(genesis: PrivateRecordChainId, tx: &ProvenTransaction, record: &[u8]) -> Word {
    let mut bytes = b"MIDEN_PRIVATE_PROCESSOR_RESULT_V1".to_vec();
    bytes.extend_from_slice(genesis.as_bytes());
    bytes.extend_from_slice(&tx.id().as_word().as_bytes());
    bytes.extend_from_slice(&Hasher::hash(&miden_node_persistence::encode(tx)).as_bytes());
    bytes.extend_from_slice(&Hasher::hash(record).as_bytes());
    Hasher::hash(&bytes)
}

#[derive(Debug, thiserror::Error, Eq, PartialEq)]
pub enum RecordVerificationError {
    #[error("untrusted private processor")]
    UntrustedProcessor,
    #[error("invalid private processor signature")]
    InvalidSignature,
    #[error("invalid private record encoding or key")]
    InvalidRecord,
    #[error("private record identity or sealing context mismatch")]
    ContextMismatch,
}
