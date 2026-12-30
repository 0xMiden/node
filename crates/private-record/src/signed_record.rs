//! Signed results of private transaction replay.

use miden_node_proto::generated::miden::processor::v1 as wire;
use miden_node_proto::prost::Message;
use miden_node_proto::{DecodeMessageExt, generated as proto};
use miden_protocol::crypto::dsa::ecdsa_k256_keccak::{PublicKey, Signature, SigningKey};
use miden_protocol::transaction::ProvenTransaction;
use miden_protocol::{Hasher, Word};
use zeroize::Zeroizing;

use crate::{
    DkgOutputCommitment,
    PrivateRecordChainId,
    PrivateRecordContext,
    PrivateRecordError,
    PrivateRecordId,
    PrivateRecordSealer,
    StorageKeyEpoch,
    StoredPrivateRecord,
    ValidatedTransaction,
};

/// The processor signs the exact bytes that validators persist and operators export.
#[derive(Clone, Debug)]
pub struct SignedPrivateRecord {
    pub output_commitment: DkgOutputCommitment,
    pub record: Vec<u8>,
    pub signature: Signature,
    pub processor_public_key: PublicKey,
}

impl From<SignedPrivateRecord> for wire::SignedPrivateRecord {
    fn from(value: SignedPrivateRecord) -> Self {
        Self {
            dkg_output_commitment: value.output_commitment.as_bytes().to_vec(),
            record: value.record,
            signature: Some((&value.signature).into()),
            processor_public_key: Some((&value.processor_public_key).into()),
        }
    }
}

impl TryFrom<wire::SignedPrivateRecord> for SignedPrivateRecord {
    type Error = RecordVerificationError;
    fn try_from(value: wire::SignedPrivateRecord) -> Result<Self, Self::Error> {
        Ok(Self {
            output_commitment: DkgOutputCommitment::from_bytes(
                value.dkg_output_commitment.try_into().map_err(|bytes: Vec<u8>| {
                    RecordVerificationError::CommitmentLength(bytes.len())
                })?,
            ),
            record: value.record,
            signature: value
                .signature
                .ok_or(RecordVerificationError::InvalidSignature)?
                .decode_and_verify()
                .map_err(|_| RecordVerificationError::InvalidSignature)?,
            processor_public_key: value
                .processor_public_key
                .ok_or(RecordVerificationError::MissingProcessorKey)?
                .decode_and_verify()
                .map_err(|_| RecordVerificationError::MalformedProcessorKey)?,
        })
    }
}

impl ValidatedTransaction {
    /// Seals the replayed effects and signs the exact transaction that produced them.
    pub fn seal_and_sign(
        self,
        genesis: PrivateRecordChainId,
        sealer: &PrivateRecordSealer,
        signer: &SigningKey,
    ) -> Result<SignedPrivateRecord, PrivateRecordError> {
        let tx = self.transaction();
        let processor_public_key = signer.public_key();
        let payload = Zeroizing::new(
            proto::transaction::TransactionEffects::from(self.effects()).encode_to_vec(),
        );
        let record = sealer.seal(
            &mut rand_core_06::OsRng,
            PrivateRecordId::new(tx.id(), &processor_public_key),
            PrivateRecordContext::new(genesis, sealer.key_epoch(), tx.id()),
            &payload,
        )?;
        drop(payload);
        let record = miden_node_persistence::encode(&record);
        let output_commitment = sealer.output_commitment();
        let signature = signer.sign(commitment(genesis, tx, &record, output_commitment));
        Ok(SignedPrivateRecord {
            output_commitment,
            record,
            signature,
            processor_public_key,
        })
    }
}

impl SignedPrivateRecord {
    /// Authenticates the result before decoding it or consulting the validator's retry state.
    pub fn verify(
        &self,
        tx: &ProvenTransaction,
        trusted: &[PublicKey],
        genesis: PrivateRecordChainId,
        sealer: &PrivateRecordSealer,
    ) -> Result<StoredPrivateRecord, RecordVerificationError> {
        if !trusted.contains(&self.processor_public_key) {
            return Err(RecordVerificationError::UntrustedProcessor);
        }
        let record = self.verify_integrity(tx, genesis)?;
        if record.context().key_epoch() != sealer.key_epoch() {
            return Err(RecordVerificationError::KeyEpochMismatch {
                expected: sealer.key_epoch(),
                received: record.context().key_epoch(),
            });
        }
        if record.setup_context_id() != &sealer.setup_context_id() {
            return Err(RecordVerificationError::SetupContextMismatch {
                expected: sealer.setup_context_id(),
                received: *record.setup_context_id(),
            });
        }
        if self.output_commitment != sealer.output_commitment() {
            return Err(RecordVerificationError::OutputMismatch {
                expected: sealer.output_commitment(),
                received: self.output_commitment,
            });
        }
        Ok(record)
    }

    fn verify_integrity(
        &self,
        tx: &ProvenTransaction,
        genesis: PrivateRecordChainId,
    ) -> Result<StoredPrivateRecord, RecordVerificationError> {
        if !self.signature.verify(
            commitment(genesis, tx, &self.record, self.output_commitment),
            &self.processor_public_key,
        ) {
            return Err(RecordVerificationError::InvalidSignature);
        }
        let record: StoredPrivateRecord = miden_node_persistence::decode(&self.record)?;
        if miden_node_persistence::encode(&record) != self.record {
            return Err(RecordVerificationError::NonCanonicalRecord);
        }
        if record.record_id() != PrivateRecordId::new(tx.id(), &self.processor_public_key)
            || record.context().chain_id() != genesis
        {
            return Err(RecordVerificationError::ContextMismatch);
        }
        Ok(record)
    }
}

/// A transaction ID alone does not bind reference blocks, expiration or proof bytes. All fields
/// following the fixed domain tag are 32 bytes.
fn commitment(
    genesis: PrivateRecordChainId,
    tx: &ProvenTransaction,
    record: &[u8],
    output_commitment: DkgOutputCommitment,
) -> Word {
    let mut bytes = b"MIDEN_PRIVATE_PROCESSOR_RESULT_V2".to_vec();
    bytes.extend_from_slice(genesis.as_bytes());
    bytes.extend_from_slice(output_commitment.as_bytes());
    bytes.extend_from_slice(&tx.id().as_word().as_bytes());
    bytes.extend_from_slice(&Hasher::hash(&miden_node_persistence::encode(tx)).as_bytes());
    bytes.extend_from_slice(&Hasher::hash(record).as_bytes());
    Hasher::hash(&bytes)
}

#[derive(Debug, thiserror::Error)]
pub enum RecordVerificationError {
    #[error("expected a 32-byte DKG output commitment, received {0} bytes")]
    CommitmentLength(usize),
    #[error("expected DKG output commitment {expected}, received {received}")]
    OutputMismatch {
        expected: DkgOutputCommitment,
        received: DkgOutputCommitment,
    },
    #[error("missing private processor public key")]
    MissingProcessorKey,
    #[error("malformed private processor public key")]
    MalformedProcessorKey,
    #[error("untrusted private processor")]
    UntrustedProcessor,
    #[error("invalid private processor signature")]
    InvalidSignature,
    #[error("invalid private record encoding or key")]
    DecodeRecord(#[from] miden_node_persistence::PersistenceError),
    #[error("noncanonical private record encoding")]
    NonCanonicalRecord,
    #[error(
        "expected storage key epoch {}, received {}",
        hex::encode(expected.as_bytes()),
        hex::encode(received.as_bytes())
    )]
    KeyEpochMismatch {
        expected: StorageKeyEpoch,
        received: StorageKeyEpoch,
    },
    #[error(
        "expected setup context {}, received {}",
        hex::encode(expected),
        hex::encode(received)
    )]
    SetupContextMismatch { expected: [u8; 32], received: [u8; 32] },
    #[error("private record identity or chain mismatch")]
    ContextMismatch,
}

#[cfg(test)]
mod tests {
    use assert_matches::assert_matches;
    use miden_protocol::transaction::TransactionId;
    use miden_protocol::utils::serde::{Deserializable, Serializable};

    use super::*;

    const CHAIN: PrivateRecordChainId = PrivateRecordChainId::new([7; 32]);

    // V2 test vector. The proof is a dummy proof. This tests the signed transcript, independently
    // of replay and randomized encryption.
    const TX: &str = concat!(
        "0a8a010a180a160a090900ee000000dc000012090901cc0000000000bf12",
        "220a20000000000000000000000000000000000000000000000000000000",
        "00000000001a220a20010000000000000000000000000000000000000000",
        "000000000000000000000022220a20000000000000000000000000000000",
        "00000000000000000000000000000000002a020a0022002a220a20000000",
        "000000000000000000000000000000000000000000000000000000000032",
        "050d020000003a690a670203bd9d0be7afc9bd2c89ca421d33500c70427d",
        "816c4d26007d04e148cbb6c171720332093ebcead88b63dd52576039b025",
        "64c7f4e933cfbb9e32adeb70dd5c85bb4b01010600000000000000000000",
        "000000000000000000000000000000000000000000000042240a220a2000",
        "000000000000000000000000000000000000000000000000000000000000",
        "004a110a0f0a0d4d415354020000050101010101",
    );
    const RECORD: &str = concat!(
        "0aeb04080112200707070707070707070707070707070707070707070707",
        "0707070707070707071a2009090909090909090909090909090909090909",
        "0909090909090909090909090922240a220a20462f809539e84f1e3170b1",
        "fb9bcb1839253de2e4199c293e243295eaed0175102a2102531fe6068134",
        "503d2723133227c867ac8fa6c83c537e9a44c3c5bdbdcb1fe33732203d6b",
        "b66f9a6cf81fe01d21aa59be7e1b1b2f145bb8792ab9991b61e64d00d91e",
        "3a1817711a4c215eb8f71e84dd44d87c9e94bb7b1485547ebdb6421745f1",
        "e8c2a0356b266818440f18be35ceadeedd616ca2454a8403676f6c64656e",
        "2d646b672d776972652d76332500000000000000146568746468312d6369",
        "70686572746578742d7631000000000000001868616c6f32637572766573",
        "2d736563703235366b312d763100000000000000836d6964656e2d707269",
        "766174652d7265636f72642d636f6e746578742d76310707070707070707",
        "070707070707070707070707070707070707070707070707090909090909",
        "0909090909090909090909090909090909090909090909090909462f8095",
        "39e84f1e3170b1fb9bcb1839253de2e4199c293e243295eaed0175100000",
        "00010000000000000020aed3f67d6a13d9b1055975aa03a867beca3017de",
        "5ffbf2d68bc7424adb42890c80d5cce0a683ae4a1660174aa43b35bf5524",
        "39b0b117fa23259958943b73b860490048570be015cacb321a0fc93d1772",
        "82f204f4b5355c15da71afef99926af9deba74b24c5f245de5faf8ad3d48",
        "aa89df9d1b5978f97f3c17c57513a66aacffacbd4d364cfc007512832e75",
        "a6a3bbe0ce9d5a1ce59f5353fd4aa485e3d1738f49c9",
    );
    const DKG_OUTPUT: &str = "d3d81e36c9b65211235282ce7bb6221a5c605bd20df0b72a5f2a4ca54816c329";
    const DIGEST: &str = "4d8422f91500d851fe932ca094ad5a08a53ca3478708c30e795663727ff0dd0a";
    const PUBKEY: &str =
        concat!("02531fe6068134503d2723133227c867ac8fa6c83c537e9a44c3c5bdbdcb", "1fe337",);
    const SIGNATURE: &str = concat!(
        "89ea4a23d7f611af6dac3cce163090edec7a8814cdc77696d145da1001813154",
        "6b5533c38a664108f1105906661385485cea6a93be108cb5f1ed762a9514e0e801",
    );

    fn transaction() -> ProvenTransaction {
        miden_node_persistence::decode(&hex::decode(TX).unwrap()).unwrap()
    }

    #[test]
    fn result_v2_vector() {
        let tx = transaction();
        let record = hex::decode(RECORD).unwrap();
        let key = crate::storage_key::tests::operator_keys().remove(0);
        let output_commitment = DKG_OUTPUT.parse::<DkgOutputCommitment>().unwrap();
        assert_eq!(key.sealing_bundle().output_commitment(), output_commitment);
        let digest = commitment(CHAIN, &tx, &record, output_commitment);
        assert_eq!(hex::encode(miden_node_persistence::encode(&tx)), TX);
        assert_eq!(hex::encode(digest.to_bytes()), DIGEST);
        let signature = Signature::read_from_bytes(&hex::decode(SIGNATURE).unwrap()).unwrap();
        let processor_public_key =
            PublicKey::read_from_bytes(&hex::decode(PUBKEY).unwrap()).unwrap();
        let result = SignedPrivateRecord {
            output_commitment,
            record,
            signature,
            processor_public_key: processor_public_key.clone(),
        };
        let response = wire::ProcessPrivateTransactionResponse { result: Some(result.into()) };
        let bytes = response.encode_to_vec();
        let message = wire::ProcessPrivateTransactionResponse::decode(bytes.as_slice())
            .unwrap()
            .result
            .unwrap();
        for length in [0, 31, 33] {
            let mut wire = message.clone();
            wire.dkg_output_commitment.resize(length, 0);
            assert_matches!(
                SignedPrivateRecord::try_from(wire),
                Err(RecordVerificationError::CommitmentLength(actual)) if actual == length
            );
        }
        for signature in [None, Some(proto::primitives::Signature::default())] {
            let invalid = wire::SignedPrivateRecord { signature, ..message.clone() };
            assert_matches!(
                SignedPrivateRecord::try_from(invalid),
                Err(RecordVerificationError::InvalidSignature)
            );
        }
        let mut invalid = message.clone();
        invalid.processor_public_key = None;
        assert_matches!(
            SignedPrivateRecord::try_from(invalid.clone()),
            Err(RecordVerificationError::MissingProcessorKey)
        );
        invalid.processor_public_key = Some(proto::primitives::PublicKey::default());
        assert_matches!(
            SignedPrivateRecord::try_from(invalid),
            Err(RecordVerificationError::MalformedProcessorKey)
        );
        let result = SignedPrivateRecord::try_from(message).unwrap();
        let other = crate::storage_key::fixtures::other_shares();
        let trusted = std::slice::from_ref(&processor_public_key);
        assert_matches!(
            result.verify(&tx, trusted, CHAIN, &PrivateRecordSealer::from_operator_key(&other)),
            Err(RecordVerificationError::OutputMismatch { expected, received })
                if expected == other.sealing_bundle().output_commitment() && received == output_commitment
        );
        let mut tampered = result.clone();
        tampered.output_commitment = DkgOutputCommitment::from_bytes([0; 32]);
        assert_matches!(
            tampered.verify_integrity(&tx, CHAIN),
            Err(RecordVerificationError::InvalidSignature)
        );
        result
            .verify(
                &tx,
                &[processor_public_key],
                CHAIN,
                &PrivateRecordSealer::from_operator_key(&key),
            )
            .unwrap();
    }
    #[test]
    fn signed_record_checks_identity_and_canonical_encoding() {
        let tx = transaction();
        let key = crate::storage_key::tests::operator_keys().remove(0);
        let sealer = PrivateRecordSealer::from_operator_key(&key);
        let processor_key = SigningKey::read_from_bytes(&[3; 32]).unwrap();
        let writer = processor_key.public_key();
        let seal = |id, pk: &PublicKey| {
            miden_node_persistence::encode(
                &sealer
                    .seal(
                        &mut rand_core_06::OsRng,
                        PrivateRecordId::new(id, pk),
                        PrivateRecordContext::new(CHAIN, key.key_epoch(), id),
                        b"effects",
                    )
                    .unwrap(),
            )
        };
        let verify = |record: Vec<u8>| {
            let output_commitment = sealer.output_commitment();
            let signature = processor_key.sign(commitment(CHAIN, &tx, &record, output_commitment));
            SignedPrivateRecord {
                output_commitment,
                record,
                processor_public_key: processor_key.public_key(),
                signature,
            }
            .verify(
                &tx,
                &[processor_key.public_key()],
                CHAIN,
                &PrivateRecordSealer::from_operator_key(&key),
            )
        };
        for bytes in [
            seal(tx.id(), &SigningKey::new().public_key()),
            seal(TransactionId::from_raw(Word::empty()), &writer),
        ] {
            assert_matches!(verify(bytes), Err(RecordVerificationError::ContextMismatch));
        }
        let mut record = seal(tx.id(), &writer);
        // Unknown protobuf fields decode successfully but the canonical encoder drops them.
        record.extend_from_slice(&[0x78, 0x01]);
        assert!(miden_node_persistence::decode::<StoredPrivateRecord>(&record).is_ok());
        assert_matches!(verify(record), Err(RecordVerificationError::NonCanonicalRecord));
        assert_matches!(
            verify(vec![0xff]),
            Err(RecordVerificationError::DecodeRecord(
                miden_node_persistence::PersistenceError::Wire(_)
            ))
        );
    }
}
