use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use golden_ehtdh1::wire::{from_wire_bytes, to_wire_bytes};
use golden_ehtdh1::{Ciphertext, Combiner, DecryptionShare, SealingKey};
use golden_halo2curves::golden_group::Secp256k1GoldenGroup;
use miden_node_persistence::generated::private_record_file::Record;
use miden_node_persistence::generated::{PrivateRecordFile, PrivateRecordFileV1};
use miden_node_persistence::miden_protobuf::{ConversionError, DecodeMessageExt};
use miden_node_persistence::{PersistenceError, ProtobufValue};
use miden_protocol::Word;
use miden_protocol::crypto::dsa::ecdsa_k256_keccak::PublicKey;
use miden_protocol::transaction::TransactionId;
use miden_protocol::utils::serde::{Deserializable, DeserializationError, Serializable};
use rand_core_06::{CryptoRng, RngCore};
use zeroize::Zeroizing;

use crate::storage_key::EpochSetups;
use crate::{GoldenOperatorKey, GoldenSealingBundle, StorageKeyEpoch, StorageKeyPublicState};

/// Supported private record formats.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum PrivateRecordFormatVersion {
    /// Protobuf transaction effects encrypted with XChaCha20-Poly1305.
    V1 = 1,
}

impl PrivateRecordFormatVersion {
    /// Returns the version number used in storage and encrypted record contexts.
    pub const fn as_u32(self) -> u32 {
        self as u32
    }
}

impl TryFrom<u32> for PrivateRecordFormatVersion {
    type Error = PrivateRecordError;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::V1),
            other => Err(PrivateRecordError::UnsupportedFormat(other)),
        }
    }
}

const CONTEXT_DOMAIN_V1: &[u8] = b"miden-private-record-context-v1";
pub(crate) const CONTENT_KEY_BYTES: usize = 32;
const NONCE_BYTES: usize = 24;
const TAG_BYTES: usize = 16;
const VALIDATOR_ID_BYTES: usize = 33;

type StorageGroup = Secp256k1GoldenGroup;

/// Identifier for the chain that owns a private record.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct PrivateRecordChainId([u8; 32]);

impl PrivateRecordChainId {
    /// Creates a chain identifier from its canonical bytes.
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns the canonical chain identifier bytes.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Global identity of one validator's encrypted record for a transaction.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct PrivateRecordId {
    transaction_id: TransactionId,
    validator_id: [u8; VALIDATOR_ID_BYTES],
}

impl PrivateRecordId {
    /// Creates a record identity from a transaction and validator signing key.
    pub fn new(transaction_id: TransactionId, validator_public_key: &PublicKey) -> Self {
        let validator_id = validator_public_key
            .to_bytes()
            .try_into()
            .expect("validator public keys have a fixed canonical length");
        Self { transaction_id, validator_id }
    }

    /// Rebuilds a record identity from its canonical fields.
    pub fn from_parts(
        transaction_id: TransactionId,
        validator_id: [u8; VALIDATOR_ID_BYTES],
    ) -> Result<Self, PrivateRecordError> {
        PublicKey::read_from_bytes(&validator_id)
            .map_err(PrivateRecordError::InvalidValidatorId)?;
        Ok(Self { transaction_id, validator_id })
    }

    /// Returns the transaction identifier.
    pub const fn transaction_id(&self) -> TransactionId {
        self.transaction_id
    }

    /// Returns the processor signing public key stored in the validator ID field.
    pub const fn validator_id(&self) -> &[u8; VALIDATOR_ID_BYTES] {
        &self.validator_id
    }
}

/// Values bound to one private record and its Golden decryption shares.
///
/// The format version is part of the context, so both encryption layers authenticate it. A record
/// that holds one format cannot be read as another format.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PrivateRecordContext {
    chain_id: PrivateRecordChainId,
    key_epoch: StorageKeyEpoch,
    transaction_id: TransactionId,
    format_version: PrivateRecordFormatVersion,
}

impl PrivateRecordContext {
    /// Creates a context for a new record in the current format.
    pub const fn new(
        chain_id: PrivateRecordChainId,
        key_epoch: StorageKeyEpoch,
        transaction_id: TransactionId,
    ) -> Self {
        Self::with_format_version(
            chain_id,
            key_epoch,
            transaction_id,
            PrivateRecordFormatVersion::V1,
        )
    }

    /// Creates a context for a stored record in the given format.
    ///
    /// The caller must supply the version that the record was sealed with. A different version
    /// produces a context that fails to authenticate the record.
    pub const fn with_format_version(
        chain_id: PrivateRecordChainId,
        key_epoch: StorageKeyEpoch,
        transaction_id: TransactionId,
        format_version: PrivateRecordFormatVersion,
    ) -> Self {
        Self {
            chain_id,
            key_epoch,
            transaction_id,
            format_version,
        }
    }

    /// Returns the chain identifier.
    pub const fn chain_id(&self) -> PrivateRecordChainId {
        self.chain_id
    }

    /// Returns the storage key epoch.
    pub const fn key_epoch(&self) -> StorageKeyEpoch {
        self.key_epoch
    }

    /// Returns the transaction identifier.
    pub const fn transaction_id(&self) -> TransactionId {
        self.transaction_id
    }

    /// Returns the record format version.
    pub const fn format_version(&self) -> PrivateRecordFormatVersion {
        self.format_version
    }

    /// Returns the canonical context used by the record cipher and Golden.
    pub fn to_bytes(self) -> Vec<u8> {
        let transaction_id = self.transaction_id.as_word().to_bytes();
        let mut context = Vec::with_capacity(CONTEXT_DOMAIN_V1.len() + 3 * 32 + size_of::<u32>());
        context.extend_from_slice(CONTEXT_DOMAIN_V1);
        context.extend_from_slice(self.chain_id.as_bytes());
        context.extend_from_slice(self.key_epoch.as_bytes());
        context.extend_from_slice(&transaction_id);
        context.extend_from_slice(&self.format_version.as_u32().to_be_bytes());
        context
    }

    /// Parses a canonical schema version 1 context produced by [`Self::to_bytes`].
    ///
    /// Rejects any input whose domain tag, length, or format version differ from schema
    /// version 1, or whose transaction id is not canonical.
    pub fn try_from_bytes(bytes: &[u8]) -> Result<Self, PrivateRecordError> {
        let malformed = || PrivateRecordError::MalformedDecryptionContext;
        let (domain, rest) =
            bytes.split_at_checked(CONTEXT_DOMAIN_V1.len()).ok_or_else(malformed)?;
        let (chain_id, rest) = rest.split_at_checked(32).ok_or_else(malformed)?;
        let (key_epoch, rest) = rest.split_at_checked(32).ok_or_else(malformed)?;
        let (transaction_id, version) = rest.split_at_checked(32).ok_or_else(malformed)?;
        if domain != CONTEXT_DOMAIN_V1
            || version != PrivateRecordFormatVersion::V1.as_u32().to_be_bytes()
        {
            return Err(malformed());
        }
        let transaction_id = Word::read_from_bytes(transaction_id)
            .map(TransactionId::from_raw)
            .map_err(|_error| malformed())?;
        Ok(Self::new(
            PrivateRecordChainId::new(chain_id.try_into().expect("split yields 32 bytes")),
            StorageKeyEpoch::new(key_epoch.try_into().expect("split yields 32 bytes")),
            transaction_id,
        ))
    }
}

/// Exact record values that an operator must approve before issuing a share.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PrivateRecordShareRequest {
    record_id: PrivateRecordId,
    key_epoch: StorageKeyEpoch,
    context: Vec<u8>,
}

impl PrivateRecordShareRequest {
    /// Creates a request for one transaction, epoch, and canonical context.
    pub fn new(record_id: PrivateRecordId, key_epoch: StorageKeyEpoch, context: Vec<u8>) -> Self {
        Self { record_id, key_epoch, context }
    }

    /// Creates a request from one checked stored record.
    pub fn for_record(record: &StoredPrivateRecord) -> Self {
        let context = record.context();
        Self::new(record.record_id(), context.key_epoch(), context.to_bytes())
    }

    /// Returns the requested transaction identifier.
    pub const fn transaction_id(&self) -> TransactionId {
        self.record_id.transaction_id()
    }

    /// Returns the requested private-record identifier.
    pub const fn record_id(&self) -> PrivateRecordId {
        self.record_id
    }

    /// Returns the requested storage key epoch.
    pub const fn key_epoch(&self) -> StorageKeyEpoch {
        self.key_epoch
    }

    /// Returns the exact requested decryption context.
    pub fn context(&self) -> &[u8] {
        &self.context
    }
}

/// Public Golden key used to seal private records for one epoch.
#[derive(Clone, Debug)]
pub struct PrivateRecordSealer {
    output_commitment: crate::DkgOutputCommitment,
    key_epoch: StorageKeyEpoch,
    setup_context_id: [u8; 32],
    sealing_key: SealingKey<StorageGroup>,
}

impl PrivateRecordSealer {
    /// Creates a sealer from a validated operator key without copying its secret share.
    pub fn from_operator_key(operator_key: &GoldenOperatorKey) -> Self {
        Self::from_sealing_key(operator_key.sealing_bundle())
    }

    /// Creates a sealer using only the public setup for the storage epoch.
    pub fn from_sealing_key(bundle: &GoldenSealingBundle) -> Self {
        Self {
            output_commitment: bundle.output_commitment(),
            key_epoch: bundle.key_epoch(),
            setup_context_id: bundle.setup_context_id(),
            sealing_key: bundle.sealing_key().clone(),
        }
    }

    /// Returns the storage-key epoch used to seal records.
    pub fn key_epoch(&self) -> StorageKeyEpoch {
        self.key_epoch
    }

    /// Returns the commitment to the validated public DKG output.
    pub fn output_commitment(&self) -> crate::DkgOutputCommitment {
        self.output_commitment
    }

    /// Returns the setup context bound to sealed records.
    pub fn setup_context_id(&self) -> [u8; 32] {
        self.setup_context_id
    }

    /// Encrypts a record and wraps only its fresh content key with Golden.
    pub fn seal<R: RngCore + CryptoRng>(
        &self,
        rng: &mut R,
        record_id: PrivateRecordId,
        context: PrivateRecordContext,
        plaintext: &[u8],
    ) -> Result<StoredPrivateRecord, PrivateRecordError> {
        if context.key_epoch() != self.key_epoch {
            return Err(PrivateRecordError::KeyEpochMismatch);
        }
        if record_id.transaction_id() != context.transaction_id() {
            return Err(PrivateRecordError::RecordIdMismatch);
        }

        let context_bytes = context.to_bytes();
        let mut content_key = Zeroizing::new([0u8; CONTENT_KEY_BYTES]);
        let mut nonce = [0u8; NONCE_BYTES];
        rng.fill_bytes(content_key.as_mut());
        rng.fill_bytes(&mut nonce);

        let cipher = XChaCha20Poly1305::new_from_slice(content_key.as_ref())
            .map_err(|_| PrivateRecordError::RecordEncryption)?;
        let encrypted_record = cipher
            .encrypt(&XNonce::from(nonce), Payload { msg: plaintext, aad: &context_bytes })
            .map_err(|_| PrivateRecordError::RecordEncryption)?;
        let encrypted_record_key = self
            .sealing_key
            .seal_bytes_with_associated_data(rng, content_key.as_ref(), &context_bytes)
            .map_err(PrivateRecordError::ContentKeyEncryption)?;
        if encrypted_record_key.encrypted_payload.len() != CONTENT_KEY_BYTES {
            return Err(PrivateRecordError::InvalidEncryptedRecordKey);
        }

        Ok(StoredPrivateRecord {
            record_id,
            context,
            setup_context_id: self.setup_context_id,
            nonce,
            encrypted_record,
            encrypted_record_key: to_wire_bytes(&encrypted_record_key),
        })
    }
}

/// Public Golden setup used to verify shares and open private records.
#[derive(Clone, Debug)]
pub struct PrivateRecordCombiner {
    record_setups: EpochSetups,
    combiner: Combiner<StorageGroup>,
}

impl PrivateRecordCombiner {
    /// Creates a combiner from one validated operator key without copying its secret share.
    pub fn from_operator_key(operator_key: &GoldenOperatorKey) -> Result<Self, PrivateRecordError> {
        Self::from_public_state(operator_key.public_state())
    }

    /// Creates a combiner from authenticated public state for the current committee.
    pub fn from_public_state(public: &StorageKeyPublicState) -> Result<Self, PrivateRecordError> {
        let bundle = public.sealing_bundle();
        let combiner =
            Combiner::new(bundle.public_key_set().clone(), bundle.setup_context().clone())
                .map_err(PrivateRecordError::InvalidCombinerSetup)?;
        Ok(Self {
            record_setups: public.record_setups(),
            combiner,
        })
    }

    /// Verifies exact threshold share bytes and opens the private record.
    pub fn open(
        &self,
        request: &PrivateRecordShareRequest,
        record: &StoredPrivateRecord,
        share_bytes: &[Vec<u8>],
    ) -> Result<Zeroizing<Vec<u8>>, PrivateRecordError> {
        record.validate_share_request(
            request,
            self.record_setups.get(&request.key_epoch()).copied(),
        )?;
        let ciphertext = record.decode_encrypted_record_key()?;
        let shares = share_bytes
            .iter()
            .map(|bytes| {
                from_wire_bytes::<DecryptionShare<StorageGroup>>(bytes)
                    .map_err(PrivateRecordError::InvalidDecryptionShare)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let context = request.context();
        let content_key = Zeroizing::new(
            self.combiner
                .combine_exact_with_associated_data(&ciphertext, context, context, &shares)
                .map_err(PrivateRecordError::ShareCombination)?,
        );
        if content_key.len() != CONTENT_KEY_BYTES {
            return Err(PrivateRecordError::InvalidEncryptedRecordKey);
        }

        let cipher = XChaCha20Poly1305::new_from_slice(content_key.as_ref())
            .map_err(|_| PrivateRecordError::RecordDecryption)?;
        cipher
            .decrypt(
                &XNonce::from(*record.nonce()),
                Payload {
                    msg: record.encrypted_record(),
                    aad: context,
                },
            )
            .map(Zeroizing::new)
            .map_err(|_| PrivateRecordError::RecordDecryption)
    }
}

#[cfg(any(test, feature = "testing"))]
pub fn test_private_record_sealer(
    key_epoch: StorageKeyEpoch,
    setup_context_id: [u8; 32],
) -> PrivateRecordSealer {
    use golden_core::{GoldenGroup, GoldenScalar};
    use golden_halo2curves::golden_group::Secp256k1Scalar;

    let scalar = Secp256k1Scalar::from_u64(11).expect("test scalar is valid");
    PrivateRecordSealer {
        output_commitment: crate::DkgOutputCommitment::from_bytes(setup_context_id),
        key_epoch,
        setup_context_id,
        sealing_key: SealingKey::new(StorageGroup::mul_generator(&scalar))
            .expect("test sealing key is valid"),
    }
}

/// Database fields for one versioned private record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PrivateRecordStorageFields {
    /// Operational identity used to find and export the record.
    pub record_id: PrivateRecordId,
    /// Values bound into both encryption layers, including the record format version.
    pub context: PrivateRecordContext,
    /// Golden setup context identifier.
    pub setup_context_id: [u8; 32],
    /// Public record cipher nonce.
    pub nonce: Vec<u8>,
    /// Authenticated record ciphertext.
    pub encrypted_record: Vec<u8>,
    /// Canonical Golden ciphertext for the content key.
    pub encrypted_record_key: Vec<u8>,
}

/// Versioned encrypted private record stored by the validator.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoredPrivateRecord {
    record_id: PrivateRecordId,
    context: PrivateRecordContext,
    setup_context_id: [u8; 32],
    nonce: [u8; NONCE_BYTES],
    encrypted_record: Vec<u8>,
    encrypted_record_key: Vec<u8>,
}

impl StoredPrivateRecord {
    /// Rebuilds a record after validating its stored fields.
    pub fn from_storage_fields(
        fields: PrivateRecordStorageFields,
    ) -> Result<Self, PrivateRecordError> {
        let nonce = fields.nonce.try_into().map_err(|nonce: Vec<u8>| {
            PrivateRecordError::InvalidNonceLength { actual: nonce.len() }
        })?;
        if fields.encrypted_record.len() < TAG_BYTES {
            return Err(PrivateRecordError::InvalidRecordCiphertext);
        }
        if fields.record_id.transaction_id() != fields.context.transaction_id() {
            return Err(PrivateRecordError::RecordIdMismatch);
        }

        let record = Self {
            record_id: fields.record_id,
            context: fields.context,
            setup_context_id: fields.setup_context_id,
            nonce,
            encrypted_record: fields.encrypted_record,
            encrypted_record_key: fields.encrypted_record_key,
        };
        record.verify_encrypted_record_key()?;
        Ok(record)
    }

    /// Splits a checked record into the fields stored by the database.
    pub fn into_storage_fields(self) -> PrivateRecordStorageFields {
        PrivateRecordStorageFields {
            record_id: self.record_id,
            context: self.context,
            setup_context_id: self.setup_context_id,
            nonce: self.nonce.to_vec(),
            encrypted_record: self.encrypted_record,
            encrypted_record_key: self.encrypted_record_key,
        }
    }

    /// Returns the operational identity used to find and export this record.
    pub const fn record_id(&self) -> PrivateRecordId {
        self.record_id
    }

    /// Returns the values bound into both encryption layers.
    pub const fn context(&self) -> PrivateRecordContext {
        self.context
    }

    /// Returns the Golden setup context identifier.
    pub const fn setup_context_id(&self) -> &[u8; 32] {
        &self.setup_context_id
    }

    /// Returns the public record cipher nonce.
    pub const fn nonce(&self) -> &[u8; NONCE_BYTES] {
        &self.nonce
    }

    /// Returns the authenticated record ciphertext.
    pub fn encrypted_record(&self) -> &[u8] {
        &self.encrypted_record
    }

    /// Returns the canonical Golden ciphertext for the content key.
    pub fn encrypted_record_key(&self) -> &[u8] {
        &self.encrypted_record_key
    }

    /// Checks the canonical Golden content key ciphertext and its context.
    pub fn verify_encrypted_record_key(&self) -> Result<(), PrivateRecordError> {
        self.decode_encrypted_record_key().map(drop)
    }

    /// Decodes and checks the canonical Golden content key ciphertext.
    pub(crate) fn decode_encrypted_record_key(
        &self,
    ) -> Result<Ciphertext<StorageGroup>, PrivateRecordError> {
        let ciphertext: Ciphertext<StorageGroup> = from_wire_bytes(&self.encrypted_record_key)
            .map_err(PrivateRecordError::InvalidGoldenEncoding)?;
        if ciphertext.encrypted_payload.len() != CONTENT_KEY_BYTES {
            return Err(PrivateRecordError::InvalidEncryptedRecordKey);
        }
        ciphertext
            .verify_with_associated_data(&self.context.to_bytes())
            .map_err(PrivateRecordError::InvalidGoldenEncoding)?;
        Ok(ciphertext)
    }

    /// Checks the request against the record and its original sealing setup.
    pub(crate) fn validate_share_request(
        &self,
        request: &PrivateRecordShareRequest,
        setup_context_id: Option<[u8; 32]>,
    ) -> Result<(), PrivateRecordError> {
        if request.record_id() != self.record_id {
            return Err(PrivateRecordError::RecordIdMismatch);
        }
        if request.key_epoch() != self.context.key_epoch() {
            return Err(PrivateRecordError::KeyEpochMismatch);
        }
        if self.setup_context_id != setup_context_id.ok_or(PrivateRecordError::KeyEpochMismatch)? {
            return Err(PrivateRecordError::SetupContextMismatch);
        }
        if request.context() != self.context.to_bytes() {
            return Err(PrivateRecordError::DecryptionContextMismatch);
        }
        Ok(())
    }
}

impl ProtobufValue for StoredPrivateRecord {
    type Message = PrivateRecordFile;

    fn to_proto(&self) -> Self::Message {
        PrivateRecordFile {
            record: Some(Record::V1(PrivateRecordFileV1 {
                record_format_version: self.context.format_version().as_u32(),
                chain_id: self.context.chain_id().as_bytes().to_vec(),
                key_epoch: self.context.key_epoch().as_bytes().to_vec(),
                transaction_id: Some(self.context.transaction_id().into()),
                validator_id: self.record_id.validator_id().to_vec(),
                setup_context_id: self.setup_context_id.to_vec(),
                nonce: self.nonce.to_vec(),
                encrypted_record: self.encrypted_record.clone(),
                encrypted_record_key: self.encrypted_record_key.clone(),
            })),
        }
    }

    fn from_proto(message: Self::Message) -> Result<Self, PersistenceError> {
        fn fixed_bytes<const N: usize>(
            bytes: Vec<u8>,
            field: &str,
        ) -> Result<[u8; N], ConversionError> {
            bytes.try_into().map_err(|bytes: Vec<u8>| {
                ConversionError::message(format!(
                    "private record {field} has {} bytes, expected {N}",
                    bytes.len(),
                ))
            })
        }

        let Some(Record::V1(message)) = message.record else {
            return Err(ConversionError::message("private record file payload is missing").into());
        };

        let format_version = PrivateRecordFormatVersion::try_from(message.record_format_version)
            .map_err(ConversionError::new)?;
        let transaction_id = message
            .transaction_id
            .ok_or_else(|| ConversionError::message("private record transaction id is missing"))?
            .decode_and_verify()?;
        let record_id = PrivateRecordId::from_parts(
            transaction_id,
            fixed_bytes(message.validator_id, "validator id")?,
        )
        .map_err(ConversionError::new)?;
        Self::from_storage_fields(PrivateRecordStorageFields {
            record_id,
            context: PrivateRecordContext::with_format_version(
                PrivateRecordChainId::new(fixed_bytes(message.chain_id, "chain id")?),
                StorageKeyEpoch::new(fixed_bytes(message.key_epoch, "key epoch")?),
                transaction_id,
                format_version,
            ),
            setup_context_id: fixed_bytes(message.setup_context_id, "setup context id")?,
            nonce: message.nonce,
            encrypted_record: message.encrypted_record,
            encrypted_record_key: message.encrypted_record_key,
        })
        .map_err(|error| ConversionError::new(error).into())
    }
}

/// Error raised while sealing or reading a private record.
#[derive(Debug, thiserror::Error)]
pub enum PrivateRecordError {
    /// The request names a different epoch or the key has no setup for that epoch.
    #[error("private record key epoch does not match")]
    KeyEpochMismatch,
    /// The share request names a different private record.
    #[error("private record share request names a different record")]
    RecordIdMismatch,
    /// The validator identity is not a canonical signing public key.
    #[error("private record validator id is not a canonical signing public key")]
    InvalidValidatorId(#[source] DeserializationError),
    /// The operator and record name different Golden setups.
    #[error("private record Golden setup does not match the operator")]
    SetupContextMismatch,
    /// The request does not carry the record's exact canonical context.
    #[error("private record decryption context does not match the record")]
    DecryptionContextMismatch,
    /// The decryption context bytes are not a canonical schema version 1 context.
    #[error("private record decryption context is malformed")]
    MalformedDecryptionContext,
    /// The authenticated record cipher failed.
    #[error("failed to encrypt private record")]
    RecordEncryption,
    /// Golden failed to seal the content key.
    #[error("failed to encrypt private record content key")]
    ContentKeyEncryption(#[source] golden_ehtdh1::Error),
    /// The canonical Golden value could not be decoded or verified.
    #[error("invalid Golden content key ciphertext")]
    InvalidGoldenEncoding(#[source] golden_ehtdh1::Error),
    /// The public Golden setup cannot create a combiner.
    #[error("invalid Golden combiner setup")]
    InvalidCombinerSetup(#[source] golden_ehtdh1::Error),
    /// A canonical decryption share could not be decoded.
    #[error("invalid Golden decryption share")]
    InvalidDecryptionShare(#[source] golden_ehtdh1::Error),
    /// Golden could not issue a decryption share.
    #[error("failed to issue Golden decryption share")]
    ShareGeneration(#[source] golden_ehtdh1::Error),
    /// Golden rejected the provided share set.
    #[error("failed to combine Golden decryption shares")]
    ShareCombination(#[source] golden_ehtdh1::CombineError),
    /// The Golden ciphertext does not wrap a content key of the expected size.
    #[error("Golden ciphertext has the wrong content key size")]
    InvalidEncryptedRecordKey,
    /// The stored record format is not supported.
    #[error("unsupported private record format version {0}")]
    UnsupportedFormat(u32),
    /// The stored nonce has the wrong size.
    #[error("private record nonce has {actual} bytes, expected {NONCE_BYTES}")]
    InvalidNonceLength { actual: usize },
    /// The stored record ciphertext cannot contain an authentication tag.
    #[error("private record ciphertext is shorter than its authentication tag")]
    InvalidRecordCiphertext,
    /// The authenticated record cipher rejected the content key, context, or ciphertext.
    #[error("failed to decrypt private record")]
    RecordDecryption,
}

#[cfg(test)]
mod tests {
    use golden_ehtdh1::DecryptionShare;
    use miden_node_proto::generated as proto;
    use miden_protocol::Word;
    use miden_protocol::account::auth::AuthScheme;
    use miden_protocol::crypto::dsa::ecdsa_k256_keccak::SigningKey;
    use miden_protocol::testing::assembler::assemble_test_package;
    use miden_protocol::transaction::TransactionInputs;
    use miden_protocol::utils::serde::Deserializable;
    use miden_testing::{Auth, MockChainBuilder};
    use rand_chacha_03::ChaCha20Rng;
    use rand_chacha_03::rand_core::SeedableRng;

    use super::*;
    use crate::storage_key::tests::operator_keys;

    const CHAIN_ID: PrivateRecordChainId = PrivateRecordChainId::new([1; 32]);
    const EPOCH: StorageKeyEpoch = StorageKeyEpoch::new([2; 32]);

    fn transaction_id() -> TransactionId {
        TransactionId::from_raw(Word::from([4u32, 5, 6, 7]))
    }

    fn record_id(transaction_id: TransactionId) -> PrivateRecordId {
        record_id_for_validator(transaction_id, 7)
    }

    fn record_id_for_validator(
        transaction_id: TransactionId,
        validator_seed: u8,
    ) -> PrivateRecordId {
        let signer = SigningKey::read_from_bytes(&[validator_seed; 32]).unwrap();
        PrivateRecordId::new(transaction_id, &signer.public_key())
    }

    fn context() -> PrivateRecordContext {
        PrivateRecordContext::new(CHAIN_ID, EPOCH, transaction_id())
    }

    fn sealer() -> PrivateRecordSealer {
        test_private_record_sealer(EPOCH, [8; 32])
    }

    fn threshold_record(
        operator_key: &GoldenOperatorKey,
        transaction_id: TransactionId,
        seed: u8,
        plaintext: &[u8],
    ) -> StoredPrivateRecord {
        let context = PrivateRecordContext::new(CHAIN_ID, operator_key.key_epoch(), transaction_id);
        let mut rng = ChaCha20Rng::from_seed([seed; 32]);
        PrivateRecordSealer::from_operator_key(operator_key)
            .seal(&mut rng, record_id(transaction_id), context, plaintext)
            .unwrap()
    }

    fn issue_share(
        operator_key: &GoldenOperatorKey,
        request: &PrivateRecordShareRequest,
        record: &StoredPrivateRecord,
        seed: u8,
    ) -> Vec<u8> {
        let mut rng = ChaCha20Rng::from_seed([seed; 32]);
        operator_key.issue_private_record_share(&mut rng, request, record).unwrap()
    }

    fn transaction_inputs() -> TransactionInputs {
        let mut builder = MockChainBuilder::new();
        let account = builder
            .add_existing_wallet(Auth::BasicAuth { auth_scheme: AuthScheme::Falcon512Eidos })
            .unwrap();
        builder.build().unwrap().get_transaction_inputs(&account, &[], &[]).unwrap()
    }

    #[test]
    fn context_has_one_fixed_canonical_encoding() {
        let bytes = context().to_bytes();
        let transaction_id = transaction_id().as_word().to_bytes();

        assert_eq!(&bytes[..CONTEXT_DOMAIN_V1.len()], CONTEXT_DOMAIN_V1);
        assert_eq!(
            &bytes[CONTEXT_DOMAIN_V1.len()..CONTEXT_DOMAIN_V1.len() + 32],
            CHAIN_ID.as_bytes(),
        );
        assert_eq!(
            &bytes[CONTEXT_DOMAIN_V1.len() + 32..CONTEXT_DOMAIN_V1.len() + 64],
            EPOCH.as_bytes(),
        );
        assert_eq!(
            &bytes[CONTEXT_DOMAIN_V1.len() + 64..CONTEXT_DOMAIN_V1.len() + 96],
            transaction_id,
        );
        assert_eq!(&bytes[CONTEXT_DOMAIN_V1.len() + 96..], &1_u32.to_be_bytes());
    }

    #[test]
    fn context_parses_its_canonical_encoding_and_rejects_others() {
        let bytes = context().to_bytes();

        assert_eq!(PrivateRecordContext::try_from_bytes(&bytes).unwrap(), context());

        // Truncated, extended, wrong-domain, and wrong-version encodings are all rejected.
        let mut extended = bytes.clone();
        extended.push(0);
        let mut wrong_domain = bytes.clone();
        wrong_domain[0] ^= 1;
        let mut wrong_version = bytes.clone();
        *wrong_version.last_mut().unwrap() ^= 1;
        // A transaction id that is the right length but not canonical: an all-ones field element
        // exceeds the modulus.
        let mut wrong_transaction_id = bytes.clone();
        wrong_transaction_id[CONTEXT_DOMAIN_V1.len() + 64..CONTEXT_DOMAIN_V1.len() + 96].fill(0xff);

        let mut candidates = vec![
            bytes[..bytes.len() - 1].to_vec(),
            extended,
            wrong_domain,
            wrong_version,
            wrong_transaction_id,
        ];
        // Inputs too short for each successive field, so that every length check is exercised and
        // not just the trailing version comparison: nothing at all, then a partial domain tag,
        // chain id, key epoch, and transaction id.
        candidates.extend(
            [
                0,
                CONTEXT_DOMAIN_V1.len() - 1,
                CONTEXT_DOMAIN_V1.len() + 16,
                CONTEXT_DOMAIN_V1.len() + 48,
                CONTEXT_DOMAIN_V1.len() + 80,
            ]
            .map(|len| bytes[..len].to_vec()),
        );

        for candidate in candidates {
            assert!(
                matches!(
                    PrivateRecordContext::try_from_bytes(&candidate),
                    Err(PrivateRecordError::MalformedDecryptionContext),
                ),
                "a {}-byte context should not parse",
                candidate.len(),
            );
        }
    }

    #[test]
    fn seal_uses_a_fresh_key_and_nonce_and_wraps_only_the_key() {
        let plaintext = b"private transaction inputs";
        let mut expected_rng = ChaCha20Rng::from_seed([9; 32]);
        let mut expected_content_key = Zeroizing::new([0u8; CONTENT_KEY_BYTES]);
        let mut expected_nonce = [0u8; NONCE_BYTES];
        expected_rng.fill_bytes(expected_content_key.as_mut());
        expected_rng.fill_bytes(&mut expected_nonce);

        let mut rng = ChaCha20Rng::from_seed([9; 32]);
        let first = sealer()
            .seal(&mut rng, record_id(transaction_id()), context(), plaintext)
            .unwrap();
        let second = sealer()
            .seal(&mut rng, record_id(transaction_id()), context(), plaintext)
            .unwrap();

        assert_eq!(first.nonce(), &expected_nonce);
        assert_ne!(first.nonce(), second.nonce());
        assert_ne!(first.encrypted_record(), second.encrypted_record());
        assert_ne!(first.encrypted_record_key(), second.encrypted_record_key());
        assert_eq!(first.encrypted_record().len(), plaintext.len() + TAG_BYTES);
        assert_eq!(first.context(), context());
        assert_eq!(first.setup_context_id(), &[8; 32]);

        let cipher = XChaCha20Poly1305::new_from_slice(expected_content_key.as_ref()).unwrap();
        let opened = cipher
            .decrypt(
                &XNonce::from(*first.nonce()),
                Payload {
                    msg: first.encrypted_record(),
                    aad: &context().to_bytes(),
                },
            )
            .unwrap();
        assert_eq!(opened, plaintext);
        assert!(
            cipher
                .decrypt(
                    &XNonce::from(*first.nonce()),
                    Payload {
                        msg: first.encrypted_record(),
                        aad: b"wrong context",
                    },
                )
                .is_err(),
        );

        let encrypted_record_key = first.decode_encrypted_record_key().unwrap();
        assert_eq!(encrypted_record_key.encrypted_payload.len(), CONTENT_KEY_BYTES);
        assert_eq!(encrypted_record_key.associated_data(), context().to_bytes());
    }

    #[test]
    fn storage_fields_round_trip() {
        let mut rng = ChaCha20Rng::from_seed([12; 32]);
        let expected = sealer()
            .seal(&mut rng, record_id(transaction_id()), context(), b"record")
            .unwrap();

        let actual =
            StoredPrivateRecord::from_storage_fields(expected.clone().into_storage_fields())
                .unwrap();

        assert_eq!(actual, expected);
        let bytes = miden_node_persistence::encode(&expected);
        assert_eq!(
            miden_node_persistence::decode::<StoredPrivateRecord>(&bytes).unwrap(),
            expected
        );
    }

    #[test]
    fn private_record_file_round_trips_with_versioned_payload() {
        let mut rng = ChaCha20Rng::from_seed([12; 32]);
        let record = sealer()
            .seal(&mut rng, record_id(transaction_id()), context(), b"record")
            .unwrap();

        let bytes = miden_node_persistence::encode(&record);
        assert_eq!(bytes.first().copied(), Some(0x0a));
        assert_eq!(miden_node_persistence::decode::<StoredPrivateRecord>(&bytes).unwrap(), record);
    }

    #[test]
    fn private_record_bundle_rejects_invalid_fields() {
        use miden_node_persistence::ProtobufValue;
        use miden_node_persistence::prost::Message;
        let mut rng = ChaCha20Rng::from_seed([12; 32]);
        let record = sealer()
            .seal(&mut rng, record_id(transaction_id()), context(), b"record")
            .unwrap();
        assert!(miden_node_persistence::decode::<StoredPrivateRecord>(&[]).is_err());
        assert!(miden_node_persistence::decode::<StoredPrivateRecord>(&[0xff]).is_err());
        let Some(Record::V1(valid)) = record.to_proto().record else {
            unreachable!("the codec writes a v1 private record file")
        };
        let mutations: &[fn(&mut PrivateRecordFileV1)] = &[
            |message| message.chain_id.pop().map(drop).unwrap(),
            |message| message.key_epoch.clear(),
            |message| message.transaction_id = None,
            |message| {
                message.transaction_id =
                    Some(miden_node_proto::generated::transaction::TransactionId::default());
            },
            |message| {
                message.transaction_id =
                    Some(TransactionId::from_raw(Word::from([99u32; 4])).into());
            },
            |message| message.validator_id.fill(0),
            |message| message.validator_id.clear(),
            |message| message.setup_context_id.clear(),
            |message| message.nonce.clear(),
            |message| message.encrypted_record.truncate(TAG_BYTES - 1),
            |message| message.encrypted_record_key.pop().map(drop).unwrap(),
            |message| message.chain_id[0] ^= 1,
            |message| message.key_epoch[0] ^= 1,
        ];
        for mutate in mutations {
            let mut message = valid.clone();
            mutate(&mut message);
            let message = PrivateRecordFile { record: Some(Record::V1(message)) };
            assert!(
                miden_node_persistence::decode::<StoredPrivateRecord>(&message.encode_to_vec())
                    .is_err()
            );
        }
    }

    #[test]
    fn private_record_file_rejects_missing_payload_and_unsupported_record_format() {
        use miden_node_persistence::ProtobufValue;
        use miden_node_persistence::prost::Message;
        let mut rng = ChaCha20Rng::from_seed([13; 32]);
        let record = sealer()
            .seal(&mut rng, record_id(transaction_id()), context(), b"record")
            .unwrap();
        assert!(miden_node_persistence::decode::<StoredPrivateRecord>(&[]).is_err());
        assert!(miden_node_persistence::decode::<StoredPrivateRecord>(&[0x12, 0]).is_err());
        for version in [0, 2, u32::MAX] {
            let mut message = record.to_proto();
            let Some(Record::V1(payload)) = message.record.as_mut() else {
                unreachable!("the codec writes a v1 private record file")
            };
            payload.record_format_version = version;
            assert!(
                miden_node_persistence::decode::<StoredPrivateRecord>(&message.encode_to_vec())
                    .is_err()
            );
        }
    }

    #[test]
    fn storage_fields_reject_invalid_metadata() {
        let mut rng = ChaCha20Rng::from_seed([13; 32]);
        let record = sealer()
            .seal(&mut rng, record_id(transaction_id()), context(), b"record")
            .unwrap();

        let mut wrong_nonce = record.clone().into_storage_fields();
        wrong_nonce.nonce.pop();
        assert!(matches!(
            StoredPrivateRecord::from_storage_fields(wrong_nonce),
            Err(PrivateRecordError::InvalidNonceLength { actual: 23 }),
        ));

        let mut short_ciphertext = record.into_storage_fields();
        short_ciphertext.encrypted_record.truncate(TAG_BYTES - 1);
        assert!(matches!(
            StoredPrivateRecord::from_storage_fields(short_ciphertext),
            Err(PrivateRecordError::InvalidRecordCiphertext),
        ));
    }

    #[test]
    fn seal_rejects_a_different_epoch() {
        let mut rng = ChaCha20Rng::from_seed([11; 32]);
        let wrong_context =
            PrivateRecordContext::new(CHAIN_ID, StorageKeyEpoch::new([99; 32]), transaction_id());

        assert!(matches!(
            sealer().seal(&mut rng, record_id(transaction_id()), wrong_context, b"record",),
            Err(PrivateRecordError::KeyEpochMismatch),
        ));
    }

    #[test]
    fn independent_writers_with_same_inputs_produce_distinct_ciphertexts() {
        let operator_keys = operator_keys();
        let transaction_id = transaction_id();
        let plaintext = miden_node_persistence::encode(&transaction_inputs());
        let context =
            PrivateRecordContext::new(CHAIN_ID, operator_keys[0].key_epoch(), transaction_id);
        let first_record_id = record_id_for_validator(transaction_id, 7);
        let second_record_id = record_id_for_validator(transaction_id, 8);
        let mut first_rng = ChaCha20Rng::from_seed([31; 32]);
        let mut second_rng = ChaCha20Rng::from_seed([32; 32]);

        assert_eq!(operator_keys[0].sealing_key(), operator_keys[1].sealing_key());
        assert_ne!(first_record_id, second_record_id);

        let first = PrivateRecordSealer::from_operator_key(&operator_keys[0])
            .seal(&mut first_rng, first_record_id, context, &plaintext)
            .unwrap();
        let second = PrivateRecordSealer::from_operator_key(&operator_keys[1])
            .seal(&mut second_rng, second_record_id, context, &plaintext)
            .unwrap();

        assert_eq!(first.context(), second.context());
        assert_eq!(
            first.decode_encrypted_record_key().unwrap().associated_data(),
            second.decode_encrypted_record_key().unwrap().associated_data(),
        );
        assert_ne!(first.nonce(), second.nonce());
        assert_ne!(first.encrypted_record(), second.encrypted_record());
        assert_ne!(first.encrypted_record_key(), second.encrypted_record_key());
    }

    #[test]
    fn two_of_three_canonical_shares_open_a_record_sealed_with_the_public_bundle() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../scripts/testdata/insecure-storage-key");
        let operator_keys = [1, 2, 3].map(|index| {
            let bytes = Zeroizing::new(
                fs_err::read(dir.join(format!("validator-{index}/storage-key.bundle"))).unwrap(),
            );
            crate::EncodedGoldenOperatorKey::from_bytes(&bytes).unwrap().decode().unwrap()
        });
        let inputs = transaction_inputs();
        let plaintext = miden_node_persistence::encode(&inputs);
        let bytes = fs_err::read(dir.join("sealing-key-v1.bundle")).unwrap();
        let (exported, expected) = operator_keys[0].export_sealing_bundle();
        let bundle = crate::EncodedGoldenSealingBundle::from_bytes(&bytes)
            .unwrap()
            .decode(expected)
            .unwrap();
        assert_eq!(bundle.encode().to_bytes(), bytes);
        assert_eq!(exported.to_bytes(), bytes);
        let context = PrivateRecordContext::new(CHAIN_ID, bundle.key_epoch(), transaction_id());
        let mut rng = ChaCha20Rng::from_seed([20; 32]);
        let original = PrivateRecordSealer::from_sealing_key(&bundle)
            .seal(&mut rng, record_id(transaction_id()), context, &plaintext)
            .unwrap();
        let record: StoredPrivateRecord =
            miden_node_persistence::decode(&miden_node_persistence::encode(&original)).unwrap();
        let request = PrivateRecordShareRequest::for_record(&record);

        let shares = [
            issue_share(&operator_keys[0], &request, &record, 22),
            issue_share(&operator_keys[1], &request, &record, 23),
        ];
        for bytes in &shares {
            let share = from_wire_bytes::<DecryptionShare<StorageGroup>>(bytes).unwrap();
            assert_eq!(to_wire_bytes(&share), *bytes);
        }

        let opened = PrivateRecordCombiner::from_operator_key(&operator_keys[2])
            .unwrap()
            .open(&request, &record, &shares)
            .unwrap();
        assert_eq!(miden_node_persistence::decode::<TransactionInputs>(&opened).unwrap(), inputs);
    }

    #[test]
    fn private_effects_roundtrip_preserves_logs_and_code_patch() {
        use miden_node_persistence::prost::Message;
        use miden_protocol::Word;
        use miden_protocol::account::AccountPatch;
        use miden_protocol::transaction::{
            LogTopic,
            TransactionCodePatch,
            TransactionEffects,
            TransactionLog,
            TransactionLogs,
        };

        let inputs = transaction_inputs();
        let package = assemble_test_package(
            "private-record-patch",
            "test::private_record_patch",
            "pub proc entry push.1 drop end",
        );
        let mast = package.mast_forest().clone();
        let patch = TransactionCodePatch::new(mast).unwrap();
        let logs = TransactionLogs::new(vec![
            TransactionLog::new(
                inputs.account().id(),
                LogTopic::from_name("private-record-test"),
                vec![Word::from([42_u32; 4])],
            )
            .unwrap(),
        ])
        .unwrap();
        let effects = TransactionEffects::builder()
            .initial_state_commitment(inputs.account().to_commitment())
            .final_state_commitment(inputs.account().to_commitment())
            .account_patch(
                AccountPatch::new(
                    inputs.account().id(),
                    miden_protocol::account::AccountStoragePatch::default(),
                    miden_protocol::account::AccountVaultPatch::default(),
                    miden_protocol::account::AccountCodePatch::default(),
                    None,
                )
                .unwrap(),
            )
            .input_notes(miden_protocol::transaction::InputNotes::default())
            .output_notes(miden_protocol::transaction::RawOutputNotes::new(vec![]).unwrap())
            .ref_block_number(inputs.ref_block())
            .ref_block_commitment(inputs.block_header().commitment())
            .expiration_block_num(inputs.ref_block().child())
            .logs(logs)
            .code_patch(patch)
            .build();
        let bytes = proto::transaction::TransactionEffects::from(&effects).encode_to_vec();
        let keys = operator_keys();
        let original = threshold_record(&keys[0], effects.transaction_id(), 20, &bytes);
        let record: StoredPrivateRecord =
            miden_node_persistence::decode(&miden_node_persistence::encode(&original)).unwrap();
        let request = PrivateRecordShareRequest::for_record(&record);
        let shares = [
            issue_share(&keys[0], &request, &record, 22),
            issue_share(&keys[1], &request, &record, 23),
        ];
        let plaintext = PrivateRecordCombiner::from_operator_key(&keys[2])
            .unwrap()
            .open(&request, &record, &shares)
            .unwrap();
        let decoded = proto::transaction::TransactionEffects::decode(plaintext.as_slice())
            .unwrap()
            .decode_and_verify()
            .unwrap();
        assert_eq!(decoded.transaction_id(), effects.transaction_id());
        assert_eq!(decoded.logs(), effects.logs());
        assert_eq!(decoded.code_patch(), effects.code_patch());
    }

    #[test]
    fn shares_for_independently_sealed_records_do_not_combine() {
        let operator_keys = operator_keys();
        let plaintext = miden_node_persistence::encode(&transaction_inputs());
        let first_record = threshold_record(&operator_keys[0], transaction_id(), 31, &plaintext);
        let second_record = threshold_record(&operator_keys[0], transaction_id(), 32, &plaintext);
        assert_ne!(first_record.encrypted_record_key(), second_record.encrypted_record_key(),);

        let first_request = PrivateRecordShareRequest::for_record(&first_record);
        let second_request = PrivateRecordShareRequest::for_record(&second_record);
        assert_eq!(first_request, second_request);
        let shares = [
            issue_share(&operator_keys[0], &first_request, &first_record, 33),
            issue_share(&operator_keys[1], &second_request, &second_record, 34),
        ];

        let result = PrivateRecordCombiner::from_operator_key(&operator_keys[2]).unwrap().open(
            &first_request,
            &first_record,
            &shares,
        );
        assert!(matches!(result, Err(PrivateRecordError::ShareCombination(_))));
    }

    #[test]
    fn share_requests_bind_record_epoch_context_and_setup() {
        let operator_keys = operator_keys();
        let record = threshold_record(&operator_keys[0], transaction_id(), 24, b"record");
        let request = PrivateRecordShareRequest::for_record(&record);

        let wrong_transaction = PrivateRecordShareRequest::new(
            record_id(TransactionId::from_raw(Word::from([99u32; 4]))),
            request.key_epoch(),
            request.context().to_vec(),
        );
        let mut rng = ChaCha20Rng::from_seed([25; 32]);
        assert!(matches!(
            operator_keys[0].issue_private_record_share(&mut rng, &wrong_transaction, &record,),
            Err(PrivateRecordError::RecordIdMismatch),
        ));

        let wrong_epoch = PrivateRecordShareRequest::new(
            request.record_id(),
            StorageKeyEpoch::new([99; 32]),
            request.context().to_vec(),
        );
        assert!(matches!(
            operator_keys[0].issue_private_record_share(&mut rng, &wrong_epoch, &record,),
            Err(PrivateRecordError::KeyEpochMismatch),
        ));

        let mut wrong_context_bytes = request.context().to_vec();
        wrong_context_bytes[0] ^= 1;
        let wrong_context = PrivateRecordShareRequest::new(
            request.record_id(),
            request.key_epoch(),
            wrong_context_bytes,
        );
        assert!(matches!(
            operator_keys[0].issue_private_record_share(&mut rng, &wrong_context, &record,),
            Err(PrivateRecordError::DecryptionContextMismatch),
        ));

        let mut wrong_setup_fields = record.into_storage_fields();
        wrong_setup_fields.setup_context_id = [99; 32];
        let wrong_setup = StoredPrivateRecord::from_storage_fields(wrong_setup_fields).unwrap();
        assert!(matches!(
            operator_keys[0].issue_private_record_share(&mut rng, &request, &wrong_setup,),
            Err(PrivateRecordError::SetupContextMismatch),
        ));
    }

    #[test]
    fn combiner_rejects_bad_shares_and_damaged_ciphertext() {
        let operator_keys = operator_keys();
        let record = threshold_record(&operator_keys[0], transaction_id(), 26, b"record A");
        let request = PrivateRecordShareRequest::for_record(&record);
        let other_record = threshold_record(
            &operator_keys[0],
            TransactionId::from_raw(Word::from([8u32, 9, 10, 11])),
            27,
            b"record B",
        );
        let other_request = PrivateRecordShareRequest::for_record(&other_record);
        let first = issue_share(&operator_keys[0], &request, &record, 28);
        let second = issue_share(&operator_keys[1], &request, &record, 29);
        let mixed = issue_share(&operator_keys[1], &other_request, &other_record, 30);
        let combiner = PrivateRecordCombiner::from_operator_key(&operator_keys[2]).unwrap();

        assert!(matches!(
            combiner.open(&request, &record, std::slice::from_ref(&first)),
            Err(PrivateRecordError::ShareCombination(_)),
        ));
        assert!(matches!(
            combiner.open(&request, &record, &[first.clone(), first.clone()]),
            Err(PrivateRecordError::ShareCombination(_)),
        ));
        assert!(matches!(
            combiner.open(&request, &record, &[vec![0], second.clone()]),
            Err(PrivateRecordError::InvalidDecryptionShare(_)),
        ));
        assert!(matches!(
            combiner.open(&request, &record, &[first.clone(), mixed]),
            Err(PrivateRecordError::ShareCombination(_)),
        ));

        let mut damaged_message = miden_node_persistence::ProtobufValue::to_proto(&record);
        let Some(Record::V1(payload)) = damaged_message.record.as_mut() else {
            unreachable!("the codec writes a v1 private record file")
        };
        payload.encrypted_record[0] ^= 1;
        let damaged = <StoredPrivateRecord as miden_node_persistence::ProtobufValue>::from_proto(
            damaged_message,
        )
        .unwrap();
        assert!(matches!(
            combiner.open(&request, &damaged, &[first, second]),
            Err(PrivateRecordError::RecordDecryption),
        ));
    }
}
