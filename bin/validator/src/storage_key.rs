use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::Cursor;

use golden_core::{GoldenGroup, ParticipantIndex, TranscriptBuilder};
use golden_ehtdh1::wire::{from_wire_bytes, to_wire_bytes};
use golden_ehtdh1::{
    Ciphertext,
    PublicKeySet,
    SealingKey,
    SecretShare,
    SetupContext,
    UnsealingShare,
    derive_context_session_id,
};
use golden_halo2curves::golden_group::Secp256k1GoldenGroup;
use miden_protocol::utils::serde::{
    ByteReader,
    ByteWriter,
    Deserializable,
    DeserializationError,
    Serializable,
};
use rand_core_06::{CryptoRng, RngCore};
use zeroize::Zeroizing;

use crate::private_record::CONTENT_KEY_BYTES;
use crate::{PrivateRecordError, PrivateRecordShareRequest, StoredPrivateRecord};

pub(crate) mod reshare;
pub use reshare::StorageKeyPredecessor;

pub(crate) type EpochSetups = BTreeMap<StorageKeyEpoch, [u8; 32]>;

/// Public metadata retained across accepted rotations.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct ReshareHistory {
    // Each prior setup records its root and the number of recipients when it was created. Exactly
    // one epoch came from initial DKG and has no VESS registrations.
    setups: BTreeMap<StorageKeyEpoch, ([u8; 32], u32)>,
    recipient_keys: BTreeSet<[u8; 33]>,
    commitment: [u8; 32],
}

impl ReshareHistory {
    /// Binds the accepted setup to the exact public history. The trusted operator bundle and the
    /// independently distributed public state anchor this value.
    fn commitment_for(&self, setup: &SetupContext) -> [u8; 32] {
        let mut transcript =
            TranscriptBuilder::with_prefix(b"miden-validator-reshare-v1", b"history");
        transcript.bytes(b"setup", &setup.root());
        transcript.bytes(b"epochs", &self.setups.to_bytes());
        transcript.bytes(b"recipients", &self.recipient_keys.to_bytes());
        transcript.root()
    }

    /// Each transition adds a key and a zero registration per incoming validator.
    fn validate(&self, setup: &SetupContext) -> Result<(), GoldenOperatorKeyError> {
        if self.setups.is_empty() {
            return Ok(());
        }
        let mut initial = 0;
        let mut recipients = setup.participants.len() as u64;
        for (_, count) in self.setups.values() {
            if *count == 0 {
                initial += 1;
            }
            recipients += u64::from(*count);
        }
        if initial != 1 {
            return Err(StorageKeyHistoryError::InitialEpochs { actual: initial }.into());
        }
        let actual = self.recipient_keys.len() as u64;
        if recipients * 2 != actual {
            return Err(
                StorageKeyHistoryError::RecipientKeys { expected: recipients * 2, actual }.into()
            );
        }
        let expected = self.commitment_for(setup);
        if self.commitment != expected {
            return Err(
                StorageKeyHistoryError::Commitment { expected, actual: self.commitment }.into()
            );
        }
        Ok(())
    }
}

impl Serializable for ReshareHistory {
    fn write_into<W: ByteWriter>(&self, target: &mut W) {
        self.setups.write_into(target);
        self.recipient_keys.write_into(target);
        if !self.setups.is_empty() {
            target.write_bytes(&self.commitment);
        }
    }
}

impl Deserializable for ReshareHistory {
    fn read_from<R: ByteReader>(source: &mut R) -> Result<Self, DeserializationError> {
        let setups = BTreeMap::<StorageKeyEpoch, ([u8; 32], u32)>::read_from(source)?;
        let maximum = golden_vess::params::MAX_RECIPIENTS;
        for (epoch, (_, count)) in &setups {
            if *count as usize > maximum {
                return Err(DeserializationError::InvalidValue(format!(
                    "epoch {} has {count} historical recipients, maximum {maximum}",
                    hex::encode(epoch.as_bytes())
                )));
            }
        }
        let recipient_keys = BTreeSet::<[u8; 33]>::read_from(source)?;
        if !recipient_keys.len().is_multiple_of(2)
            || setups.is_empty() != recipient_keys.is_empty()
            || recipient_keys.len() / 2 < setups.len()
        {
            return Err(DeserializationError::InvalidValue(
                "incomplete storage key history".into(),
            ));
        }
        for bytes in &recipient_keys {
            let key = StorageGroup::decode_element(bytes).map_err(|_| {
                DeserializationError::InvalidValue("invalid historical VESS recipient".into())
            })?;
            if bool::from(StorageGroup::is_identity(&key))
                || StorageGroup::encode_element(&key) != *bytes
            {
                return Err(DeserializationError::InvalidValue(
                    "invalid historical VESS recipient".into(),
                ));
            }
        }
        let commitment = if setups.is_empty() {
            [0; 32]
        } else {
            source.read_array()?
        };
        Ok(Self { setups, recipient_keys, commitment })
    }
}

/// Golden group used for validator storage keys.
type StorageGroup = Secp256k1GoldenGroup;

/// Identifier for one version of the validator storage key.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct StorageKeyEpoch([u8; 32]);

impl StorageKeyEpoch {
    /// Creates a storage key epoch from its canonical bytes.
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Parses exactly 32 epoch bytes from hexadecimal text.
    pub fn from_hex(encoded: impl AsRef<[u8]>) -> Result<Self, hex::FromHexError> {
        let mut bytes = [0; 32];
        hex::decode_to_slice(encoded, &mut bytes)?;
        Ok(Self(bytes))
    }

    /// Returns the canonical epoch bytes.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Serializable for StorageKeyEpoch {
    fn write_into<W: ByteWriter>(&self, target: &mut W) {
        target.write_bytes(&self.0);
    }
}

impl Deserializable for StorageKeyEpoch {
    fn read_from<R: ByteReader>(source: &mut R) -> Result<Self, DeserializationError> {
        Ok(Self(source.read_array()?))
    }
}

/// Original DKG bundle fields. Reshared bundles also require their history.
type InitialBundleParts = (StorageKeyEpoch, Vec<u8>, Vec<u8>, Zeroizing<Vec<u8>>);

/// Encoded epoch, public setup, public key set, and private share for one validator.
///
/// Encoded values can contain inconsistent key material. [`Self::decode`] checks their consistency
/// before constructing an operator key.
pub struct EncodedGoldenOperatorKey {
    key_epoch: StorageKeyEpoch,
    setup_context: Vec<u8>,
    public_key_set: Vec<u8>,
    secret_share: Zeroizing<Vec<u8>>,
    previous: ReshareHistory,
}

impl fmt::Debug for EncodedGoldenOperatorKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EncodedGoldenOperatorKey")
            .field("key_epoch", &self.key_epoch)
            .field("previous", &self.previous.setups.len())
            .field("setup_context_bytes", &self.setup_context.len())
            .field("public_key_set_bytes", &self.public_key_set.len())
            .field("secret_share", &"<redacted>")
            .finish()
    }
}

impl EncodedGoldenOperatorKey {
    const BUNDLE_HEADER: &[u8] = b"miden-validator-storage-key\x01";
    const RESHARED_HEADER: &[u8] = b"miden-validator-storage-key\x04";

    /// Encodes the version header and epoch, followed by the setup context, public key set, and
    /// secret share. Each Golden wire value has a little-endian `u32` byte-length prefix.
    ///
    /// Reshared bundles carry previous setup roots, committee sizes, recipient keys and
    /// the history commitment before the wire values. The output contains the private share, so its buffer is cleared on drop.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut bytes = Zeroizing::new(Vec::new());
        let header = if self.previous.setups.is_empty() {
            Self::BUNDLE_HEADER
        } else {
            Self::RESHARED_HEADER
        };
        bytes.extend_from_slice(header);
        bytes.extend_from_slice(self.key_epoch.as_bytes());
        if !self.previous.setups.is_empty() {
            self.previous.write_into(&mut *bytes);
        }
        for value in [&self.setup_context, &self.public_key_set, &*self.secret_share] {
            let length = u32::try_from(value.len()).expect("storage key field must fit in u32");
            bytes.write_u32(length);
            bytes.extend_from_slice(value);
        }
        bytes
    }

    /// Parses one complete versioned bundle and rejects unknown formats, truncated values, and
    /// trailing bytes.
    ///
    /// Valid framing does not guarantee consistent key material. Call [`Self::decode`] before
    /// using the bundle as an operator key.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, DeserializationError> {
        let mut source = Cursor::new(bytes);
        let header = source.read_slice(Self::BUNDLE_HEADER.len())?;
        if header != Self::BUNDLE_HEADER && header != Self::RESHARED_HEADER {
            return Err(DeserializationError::InvalidValue(
                "unsupported storage key bundle format".into(),
            ));
        }
        let reshared = header == Self::RESHARED_HEADER;
        let key_epoch = StorageKeyEpoch::read_from(&mut source)?;
        let previous = if reshared {
            let start = source.position() as usize;
            let history = ReshareHistory::read_from(&mut source)?;
            if bytes[start..source.position() as usize] != history.to_bytes() {
                return Err(DeserializationError::InvalidValue(
                    "noncanonical storage key history".into(),
                ));
            }
            if history.setups.is_empty() || history.setups.contains_key(&key_epoch) {
                return Err(DeserializationError::InvalidValue(
                    "invalid storage key history".into(),
                ));
            }
            history
        } else {
            ReshareHistory::default()
        };
        let mut values = [Vec::new(), Vec::new(), Vec::new()];
        for value in &mut values {
            let length = source.read_u32()? as usize;
            *value = source.read_slice(length)?.to_vec();
        }
        let [setup_context, public_key_set, secret_share] = values;
        let mut bundle = Self::new(key_epoch, setup_context, public_key_set, secret_share);
        bundle.previous = previous;
        if source.has_more_bytes() {
            return Err(DeserializationError::InvalidValue(
                "storage key bundle contains trailing bytes".into(),
            ));
        }
        Ok(bundle)
    }

    /// Collects the epoch and encoded Golden values into a storage-key bundle.
    pub fn new(
        key_epoch: StorageKeyEpoch,
        setup_context: Vec<u8>,
        public_key_set: Vec<u8>,
        secret_share: Vec<u8>,
    ) -> Self {
        Self {
            key_epoch,
            setup_context,
            public_key_set,
            secret_share: Zeroizing::new(secret_share),
            previous: ReshareHistory::default(),
        }
    }

    /// Extracts initial DKG material. Returns the intact bundle if it also contains rotation
    /// history.
    pub fn into_parts(self) -> Result<InitialBundleParts, Box<Self>> {
        if !self.previous.setups.is_empty() {
            return Err(Box::new(self));
        }
        Ok((self.key_epoch, self.setup_context, self.public_key_set, self.secret_share))
    }

    /// Decodes and validates the operator key.
    pub fn decode(self) -> Result<GoldenOperatorKey, GoldenOperatorKeyError> {
        let setup_context = from_wire_bytes(&self.setup_context).map_err(|source| {
            GoldenOperatorKeyError::InvalidWireValue { field: "setup context", source }
        })?;
        let public_key_set = from_wire_bytes(&self.public_key_set).map_err(|source| {
            GoldenOperatorKeyError::InvalidWireValue { field: "public key set", source }
        })?;
        let secret_share = from_wire_bytes(&self.secret_share).map_err(|source| {
            GoldenOperatorKeyError::InvalidWireValue { field: "secret share", source }
        })?;

        let mut key =
            GoldenOperatorKey::new(self.key_epoch, setup_context, public_key_set, secret_share)?;
        self.previous.validate(&key.setup_context)?;
        key.previous = self.previous;
        Ok(key)
    }
}

/// Validated Golden material held by one validator operator.
pub struct GoldenOperatorKey {
    key_epoch: StorageKeyEpoch,
    setup_context: SetupContext,
    public_key_set: PublicKeySet<StorageGroup>,
    secret_share: Zeroizing<SecretShare<StorageGroup>>,
    previous: ReshareHistory,
    sealing_key: SealingKey<StorageGroup>,
}

impl fmt::Debug for GoldenOperatorKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("GoldenOperatorKey")
            .field("key_epoch", &self.key_epoch)
            .field("previous", &self.previous.setups.len())
            .field("setup_context", &self.setup_context)
            .field("public_key_set", &self.public_key_set)
            .field("secret_share", &"<redacted>")
            .field("sealing_key", &self.sealing_key)
            .finish()
    }
}

impl GoldenOperatorKey {
    /// Creates an operator key after checking its public and private material.
    pub fn new(
        key_epoch: StorageKeyEpoch,
        setup_context: SetupContext,
        public_key_set: PublicKeySet<StorageGroup>,
        secret_share: SecretShare<StorageGroup>,
    ) -> Result<Self, GoldenOperatorKeyError> {
        if setup_context.backend_id != StorageGroup::BACKEND_ID {
            return Err(GoldenOperatorKeyError::BackendMismatch {
                expected: StorageGroup::BACKEND_ID,
                actual: setup_context.backend_id,
            });
        }
        if setup_context.context_session_id
            != derive_context_session_id(setup_context.decryption_session_id)
        {
            return Err(GoldenOperatorKeyError::ContextSessionMismatch);
        }

        let public_key_set = PublicKeySet::new(
            public_key_set.threshold,
            public_key_set.joint_public_key,
            public_key_set.public_shares,
        )
        .map_err(GoldenOperatorKeyError::InvalidPublicKeySet)?;

        if setup_context.threshold != public_key_set.threshold {
            return Err(GoldenOperatorKeyError::ThresholdMismatch {
                setup: setup_context.threshold,
                public_key_set: public_key_set.threshold,
            });
        }

        let participants =
            public_key_set.public_shares.keys().copied().collect::<Vec<ParticipantIndex>>();
        if setup_context.participants != participants {
            return Err(GoldenOperatorKeyError::ParticipantSetMismatch);
        }

        let public_share = public_key_set.public_share(secret_share.participant).ok_or(
            GoldenOperatorKeyError::UnknownLocalParticipant(secret_share.participant.get()),
        )?;
        if public_share.decryption != StorageGroup::mul_generator(&secret_share.decryption)
            || public_share.context != StorageGroup::mul_generator(&secret_share.context)
        {
            return Err(GoldenOperatorKeyError::SecretShareMismatch);
        }
        if setup_context.epoch != *key_epoch.as_bytes() {
            return Err(GoldenOperatorKeyError::EpochMismatch);
        }

        let sealing_key = SealingKey::new(public_key_set.joint_public_key)
            .map_err(GoldenOperatorKeyError::InvalidSealingKey)?;

        Ok(Self {
            key_epoch,
            setup_context,
            public_key_set,
            secret_share: Zeroizing::new(secret_share),
            previous: ReshareHistory::default(),
            sealing_key,
        })
    }

    /// Returns canonical values that can restore this operator key.
    pub fn encode(&self) -> EncodedGoldenOperatorKey {
        EncodedGoldenOperatorKey {
            key_epoch: self.key_epoch,
            setup_context: to_wire_bytes(&self.setup_context),
            public_key_set: to_wire_bytes(&self.public_key_set),
            secret_share: Zeroizing::new(to_wire_bytes(&*self.secret_share)),
            previous: self.previous.clone(),
        }
    }

    /// Maps retained record epochs to the setup used when sealing them.
    pub(crate) fn record_setups(&self) -> EpochSetups {
        let mut setups: EpochSetups =
            self.previous.setups.iter().map(|(epoch, (root, _))| (*epoch, *root)).collect();
        setups.insert(self.key_epoch, self.setup_context_id());
        setups
    }

    pub(crate) fn record_setup(&self, epoch: StorageKeyEpoch) -> Option<[u8; 32]> {
        if epoch == self.key_epoch {
            Some(self.setup_context_id())
        } else {
            self.previous.setups.get(&epoch).map(|(root, _)| *root)
        }
    }

    /// Returns the storage key epoch.
    pub const fn key_epoch(&self) -> StorageKeyEpoch {
        self.key_epoch
    }

    /// Returns the setup context identifier.
    pub fn setup_context_id(&self) -> [u8; 32] {
        self.setup_context.root()
    }

    /// Returns the public sealing key for this epoch.
    pub const fn sealing_key(&self) -> &SealingKey<StorageGroup> {
        &self.sealing_key
    }

    /// Returns the public key set used to verify decryption shares.
    pub const fn public_key_set(&self) -> &PublicKeySet<StorageGroup> {
        &self.public_key_set
    }

    /// Returns the Golden setup context.
    pub const fn setup_context(&self) -> &SetupContext {
        &self.setup_context
    }

    /// Returns the participant that owns this operator key.
    pub fn participant(&self) -> ParticipantIndex {
        self.secret_share.participant
    }

    /// Issues a canonical decryption share for one encrypted content key and exact context.
    pub(crate) fn issue_decryption_share<R>(
        &self,
        rng: &mut R,
        ciphertext_bytes: &[u8],
        context: &[u8],
    ) -> Result<Vec<u8>, PrivateRecordError>
    where
        R: RngCore + CryptoRng,
    {
        let ciphertext: Ciphertext<StorageGroup> =
            from_wire_bytes(ciphertext_bytes).map_err(PrivateRecordError::InvalidGoldenEncoding)?;
        if ciphertext.encrypted_payload.len() != CONTENT_KEY_BYTES {
            return Err(PrivateRecordError::InvalidEncryptedRecordKey);
        }
        ciphertext
            .verify_with_associated_data(context)
            .map_err(PrivateRecordError::InvalidGoldenEncoding)?;

        let share = Zeroizing::new(UnsealingShare::new((*self.secret_share).clone()))
            .decrypt_share_with_associated_data(
                rng,
                &self.setup_context,
                &ciphertext,
                context,
                context,
            )
            .map_err(PrivateRecordError::ShareGeneration)?;
        Ok(to_wire_bytes(&share))
    }

    /// Checks one private-record request and returns a canonical decryption share.
    pub fn issue_private_record_share<R>(
        &self,
        rng: &mut R,
        request: &PrivateRecordShareRequest,
        record: &StoredPrivateRecord,
    ) -> Result<Vec<u8>, PrivateRecordError>
    where
        R: RngCore + CryptoRng,
    {
        record.validate_share_request(request, self.record_setup(request.key_epoch()))?;
        self.issue_decryption_share(rng, record.encrypted_record_key(), request.context())
    }
}

/// A discrepancy between the saved rotation history and the current storage setup.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum StorageKeyHistoryError {
    /// Only the initial DKG epoch lacks VESS recipients.
    #[error("invalid storage key history initial DKG epochs, expected 1, got {actual}")]
    InitialEpochs { actual: usize },
    /// Each recipient needs two distinct encryption keys.
    #[error("invalid storage key history recipient keys, expected {expected}, got {actual}")]
    RecipientKeys { expected: u64, actual: u64 },
    /// The persisted commitment differs from the digest of the loaded setup and history.
    #[error(
        "invalid storage key history commitment, expected {}, got {}",
        hex::encode(expected),
        hex::encode(actual)
    )]
    Commitment { expected: [u8; 32], actual: [u8; 32] },
}

/// Error raised while loading a Golden operator key.
#[derive(Debug, thiserror::Error)]
pub enum GoldenOperatorKeyError {
    /// The persisted history disagrees with the accepted storage setup.
    #[error(transparent)]
    InvalidHistory(#[from] StorageKeyHistoryError),
    /// A canonical Golden value could not be decoded.
    #[error("invalid Golden {field}")]
    InvalidWireValue {
        field: &'static str,
        #[source]
        source: golden_ehtdh1::Error,
    },
    /// The setup names a different group backend.
    #[error("Golden backend mismatch: expected {expected}, got {actual}")]
    BackendMismatch { expected: &'static str, actual: String },
    /// The context session was not derived from the decryption session.
    #[error("Golden context session does not match the decryption session")]
    ContextSessionMismatch,
    /// The public key set is not internally valid.
    #[error("invalid Golden public key set")]
    InvalidPublicKeySet(#[source] golden_ehtdh1::Error),
    /// The threshold differs between public setup values.
    #[error(
        "Golden threshold mismatch: setup context uses {setup}, public key set uses {public_key_set}"
    )]
    ThresholdMismatch { setup: usize, public_key_set: usize },
    /// The participant list differs between public setup values.
    #[error("Golden participant set mismatch")]
    ParticipantSetMismatch,
    /// The local secret share has no matching public share.
    #[error("Golden participant {0} is not in the public key set")]
    UnknownLocalParticipant(u32),
    /// The local secret share does not open its public points.
    #[error("Golden secret share does not match its public share")]
    SecretShareMismatch,
    /// The node epoch differs from the Golden setup epoch.
    #[error("Golden setup epoch does not match the node storage key epoch")]
    EpochMismatch,
    /// The joint public key cannot be used for sealing.
    #[error("invalid Golden sealing key")]
    InvalidSealingKey(#[source] golden_ehtdh1::Error),
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::BTreeMap;

    use golden_core::{GoldenScalar, SessionId};
    use golden_ehtdh1::{PublicShare, derive_context_session_id};
    use golden_halo2curves::golden_group::Secp256k1Scalar;

    use super::*;

    const EPOCH: StorageKeyEpoch = StorageKeyEpoch::new([9; 32]);

    fn participant(value: u32) -> ParticipantIndex {
        ParticipantIndex::new(value).unwrap()
    }

    fn scalar(value: u64) -> Secp256k1Scalar {
        Secp256k1Scalar::from_u64(value).unwrap()
    }

    fn evaluate(
        secret: Secp256k1Scalar,
        coefficient: Secp256k1Scalar,
        participant: ParticipantIndex,
    ) -> Secp256k1Scalar {
        secret.add(&coefficient.mul(&participant.to_scalar().unwrap()))
    }

    fn values_for(
        local_participant: ParticipantIndex,
    ) -> (SetupContext, PublicKeySet<StorageGroup>, SecretShare<StorageGroup>) {
        let participants = [participant(1), participant(2), participant(3)];
        let decryption_secret = scalar(11);
        let decryption_coefficient = scalar(7);
        let context_coefficient = scalar(13);
        let mut public_shares = BTreeMap::new();
        let mut local_secret_share = None;

        for participant in participants {
            let decryption = evaluate(decryption_secret, decryption_coefficient, participant);
            let context = evaluate(scalar(0), context_coefficient, participant);
            public_shares.insert(
                participant,
                PublicShare {
                    decryption: StorageGroup::mul_generator(&decryption),
                    context: StorageGroup::mul_generator(&context),
                },
            );
            if participant == local_participant {
                local_secret_share = Some(SecretShare { participant, decryption, context });
            }
        }

        let decryption_session_id = SessionId([2; 32]);
        let setup_context = SetupContext {
            backend_id: StorageGroup::BACKEND_ID.to_owned(),
            threshold: 2,
            registry_root: [1; 32],
            participants: participants.to_vec(),
            decryption_session_id,
            context_session_id: derive_context_session_id(decryption_session_id),
            decryption_transcript_root: [3; 32],
            context_transcript_root: [4; 32],
            epoch: *EPOCH.as_bytes(),
        };
        let public_key_set =
            PublicKeySet::new(2, StorageGroup::mul_generator(&decryption_secret), public_shares)
                .unwrap();

        (setup_context, public_key_set, local_secret_share.unwrap())
    }

    fn values() -> (SetupContext, PublicKeySet<StorageGroup>, SecretShare<StorageGroup>) {
        values_for(participant(1))
    }

    pub(crate) fn operator_keys() -> Vec<GoldenOperatorKey> {
        [participant(1), participant(2), participant(3)]
            .into_iter()
            .map(|participant| {
                let (setup_context, public_key_set, secret_share) = values_for(participant);
                GoldenOperatorKey::new(EPOCH, setup_context, public_key_set, secret_share).unwrap()
            })
            .collect()
    }

    fn operator_key() -> GoldenOperatorKey {
        operator_keys().remove(0)
    }

    /// Writes the deterministic, insecure two-of-three fixture to
    /// `scripts/testdata/insecure-storage-key/`. The output contains one complete bundle per
    /// participant.
    ///
    /// Threshold recovery requires distinct participant shares. This test stays ignored to avoid
    /// rewriting committed files during normal test runs.
    #[test]
    #[ignore = "writes fixture files; run explicitly to regenerate"]
    fn write_insecure_storage_key_fixture() {
        use std::path::Path;

        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../scripts/testdata/insecure-storage-key");
        fs_err::create_dir_all(&dir).unwrap();

        for index in [1u32, 2, 3] {
            let (setup_context, public_key_set, secret_share) = values_for(participant(index));
            let validator_dir = dir.join(format!("validator-{index}"));
            fs_err::create_dir_all(&validator_dir).unwrap();
            let operator_key =
                GoldenOperatorKey::new(EPOCH, setup_context, public_key_set, secret_share).unwrap();
            fs_err::write(
                validator_dir.join("storage-key.bundle"),
                operator_key.encode().to_bytes(),
            )
            .unwrap();
        }
    }

    #[test]
    fn restart_bundle_round_trips() {
        let expected = operator_key();
        let bytes = expected.encode().to_bytes();
        let decoded = EncodedGoldenOperatorKey::from_bytes(&bytes).unwrap().decode().unwrap();

        assert_eq!(decoded.key_epoch(), EPOCH);
        assert_eq!(decoded.setup_context(), expected.setup_context());
        assert_eq!(decoded.public_key_set(), expected.public_key_set());
        assert_eq!(decoded.participant(), expected.participant());
        assert_eq!(decoded.sealing_key(), expected.sealing_key());
        assert_eq!(decoded.setup_context_id(), expected.setup_context_id());
        assert_eq!(*decoded.encode().to_bytes(), *bytes);
    }

    #[test]
    fn bundle_rejects_unknown_format() {
        let mut bytes = operator_key().encode().to_bytes();
        bytes[EncodedGoldenOperatorKey::BUNDLE_HEADER.len() - 1] = 0xff;
        assert!(matches!(
            EncodedGoldenOperatorKey::from_bytes(&bytes),
            Err(DeserializationError::InvalidValue(_)),
        ));
    }

    #[test]
    fn bundle_rejects_truncation_and_trailing_bytes() {
        let mut bytes = operator_key().encode().to_bytes();
        for length in 0..bytes.len() {
            assert!(EncodedGoldenOperatorKey::from_bytes(&bytes[..length]).is_err());
        }
        bytes.push(0);
        assert!(EncodedGoldenOperatorKey::from_bytes(&bytes).is_err());
    }

    #[test]
    fn bundle_rejects_field_length_exceeding_input() {
        let mut bytes = operator_key().encode().to_bytes();
        let offset = EncodedGoldenOperatorKey::BUNDLE_HEADER.len() + 32;
        bytes[offset..offset + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(
            EncodedGoldenOperatorKey::from_bytes(&bytes),
            Err(DeserializationError::UnexpectedEOF),
        ));
    }

    #[test]
    fn restart_bundle_exposes_persisted_parts() {
        let expected = operator_key();
        let (key_epoch, setup_context, public_key_set, secret_share) =
            expected.encode().into_parts().unwrap();
        let decoded_setup = from_wire_bytes::<SetupContext>(&setup_context).unwrap();
        let decoded_public_key_set =
            from_wire_bytes::<PublicKeySet<StorageGroup>>(&public_key_set).unwrap();

        assert_eq!(key_epoch, EPOCH);
        assert_eq!(&decoded_setup, expected.setup_context());
        assert_eq!(&decoded_public_key_set, expected.public_key_set());
        assert!(from_wire_bytes::<SecretShare<StorageGroup>>(&secret_share).is_ok());
    }

    #[test]
    fn rejects_inconsistent_public_setup() {
        let (mut setup_context, public_key_set, secret_share) = values();
        setup_context.backend_id = "wrong-backend".to_owned();
        assert!(matches!(
            GoldenOperatorKey::new(EPOCH, setup_context, public_key_set, secret_share),
            Err(GoldenOperatorKeyError::BackendMismatch { .. })
        ));

        let (mut setup_context, public_key_set, secret_share) = values();
        setup_context.context_session_id = SessionId([8; 32]);
        assert!(matches!(
            GoldenOperatorKey::new(EPOCH, setup_context, public_key_set, secret_share),
            Err(GoldenOperatorKeyError::ContextSessionMismatch)
        ));

        let (mut setup_context, public_key_set, secret_share) = values();
        setup_context.threshold = 3;
        assert!(matches!(
            GoldenOperatorKey::new(EPOCH, setup_context, public_key_set, secret_share),
            Err(GoldenOperatorKeyError::ThresholdMismatch { .. })
        ));

        let (mut setup_context, public_key_set, secret_share) = values();
        setup_context.participants.pop();
        assert!(matches!(
            GoldenOperatorKey::new(EPOCH, setup_context, public_key_set, secret_share),
            Err(GoldenOperatorKeyError::ParticipantSetMismatch)
        ));
    }

    #[test]
    fn rejects_invalid_local_secret() {
        let (setup_context, public_key_set, mut secret_share) = values();
        secret_share.participant = participant(4);
        assert!(matches!(
            GoldenOperatorKey::new(EPOCH, setup_context, public_key_set, secret_share),
            Err(GoldenOperatorKeyError::UnknownLocalParticipant(4))
        ));

        let (setup_context, public_key_set, mut secret_share) = values();
        secret_share.decryption = secret_share.decryption.add(&scalar(1));
        assert!(matches!(
            GoldenOperatorKey::new(EPOCH, setup_context, public_key_set, secret_share),
            Err(GoldenOperatorKeyError::SecretShareMismatch)
        ));
    }

    #[test]
    fn rejects_epoch_mismatch() {
        let (setup_context, public_key_set, secret_share) = values();
        assert!(matches!(
            GoldenOperatorKey::new(
                StorageKeyEpoch::new([10; 32]),
                setup_context,
                public_key_set,
                secret_share,
            ),
            Err(GoldenOperatorKeyError::EpochMismatch)
        ));
    }

    #[test]
    fn rejects_malformed_restart_value() {
        let mut encoded = operator_key().encode();
        encoded.setup_context.pop();

        assert!(matches!(
            encoded.decode(),
            Err(GoldenOperatorKeyError::InvalidWireValue { field: "setup context", .. })
        ));
    }
}
