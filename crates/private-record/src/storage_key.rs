use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::Cursor;

use golden_core::{GoldenGroup, ParticipantIndex, TranscriptBuilder};
use golden_ehtdh1::wire::{from_wire_bytes, to_wire_bytes};
use golden_ehtdh1::{
    PublicKeySet,
    SealingKey,
    SecretShare,
    SetupContext,
    UnsealingShare,
    derive_context_session_id,
};
use golden_halo2curves::golden_group::Secp256k1GoldenGroup;
use miden_protocol::Hasher;
use miden_protocol::utils::serde::{
    ByteReader,
    ByteWriter,
    Deserializable,
    DeserializationError,
    Serializable,
};
use rand_core_06::{CryptoRng, RngCore};
use zeroize::Zeroizing;

use crate::private_record::decode_record_key;
use crate::{PrivateRecordError, PrivateRecordShareRequest, StoredPrivateRecord};

pub(crate) mod reshare;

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

/// Commitment to the public Golden output confirmed by the DKG participants.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DkgOutputCommitment([u8; 32]);

impl DkgOutputCommitment {
    /// Commits to the setup context and public key set in Golden wire format.
    pub fn new(setup_context: &[u8], public_key_set: &[u8]) -> Self {
        let mut transcript = b"miden-validator-dkg-p2p-public-output-v1".to_vec();
        for bytes in [setup_context, public_key_set] {
            transcript.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
            transcript.extend_from_slice(bytes);
        }
        Self(Hasher::hash(&transcript).as_bytes())
    }

    /// Reads the commitment from a DKG completion message.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns the commitment bytes for the DKG completion message and public bundle.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::str::FromStr for DkgOutputCommitment {
    type Err = hex::FromHexError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let mut bytes = [0; 32];
        hex::decode_to_slice(value, &mut bytes)?;
        Ok(Self(bytes))
    }
}

impl fmt::Display for DkgOutputCommitment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

/// A bundle-derived value for diagnostics. Only a trusted ceremony can supply the expected value.
#[derive(Debug)]
pub struct UnverifiedBundleCommitment(DkgOutputCommitment);

impl fmt::Display for UnverifiedBundleCommitment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// Public setup and key set in Golden wire format.
pub struct EncodedGoldenSealingBundle {
    key_epoch: StorageKeyEpoch,
    setup_context: Vec<u8>,
    public_key_set: Vec<u8>,
}

impl EncodedGoldenSealingBundle {
    const BUNDLE_HEADER: &[u8] = b"miden-validator-sealing-key\x01";

    /// Encodes the public bundle. The joint public key determines the sealing key.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = self.encode_with_header(Self::BUNDLE_HEADER);
        bytes.extend_from_slice(self.output_commitment().as_bytes());
        bytes
    }

    fn output_commitment(&self) -> DkgOutputCommitment {
        DkgOutputCommitment::new(&self.setup_context, &self.public_key_set)
    }

    /// Checks framing and the embedded commitment. Call [`Self::decode`] to validate the setup.
    ///
    /// The embedded commitment detects damaged fields. Only the independently supplied commitment
    /// in [`Self::decode`] ties the bundle to the intended ceremony.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, DeserializationError> {
        let mut source = Cursor::new(bytes);
        let bundle = Self::read_public(&mut source, Self::BUNDLE_HEADER)?;
        let commitment = DkgOutputCommitment::from_bytes(source.read_array()?);
        ensure_end(&mut source)?;
        if bundle.output_commitment() != commitment {
            return Err(DeserializationError::InvalidValue(
                "sealing bundle does not match its DKG output commitment".into(),
            ));
        }
        Ok(bundle)
    }

    /// Checks the public output against the commitment from a trusted DKG completion.
    pub fn decode(
        self,
        expected: DkgOutputCommitment,
    ) -> Result<GoldenSealingBundle, GoldenOperatorKeyError> {
        let actual = self.output_commitment();
        if actual != expected {
            return Err(GoldenOperatorKeyError::OutputCommitmentMismatch {
                expected,
                actual: UnverifiedBundleCommitment(actual),
            });
        }
        self.decode_material()
    }

    fn decode_material(self) -> Result<GoldenSealingBundle, GoldenOperatorKeyError> {
        let setup_context = from_wire_bytes(&self.setup_context).map_err(|source| {
            GoldenOperatorKeyError::InvalidWireValue { field: "setup context", source }
        })?;
        let public_key_set = from_wire_bytes(&self.public_key_set).map_err(|source| {
            GoldenOperatorKeyError::InvalidWireValue { field: "public key set", source }
        })?;
        GoldenSealingBundle::new(self.key_epoch, setup_context, public_key_set)
    }

    fn encode_with_header(&self, header: &[u8]) -> Vec<u8> {
        let mut bytes = header.to_vec();
        bytes.extend_from_slice(self.key_epoch.as_bytes());
        write_field(&mut bytes, &self.setup_context);
        write_field(&mut bytes, &self.public_key_set);
        bytes
    }

    fn read_public(
        source: &mut impl ByteReader,
        header: &[u8],
    ) -> Result<Self, DeserializationError> {
        if source.read_slice(header.len())? != header {
            return Err(DeserializationError::InvalidValue(
                "unsupported storage key bundle format".into(),
            ));
        }
        Ok(Self {
            key_epoch: StorageKeyEpoch::read_from(source)?,
            setup_context: read_field(source)?,
            public_key_set: read_field(source)?,
        })
    }
}

fn write_field(bytes: &mut Vec<u8>, value: &[u8]) {
    bytes.write_u32(u32::try_from(value.len()).expect("storage key field must fit in u32"));
    bytes.extend_from_slice(value);
}

fn read_field(source: &mut impl ByteReader) -> Result<Vec<u8>, DeserializationError> {
    let length = source.read_u32()? as usize;
    Ok(source.read_slice(length)?.to_vec())
}

fn ensure_end(source: &mut impl ByteReader) -> Result<(), DeserializationError> {
    if source.has_more_bytes() {
        return Err(DeserializationError::InvalidValue(
            "storage key bundle contains trailing bytes".into(),
        ));
    }
    Ok(())
}

/// Original DKG bundle fields. Reshared bundles also require their history.
type InitialBundleParts = (StorageKeyEpoch, Vec<u8>, Vec<u8>, Zeroizing<Vec<u8>>);

/// Encoded public setup and private share for one validator.
pub struct EncodedGoldenOperatorKey {
    bundle: EncodedGoldenSealingBundle,
    secret_share: Zeroizing<Vec<u8>>,
    previous: ReshareHistory,
}

impl fmt::Debug for EncodedGoldenOperatorKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EncodedGoldenOperatorKey")
            .field("key_epoch", &self.bundle.key_epoch)
            .field("setup_context_bytes", &self.bundle.setup_context.len())
            .field("public_key_set_bytes", &self.bundle.public_key_set.len())
            .field("previous", &self.previous.setups.len())
            .field("secret_share", &"<redacted>")
            .finish()
    }
}

impl EncodedGoldenOperatorKey {
    const BUNDLE_HEADER: &[u8] = b"miden-validator-storage-key\x01";
    const RESHARED_HEADER: &[u8] = b"miden-validator-storage-key\x04";

    /// Encodes the operator bundle, including the rotation history after the epoch for reshared keys.
    ///
    /// The output contains the private share, so its buffer is cleared on drop.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let bytes = if self.previous.setups.is_empty() {
            self.bundle.encode_with_header(Self::BUNDLE_HEADER)
        } else {
            let mut bytes = Self::RESHARED_HEADER.to_vec();
            bytes.extend_from_slice(self.bundle.key_epoch.as_bytes());
            self.previous.write_into(&mut bytes);
            write_field(&mut bytes, &self.bundle.setup_context);
            write_field(&mut bytes, &self.bundle.public_key_set);
            bytes
        };
        let mut bytes = Zeroizing::new(bytes);
        write_field(&mut bytes, &self.secret_share);
        bytes
    }

    /// Parses one complete operator bundle. Call [`Self::decode`] to validate the key material.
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
        let bundle = EncodedGoldenSealingBundle {
            key_epoch,
            setup_context: read_field(&mut source)?,
            public_key_set: read_field(&mut source)?,
        };
        let secret_share = Zeroizing::new(read_field(&mut source)?);
        ensure_end(&mut source)?;
        Ok(Self { bundle, secret_share, previous })
    }

    /// Collects the epoch and encoded Golden values into a storage-key bundle.
    pub fn new(
        key_epoch: StorageKeyEpoch,
        setup_context: Vec<u8>,
        public_key_set: Vec<u8>,
        secret_share: Vec<u8>,
    ) -> Self {
        Self {
            bundle: EncodedGoldenSealingBundle { key_epoch, setup_context, public_key_set },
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
        let EncodedGoldenSealingBundle { key_epoch, setup_context, public_key_set } = self.bundle;
        Ok((key_epoch, setup_context, public_key_set, self.secret_share))
    }

    /// Decodes and validates the operator key.
    pub fn decode(self) -> Result<GoldenOperatorKey, GoldenOperatorKeyError> {
        let bundle = self.bundle.decode_material()?;
        let public = StorageKeyPublicState::new(bundle, self.previous)?;
        let secret_share = from_wire_bytes(&self.secret_share).map_err(|source| {
            GoldenOperatorKeyError::InvalidWireValue { field: "secret share", source }
        })?;

        GoldenOperatorKey::with_share(public, secret_share)
    }
}

/// Validated public Golden material for sealing records in one storage epoch.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GoldenSealingBundle {
    key_epoch: StorageKeyEpoch,
    setup_context: SetupContext,
    public_key_set: PublicKeySet<StorageGroup>,
    sealing_key: SealingKey<StorageGroup>,
}

impl GoldenSealingBundle {
    /// Validates the public key set against the ceremony setup and storage epoch.
    fn new(
        key_epoch: StorageKeyEpoch,
        setup_context: SetupContext,
        public_key_set: PublicKeySet<StorageGroup>,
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

        if setup_context.epoch != *key_epoch.as_bytes() {
            return Err(GoldenOperatorKeyError::EpochMismatch);
        }

        let sealing_key = SealingKey::new(public_key_set.joint_public_key)
            .map_err(GoldenOperatorKeyError::InvalidSealingKey)?;

        Ok(Self {
            key_epoch,
            setup_context,
            public_key_set,
            sealing_key,
        })
    }

    /// Encodes the epoch and public Golden values for distribution to sealing nodes.
    pub fn encode(&self) -> EncodedGoldenSealingBundle {
        EncodedGoldenSealingBundle {
            key_epoch: self.key_epoch,
            setup_context: to_wire_bytes(&self.setup_context),
            public_key_set: to_wire_bytes(&self.public_key_set),
        }
    }

    /// Returns the storage key epoch.
    pub const fn key_epoch(&self) -> StorageKeyEpoch {
        self.key_epoch
    }

    /// Identifies the complete public DKG output, including its joint key and public shares.
    pub fn output_commitment(&self) -> DkgOutputCommitment {
        self.encode().output_commitment()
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
}

/// Validated public storage key material shared by the validator committee.
///
/// The history binds earlier records to their original setups and prevents reuse of recipient
/// keys across rotations. Decryption always uses the current sharing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StorageKeyPublicState {
    bundle: GoldenSealingBundle,
    history: ReshareHistory,
}

impl StorageKeyPublicState {
    fn new(
        bundle: GoldenSealingBundle,
        history: ReshareHistory,
    ) -> Result<Self, GoldenOperatorKeyError> {
        history.validate(bundle.setup_context())?;
        Ok(Self { bundle, history })
    }

    /// Returns the public material needed to seal records in the current epoch.
    pub const fn sealing_bundle(&self) -> &GoldenSealingBundle {
        &self.bundle
    }

    /// Maps retained record epochs to the setup used when sealing them.
    pub(crate) fn record_setups(&self) -> EpochSetups {
        let mut setups: EpochSetups =
            self.history.setups.iter().map(|(epoch, (root, _))| (*epoch, *root)).collect();
        setups.insert(self.bundle.key_epoch(), self.bundle.setup_context_id());
        setups
    }

    pub(crate) fn record_setup(&self, epoch: StorageKeyEpoch) -> Option<[u8; 32]> {
        if epoch == self.bundle.key_epoch() {
            Some(self.bundle.setup_context_id())
        } else {
            self.history.setups.get(&epoch).map(|(root, _)| *root)
        }
    }
}

/// Validated Golden material held by one validator operator.
pub struct GoldenOperatorKey {
    public: StorageKeyPublicState,
    secret_share: Zeroizing<SecretShare<StorageGroup>>,
}

impl fmt::Debug for GoldenOperatorKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("GoldenOperatorKey")
            .field("bundle", &self.public.bundle)
            .field("previous", &self.public.history.setups.len())
            .field("secret_share", &"<redacted>")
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
        let bundle = GoldenSealingBundle::new(key_epoch, setup_context, public_key_set)?;
        let public = StorageKeyPublicState::new(bundle, ReshareHistory::default())?;
        Self::with_share(public, secret_share)
    }

    fn with_share(
        public: StorageKeyPublicState,
        secret_share: SecretShare<StorageGroup>,
    ) -> Result<Self, GoldenOperatorKeyError> {
        let secret_share = Zeroizing::new(secret_share);
        let public_share =
            public.bundle.public_key_set.public_share(secret_share.participant).ok_or(
                GoldenOperatorKeyError::UnknownLocalParticipant(secret_share.participant.get()),
            )?;
        if public_share.decryption != StorageGroup::mul_generator(&secret_share.decryption)
            || public_share.context != StorageGroup::mul_generator(&secret_share.context)
        {
            return Err(GoldenOperatorKeyError::SecretShareMismatch);
        }
        Ok(Self { public, secret_share })
    }

    /// Returns canonical values that can restore this operator key.
    pub fn encode(&self) -> EncodedGoldenOperatorKey {
        EncodedGoldenOperatorKey {
            bundle: self.public.bundle.encode(),
            secret_share: Zeroizing::new(to_wire_bytes(&*self.secret_share)),
            previous: self.public.history.clone(),
        }
    }

    /// Exports the public bundle and its commitment for comparison with the ceremony output.
    pub fn export_sealing_bundle(&self) -> (EncodedGoldenSealingBundle, DkgOutputCommitment) {
        let bundle = self.public.bundle.encode();
        let commitment = bundle.output_commitment();
        (bundle, commitment)
    }

    /// Returns the public setup and history used for recovery and resharing.
    pub const fn public_state(&self) -> &StorageKeyPublicState {
        &self.public
    }

    /// Returns the public material needed to seal records in the current epoch.
    pub const fn sealing_bundle(&self) -> &GoldenSealingBundle {
        &self.public.bundle
    }

    /// Returns the storage key epoch.
    pub const fn key_epoch(&self) -> StorageKeyEpoch {
        self.public.bundle.key_epoch()
    }

    /// Returns the setup context identifier.
    pub fn setup_context_id(&self) -> [u8; 32] {
        self.public.bundle.setup_context_id()
    }

    /// Returns the public sealing key for this epoch.
    pub const fn sealing_key(&self) -> &SealingKey<StorageGroup> {
        self.public.bundle.sealing_key()
    }

    /// Returns the public key set used to verify decryption shares.
    pub const fn public_key_set(&self) -> &PublicKeySet<StorageGroup> {
        self.public.bundle.public_key_set()
    }

    /// Returns the Golden setup context.
    pub const fn setup_context(&self) -> &SetupContext {
        self.public.bundle.setup_context()
    }

    /// Returns the participant that owns this operator key.
    pub fn participant(&self) -> ParticipantIndex {
        self.secret_share.participant
    }

    /// Issues a canonical decryption share for one encrypted content key and exact context.
    pub fn issue_decryption_share<R>(
        &self,
        rng: &mut R,
        ciphertext_bytes: &[u8],
        context: &[u8],
    ) -> Result<Vec<u8>, PrivateRecordError>
    where
        R: RngCore + CryptoRng,
    {
        // Records sealed before a rotation retain their original associated data.
        let epoch = crate::PrivateRecordContext::try_from_bytes(context)?.key_epoch();
        if self.public.record_setup(epoch).is_none() {
            return Err(PrivateRecordError::KeyEpochMismatch);
        }
        self.generate_share(rng, ciphertext_bytes, context)
    }

    fn generate_share<R: RngCore + CryptoRng>(
        &self,
        rng: &mut R,
        ciphertext_bytes: &[u8],
        context: &[u8],
    ) -> Result<Vec<u8>, PrivateRecordError> {
        let ciphertext = decode_record_key(ciphertext_bytes, context)?;
        let share = Zeroizing::new(UnsealingShare::new((*self.secret_share).clone()))
            .decrypt_share_with_associated_data(
                rng,
                self.setup_context(),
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
        record.validate_share_request(request, self.public.record_setup(request.key_epoch()))?;
        self.generate_share(rng, record.encrypted_record_key(), request.context())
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

/// Error raised while loading public or private Golden key material.
#[derive(Debug, thiserror::Error)]
pub enum GoldenOperatorKeyError {
    /// The persisted history disagrees with the accepted storage setup.
    #[error(transparent)]
    InvalidHistory(#[from] StorageKeyHistoryError),
    /// The public bundle differs from the output confirmed by the intended ceremony.
    #[error("sealing bundle DKG output commitment mismatch: expected {expected}, got {actual}")]
    OutputCommitmentMismatch {
        expected: DkgOutputCommitment,
        actual: UnverifiedBundleCommitment,
    },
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

#[cfg(any(test, feature = "testing"))]
pub(crate) mod fixtures {
    use std::collections::BTreeMap;

    use golden_core::{GoldenScalar, SessionId};
    use golden_ehtdh1::{PublicShare, derive_context_session_id};
    use golden_halo2curves::golden_group::Secp256k1Scalar;

    use super::{
        GoldenGroup,
        GoldenOperatorKey,
        ParticipantIndex,
        PublicKeySet,
        SecretShare,
        SetupContext,
        StorageGroup,
        StorageKeyEpoch,
    };

    pub(super) const EPOCH: StorageKeyEpoch = StorageKeyEpoch::new([9; 32]);

    pub(super) fn participant(value: u32) -> ParticipantIndex {
        ParticipantIndex::new(value).unwrap()
    }

    pub(super) fn scalar(value: u64) -> Secp256k1Scalar {
        Secp256k1Scalar::from_u64(value).unwrap()
    }

    fn evaluate(
        secret: Secp256k1Scalar,
        coefficient: Secp256k1Scalar,
        participant: ParticipantIndex,
    ) -> Secp256k1Scalar {
        secret.add(&coefficient.mul(&participant.to_scalar().unwrap()))
    }

    /// Alternate valid public shares for the insecure storage key fixture.
    pub fn other_shares() -> GoldenOperatorKey {
        let (context, public, secret) = with_shares(participant(1), 11, SessionId([2; 32]), 17);
        GoldenOperatorKey::new(EPOCH, context, public, secret).unwrap()
    }

    pub(super) fn values_for(
        local_participant: ParticipantIndex,
    ) -> (SetupContext, PublicKeySet<StorageGroup>, SecretShare<StorageGroup>) {
        ceremony_values(local_participant, 11, SessionId([2; 32]))
    }

    pub(super) fn ceremony_values(
        local_participant: ParticipantIndex,
        secret: u64,
        decryption_session_id: SessionId,
    ) -> (SetupContext, PublicKeySet<StorageGroup>, SecretShare<StorageGroup>) {
        with_shares(local_participant, secret, decryption_session_id, 7)
    }

    /// Deterministic two-of-three keys used by the local network.
    pub fn operator_keys() -> Vec<GoldenOperatorKey> {
        [participant(1), participant(2), participant(3)]
            .into_iter()
            .map(|participant| {
                let (setup_context, public_key_set, secret_share) = values_for(participant);
                GoldenOperatorKey::new(EPOCH, setup_context, public_key_set, secret_share).unwrap()
            })
            .collect()
    }

    fn with_shares(
        local_participant: ParticipantIndex,
        secret: u64,
        decryption_session_id: SessionId,
        coefficient: u64,
    ) -> (SetupContext, PublicKeySet<StorageGroup>, SecretShare<StorageGroup>) {
        let participants = [participant(1), participant(2), participant(3)];
        let decryption_secret = scalar(secret);
        let decryption_coefficient = scalar(coefficient);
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
}

#[cfg(test)]
pub(crate) mod tests {
    use golden_core::{GoldenScalar, SessionId};

    pub(crate) use super::fixtures::operator_keys;
    use super::fixtures::{EPOCH, ceremony_values, other_shares, participant, scalar, values_for};
    use super::*;

    fn values() -> (SetupContext, PublicKeySet<StorageGroup>, SecretShare<StorageGroup>) {
        values_for(participant(1))
    }

    fn operator_key() -> GoldenOperatorKey {
        operator_keys().remove(0)
    }

    pub(crate) fn sealer_for_epoch(epoch: StorageKeyEpoch) -> crate::PrivateRecordSealer {
        let (mut setup, public, _) = ceremony_values(participant(1), 11, SessionId([3; 32]));
        setup.epoch = *epoch.as_bytes();
        let bundle = GoldenSealingBundle::new(epoch, setup, public).unwrap();
        crate::PrivateRecordSealer::from_sealing_key(&bundle)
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
    fn output_commitment_distinguishes_different_shares_of_the_same_joint_key() {
        let first = operator_key();
        let other = other_shares();
        assert_eq!(first.setup_context_id(), other.setup_context_id());
        assert_eq!(
            first.public_key_set().joint_public_key,
            other.public_key_set().joint_public_key
        );
        assert_ne!(first.public_key_set().public_shares, other.public_key_set().public_shares);
        for key in [&first, &other] {
            let (_, expected) = key.export_sealing_bundle();
            assert_eq!(
                crate::PrivateRecordSealer::from_operator_key(key).output_commitment(),
                expected
            );
            assert_eq!(
                crate::PrivateRecordSealer::from_sealing_key(key.sealing_bundle())
                    .output_commitment(),
                expected
            );
        }
        assert_ne!(
            first.sealing_bundle().output_commitment(),
            other.sealing_bundle().output_commitment()
        );
    }

    #[test]
    fn output_commitment_distinguishes_joint_keys_for_the_same_setup() {
        let first = operator_key();
        let (context, public, secret) = ceremony_values(participant(1), 29, SessionId([2; 32]));
        let other = GoldenOperatorKey::new(EPOCH, context, public, secret).unwrap();
        assert_eq!(first.setup_context_id(), other.setup_context_id());
        assert_ne!(
            first.sealing_bundle().output_commitment(),
            other.sealing_bundle().output_commitment()
        );
    }

    #[test]
    fn sealing_bundle_is_shared_across_participants() {
        let keys = operator_keys();
        let bytes = keys[0].sealing_bundle().encode().to_bytes();
        assert_eq!(bytes, keys[1].sealing_bundle().encode().to_bytes());
        let (_, expected) = keys[1].export_sealing_bundle();
        let bundle = EncodedGoldenSealingBundle::from_bytes(&bytes)
            .unwrap()
            .decode(expected)
            .unwrap();
        assert_eq!(bundle.key_epoch(), EPOCH);
        assert_eq!(bundle.setup_context(), keys[0].setup_context());
        assert_eq!(bundle.public_key_set(), keys[0].public_key_set());
        assert_eq!(bundle.sealing_key(), keys[0].sealing_key());
        assert_eq!(bundle.encode().to_bytes(), bytes);
    }

    #[test]
    fn sealing_bundle_rejects_wrong_format_and_incomplete_or_extra_data() {
        let key = operator_key();
        let mut bytes = key.sealing_bundle().encode().to_bytes();
        assert!(EncodedGoldenOperatorKey::from_bytes(&bytes).is_err());
        assert!(EncodedGoldenSealingBundle::from_bytes(&key.encode().to_bytes()).is_err());
        for length in 0..bytes.len() {
            assert!(EncodedGoldenSealingBundle::from_bytes(&bytes[..length]).is_err());
        }
        bytes.push(0);
        assert!(EncodedGoldenSealingBundle::from_bytes(&bytes).is_err());
        bytes.pop();
        bytes[EncodedGoldenSealingBundle::BUNDLE_HEADER.len() - 1] = 2;
        assert!(EncodedGoldenSealingBundle::from_bytes(&bytes).is_err());
    }

    #[test]
    fn sealing_bundle_rejects_fields_from_another_ceremony() {
        let first = operator_key();
        let (setup, keys, share) = ceremony_values(participant(1), 12, SessionId([5; 32]));
        let second = GoldenOperatorKey::new(EPOCH, setup, keys, share).unwrap();
        let mut mixed = first.sealing_bundle().encode();
        let commitment = mixed.output_commitment();
        mixed.public_key_set = second.sealing_bundle().encode().public_key_set;
        let mut bytes = mixed.encode_with_header(EncodedGoldenSealingBundle::BUNDLE_HEADER);
        bytes.extend_from_slice(commitment.as_bytes());
        assert!(EncodedGoldenSealingBundle::from_bytes(&bytes).is_err());

        // Recomputing the embedded commitment cannot change the one confirmed by the ceremony.
        let rehashed = EncodedGoldenSealingBundle::from_bytes(&mixed.to_bytes()).unwrap();
        assert!(matches!(
            rehashed.decode(commitment),
            Err(GoldenOperatorKeyError::OutputCommitmentMismatch { .. })
        ));
    }

    #[test]
    fn sealing_bundle_rejects_corrupt_key_set_and_mismatched_epoch() {
        let key = operator_key();
        let mut encoded = key.sealing_bundle().encode();
        encoded.public_key_set.pop();
        let expected = encoded.output_commitment();
        assert!(matches!(
            encoded.decode(expected),
            Err(GoldenOperatorKeyError::InvalidWireValue { field: "public key set", .. })
        ));

        let mut encoded = key.sealing_bundle().encode();
        encoded.key_epoch = StorageKeyEpoch::new([10; 32]);
        let expected = encoded.output_commitment();
        assert!(matches!(encoded.decode(expected), Err(GoldenOperatorKeyError::EpochMismatch)));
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
        encoded.bundle.setup_context.pop();

        assert!(matches!(
            encoded.decode(),
            Err(GoldenOperatorKeyError::InvalidWireValue { field: "setup context", .. })
        ));
    }
}
