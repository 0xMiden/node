//! Public predecessor state and local share operations for a storage-key transition.

use std::io::Cursor;

use anyhow::ensure;
use golden_core::{GoldenGroup, Share};
use golden_ehtdh1::wire::{from_wire_bytes, to_wire_bytes};
use golden_ehtdh1::{Combiner, PublicKeySet, SetupContext, material_from_vess_outputs};
use golden_vess::{
    CorruptionBounds,
    OldEpochState,
    ReshareConfig,
    ReshareDealing,
    ReshareOutput,
    SharingKind,
    VessSetup,
    create_reshare_dealing,
};
use miden_protocol::utils::serde::{ByteReader, Deserializable, Serializable};
use rand_core_06::OsRng;
use zeroize::Zeroizing;

use super::{GoldenOperatorKey, ReshareHistory, StorageGroup, StorageKeyEpoch};

/// Accepted public state shared with incoming validators over a trusted channel.
///
/// The history binds earlier records to their original setups and prevents reuse of recipient
/// keys. Decryption always uses the current sharing.
#[derive(Debug, Eq, PartialEq)]
pub struct StorageKeyPredecessor {
    setup: SetupContext,
    public: PublicKeySet<StorageGroup>,
    previous: ReshareHistory,
}

impl GoldenOperatorKey {
    /// Exports the common public portion of a bundle, excluding all local secret material.
    pub fn predecessor(&self) -> StorageKeyPredecessor {
        StorageKeyPredecessor {
            setup: self.setup_context().clone(),
            public: self.public_key_set().clone(),
            previous: self.previous.clone(),
        }
    }

    /// Encrypts this validator's contribution for one of the two VESS runs.
    pub fn reshare_dealing(
        &self,
        config: &ReshareConfig<StorageGroup>,
    ) -> anyhow::Result<ReshareDealing<StorageGroup>> {
        let participant = self.participant();
        let value = match config.predecessor().kind() {
            SharingKind::Key => self.secret_share.decryption,
            SharingKind::Zero => self.secret_share.context,
        };
        let share = Zeroizing::new(Share { participant, value });
        Ok(create_reshare_dealing(participant, &share, config, &mut OsRng)?)
    }
}

impl StorageKeyPredecessor {
    const HEADER: &[u8] = b"miden-validator-storage-public\x03";

    /// Encodes public material for comparison with the old validators' local bundles.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Self::HEADER.to_vec();
        to_wire_bytes(&self.setup).write_into(&mut bytes);
        to_wire_bytes(&self.public).write_into(&mut bytes);
        self.previous.write_into(&mut bytes);
        bytes
    }

    /// Fingerprint to compare with the accepted value from the ceremony.
    pub fn fingerprint(&self) -> String {
        hex::encode(miden_protocol::Hasher::hash(&self.to_bytes()).as_bytes())
    }

    /// Checks the public setup and canonical framing. The caller authenticates its provenance.
    pub fn from_bytes(bytes: &[u8]) -> anyhow::Result<Self> {
        let mut source = Cursor::new(bytes);
        ensure!(
            source.read_slice(Self::HEADER.len())? == Self::HEADER,
            "invalid storage public header"
        );
        let setup: SetupContext = from_wire_bytes(&Vec::<u8>::read_from(&mut source)?)?;
        let public = from_wire_bytes(&Vec::<u8>::read_from(&mut source)?)?;
        let previous = ReshareHistory::read_from(&mut source)?;
        ensure!(
            !previous.setups.contains_key(&StorageKeyEpoch::new(setup.epoch)),
            "repeated storage epoch"
        );
        previous.validate(&setup)?;
        let state = Self { setup, public, previous };
        ensure!(bytes == state.to_bytes(), "noncanonical storage public state");
        Combiner::new(state.public.clone(), state.setup.clone())?;
        Ok(state)
    }

    /// Returns the accepted participant indices, threshold and transcript roots.
    pub fn setup(&self) -> &SetupContext {
        &self.setup
    }

    /// Rejects epoch reuse even across several consecutive rotations.
    pub fn check_epoch(&self, epoch: StorageKeyEpoch) -> anyhow::Result<()> {
        ensure!(
            *epoch.as_bytes() != self.setup.epoch && !self.previous.setups.contains_key(&epoch),
            "storage epoch already used by this key"
        );
        Ok(())
    }

    /// Binds the appropriate public polynomial and its completion root to the new committee.
    pub fn config(
        &self,
        kind: SharingKind,
        transition: [u8; 32],
        epoch: StorageKeyEpoch,
        recipients: VessSetup<StorageGroup>,
    ) -> anyhow::Result<ReshareConfig<StorageGroup>> {
        self.check_epoch(epoch)?;
        for key in recipients.recipients().values() {
            ensure!(
                !self.previous.recipient_keys.contains(&StorageGroup::encode_element(key)),
                "VESS recipient key reused from an earlier rotation"
            );
        }
        let old = self.old_state(kind)?;
        // Largest f satisfying both secrecy (f < t) and availability (t <= n - f).
        let bound = |n: usize, t: usize| (t - 1).min(n - t);
        let bounds = CorruptionBounds {
            old: bound(self.setup.participants.len(), self.setup.threshold),
            new: bound(recipients.recipients().len(), recipients.threshold()),
        };
        Ok(ReshareConfig::new(
            transition,
            self.setup.epoch,
            *epoch.as_bytes(),
            old,
            recipients,
            bounds,
        )?)
    }

    fn old_state(&self, kind: SharingKind) -> anyhow::Result<OldEpochState<StorageGroup>> {
        let (joint, root) = match kind {
            SharingKind::Key => {
                (self.public.joint_public_key, self.setup.decryption_transcript_root)
            },
            SharingKind::Zero => (StorageGroup::identity(), self.setup.context_transcript_root),
        };
        let shares = self
            .public
            .public_shares
            .iter()
            .map(|(&index, share)| {
                let point = match kind {
                    SharingKind::Key => share.decryption,
                    SharingKind::Zero => share.context,
                };
                (index, point)
            })
            .collect();
        Ok(OldEpochState::new(self.public.threshold, joint, shares, root, kind)?)
    }

    /// Validates both completed runs and retains the original sealing metadata for old records.
    pub fn complete(
        &self,
        key_config: &ReshareConfig<StorageGroup>,
        key: &ReshareOutput<StorageGroup>,
        zero_config: &ReshareConfig<StorageGroup>,
        zero: &ReshareOutput<StorageGroup>,
    ) -> anyhow::Result<GoldenOperatorKey> {
        for (kind, config) in [(SharingKind::Key, key_config), (SharingKind::Zero, zero_config)] {
            ensure!(
                config.old_epoch() == self.setup.epoch
                    && config.predecessor().root() == self.old_state(kind)?.root(),
                "unexpected {kind:?} sharing predecessor"
            );
        }
        let material = material_from_vess_outputs(key_config, key, zero_config, zero)?;
        ensure!(
            material.public_key_set.joint_public_key == self.public.joint_public_key,
            "resharing changed the storage key or predecessor"
        );
        let epoch = StorageKeyEpoch::new(material.setup_context.epoch);
        self.check_epoch(epoch)?;
        let mut operator = GoldenOperatorKey::new(
            epoch,
            material.setup_context.clone(),
            material.public_key_set.clone(),
            material.secret_share.clone(),
        )?;
        operator.previous.clone_from(&self.previous);
        for config in [key_config, zero_config] {
            for key in config.recipients().recipients().values() {
                ensure!(
                    operator.previous.recipient_keys.insert(StorageGroup::encode_element(key)),
                    "repeated VESS recipient key"
                );
            }
        }
        let count = if self.previous.setups.is_empty() {
            0
        } else {
            u32::try_from(self.setup.participants.len())?
        };
        operator
            .previous
            .setups
            .insert(StorageKeyEpoch::new(self.setup.epoch), (self.setup.root(), count));
        operator.previous.commitment = operator.previous.commitment_for(operator.setup_context());
        Ok(operator)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use golden_core::ParticipantIndex;
    use golden_ehtdh1::derive_vess_context_transition_id;
    use golden_vess::params::MAX_RECIPIENTS;
    use golden_vess::{RecipientKey, VessParams, select_accepted_dealers};
    use miden_protocol::utils::serde::{ByteWriter, DeserializationError};

    use super::*;
    use crate::storage_key::tests::operator_keys;
    use crate::{EncodedGoldenOperatorKey, GoldenOperatorKeyError, StorageKeyHistoryError};

    // Public test key only. ChaCha20 seed [17; 32] drove three Golden 0.5.0 rotations from
    // operator_keys() to committees of three, two and one, each with threshold one.
    const BUNDLE: &[u8] = include_bytes!("../../tests/fixtures/rotation-v4.bundle");
    const PUBLIC: &[u8] = include_bytes!("../../tests/fixtures/rotation-v3.public");

    #[test]
    fn accepted_rotation_files_retain_their_exact_encoding() -> anyhow::Result<()> {
        let key = EncodedGoldenOperatorKey::from_bytes(BUNDLE)?.decode()?;
        let public = StorageKeyPredecessor::from_bytes(PUBLIC)?;
        assert_eq!(key.predecessor(), public);
        assert_eq!(key.encode().to_bytes().as_slice(), BUNDLE);
        assert_eq!(public.to_bytes(), PUBLIC);
        assert_eq!(
            hex::encode(public.previous.commitment),
            "af45c356b34eae28bf4ecec29c7d68bd5e6612a3de5edbc83729ffe1435e2e78"
        );
        assert_eq!(
            public.fingerprint(),
            "81e7f84a384a7c0081e51ed97d7edd23bb13d6dc676ee85458ba3ed6ded11570"
        );
        Ok(())
    }

    #[test]
    fn rejects_incomplete_or_extended_rotation_files() {
        for end in 0..BUNDLE.len() {
            assert!(
                EncodedGoldenOperatorKey::from_bytes(&BUNDLE[..end]).is_err(),
                "accepted {end} bundle bytes"
            );
        }
        for end in 0..PUBLIC.len() {
            assert!(
                StorageKeyPredecessor::from_bytes(&PUBLIC[..end]).is_err(),
                "accepted {end} public bytes"
            );
        }
        for extra in [&[0][..], &[1, 2, 3]] {
            assert!(EncodedGoldenOperatorKey::from_bytes(&[BUNDLE, extra].concat()).is_err());
            assert!(StorageKeyPredecessor::from_bytes(&[PUBLIC, extra].concat()).is_err());
        }
    }

    enum Change {
        Recipient,
        SetupRoot,
        CommitteeSizes,
        CurrentSetup,
    }

    #[rstest::rstest]
    #[case::recipient(Change::Recipient)]
    #[case::historical_root(Change::SetupRoot)]
    #[case::committee_sizes(Change::CommitteeSizes)]
    #[case::transplanted_history(Change::CurrentSetup)]
    fn history_commitment_binds_each_input(#[case] change: Change) -> anyhow::Result<()> {
        let mut key = EncodedGoldenOperatorKey::from_bytes(BUNDLE)?.decode()?;
        let first = StorageKeyEpoch::new([10; 32]);
        let second = StorageKeyEpoch::new([11; 32]);
        match change {
            Change::Recipient => {
                key.previous.recipient_keys.pop_first();
                let fresh = RecipientKey::<StorageGroup>::generate(&mut OsRng)?;
                key.previous
                    .recipient_keys
                    .insert(StorageGroup::encode_element(&fresh.public_key()));
            },
            Change::SetupRoot => key.previous.setups.get_mut(&first).unwrap().0[0] ^= 1,
            Change::CommitteeSizes => {
                key.previous.setups.get_mut(&first).unwrap().1 -= 1;
                key.previous.setups.get_mut(&second).unwrap().1 += 1;
            },
            Change::CurrentSetup => {
                let mut other = reshare_to_one(&operator_keys(), 12)?;
                other.previous = key.previous;
                key = other;
            },
        }
        let expected = format!(
            "invalid storage key history commitment, expected {}, got {}",
            hex::encode(key.previous.commitment_for(key.setup_context())),
            hex::encode(key.previous.commitment)
        );
        let private = EncodedGoldenOperatorKey::from_bytes(&key.encode().to_bytes())?;
        let error = private.decode().unwrap_err();
        assert!(matches!(
            error,
            GoldenOperatorKeyError::InvalidHistory(StorageKeyHistoryError::Commitment { .. })
        ));
        assert_eq!(error.to_string(), expected);
        let public = StorageKeyPredecessor::from_bytes(&key.predecessor().to_bytes());
        assert_eq!(public.unwrap_err().to_string(), expected);
        Ok(())
    }

    fn completed_runs(
        old: &[GoldenOperatorKey],
        epoch: StorageKeyEpoch,
        recipients: u32,
    ) -> anyhow::Result<[(ReshareConfig<StorageGroup>, ReshareOutput<StorageGroup>); 2]> {
        let previous = old[0].predecessor();
        let index = ParticipantIndex::new(1)?;
        let complete = |kind, run| -> anyhow::Result<_> {
            let recipient = RecipientKey::<StorageGroup>::generate(&mut OsRng)?;
            let mut registry = vec![(index, recipient.public_key())];
            for i in 2..=recipients {
                let extra = RecipientKey::<StorageGroup>::generate(&mut OsRng)?;
                registry.push((ParticipantIndex::new(i)?, extra.public_key()));
            }
            let setup = VessSetup::new(VessParams::Compact, 1, registry)?;
            let config = previous.config(kind, run, epoch, setup)?;
            let board = old
                .iter()
                .map(|key| key.reshare_dealing(&config))
                .collect::<anyhow::Result<Vec<_>>>()?;
            let accepted = select_accepted_dealers(&config, &board)?;
            let output = recipient.complete_reshare(&accepted, index)?;
            Ok((config, output))
        };
        let key = complete(SharingKind::Key, *epoch.as_bytes())?;
        let zero = complete(SharingKind::Zero, derive_vess_context_transition_id(&key.0))?;
        Ok([key, zero])
    }

    pub(crate) fn reshare_to_one(
        old: &[GoldenOperatorKey],
        epoch: u8,
    ) -> anyhow::Result<GoldenOperatorKey> {
        let [(kc, key), (zc, zero)] = completed_runs(old, StorageKeyEpoch::new([epoch; 32]), 1)?;
        old[0].predecessor().complete(&kc, &key, &zc, &zero)
    }

    #[rstest::rstest]
    #[case::key(SharingKind::Key)]
    #[case::zero(SharingKind::Zero)]
    fn rejects_another_sharing_of_the_same_key_and_epoch(
        #[case] kind: SharingKind,
    ) -> anyhow::Result<()> {
        let old = operator_keys();
        let mut other = old[0].predecessor();
        match kind {
            SharingKind::Key => other.setup.decryption_transcript_root[0] ^= 1,
            SharingKind::Zero => other.setup.context_transcript_root[0] ^= 1,
        }
        let [(kc, key), (zc, zero)] = completed_runs(&old, StorageKeyEpoch::new([10; 32]), 1)?;
        let err = other.complete(&kc, &key, &zc, &zero).unwrap_err();
        assert_eq!(err.to_string(), format!("unexpected {kind:?} sharing predecessor"));
        Ok(())
    }

    #[rstest::rstest]
    #[case::missing_pair(false, false)]
    #[case::extra_pair(true, false)]
    #[case::adjusted_count(false, true)]
    fn enforces_counts_across_different_committee_sizes(
        #[case] extra: bool,
        #[case] adjust: bool,
    ) -> anyhow::Result<()> {
        let old = operator_keys();
        let [(kc, key), (zc, zero)] = completed_runs(&old, StorageKeyEpoch::new([10; 32]), 3)?;
        let first = old[0].predecessor().complete(&kc, &key, &zc, &zero)?;
        let next = reshare_to_one(std::slice::from_ref(&first), 11)?;
        let mut encoded = next.encode();
        let mut public = next.predecessor();
        EncodedGoldenOperatorKey::from_bytes(&encoded.to_bytes())?.decode()?;
        StorageKeyPredecessor::from_bytes(&public.to_bytes())?;
        for key in first.previous.recipient_keys.iter().take(2) {
            if extra {
                let fresh = RecipientKey::<StorageGroup>::generate(&mut OsRng)?;
                encoded
                    .previous
                    .recipient_keys
                    .insert(StorageGroup::encode_element(&fresh.public_key()));
            } else {
                encoded.previous.recipient_keys.remove(key);
            }
        }
        if adjust {
            encoded.previous.setups.get_mut(&first.key_epoch()).unwrap().1 -= 1;
        } else {
            // Exercise count validation even if the history commitment is recomputed.
            encoded.previous.commitment = encoded.previous.commitment_for(next.setup_context());
        }
        public.previous.clone_from(&encoded.previous);
        let error =
            EncodedGoldenOperatorKey::from_bytes(&encoded.to_bytes())?.decode().unwrap_err();
        let expected = if adjust {
            assert!(matches!(
                error,
                GoldenOperatorKeyError::InvalidHistory(StorageKeyHistoryError::Commitment { .. })
            ));
            format!(
                "invalid storage key history commitment, expected {}, got {}",
                hex::encode(public.previous.commitment_for(&public.setup)),
                hex::encode(next.previous.commitment)
            )
        } else {
            assert!(matches!(
                error,
                GoldenOperatorKeyError::InvalidHistory(StorageKeyHistoryError::RecipientKeys {
                    expected: 8,
                    ..
                })
            ));
            format!(
                "invalid storage key history recipient keys, expected 8, got {}",
                if extra { 10 } else { 6 }
            )
        };
        assert_eq!(error.to_string(), expected);
        let error = StorageKeyPredecessor::from_bytes(&public.to_bytes()).unwrap_err();
        assert_eq!(error.to_string(), expected);
        Ok(())
    }

    #[rstest::rstest]
    #[case::minimum(&[0, 1], true)]
    #[case::maximum(&[0, MAX_RECIPIENTS], true)]
    #[case::oversized(&[0, MAX_RECIPIENTS + 1], false)]
    #[case::no_initial(&[1, 1], false)]
    #[case::two_initial(&[0, 0, 2], false)]
    fn historical_committee_sizes(
        #[case] sizes: &[usize],
        #[case] valid: bool,
    ) -> anyhow::Result<()> {
        let mut key = reshare_to_one(&operator_keys(), 10)?;
        let history = &mut key.previous;
        history.setups.clear();
        for (i, &count) in sizes.iter().enumerate() {
            let epoch = StorageKeyEpoch::new([u8::try_from(i)?; 32]);
            history.setups.insert(epoch, ([9; 32], u32::try_from(count)?));
            for _ in 0..2 * count {
                let fresh = RecipientKey::<StorageGroup>::generate(&mut OsRng)?;
                history.recipient_keys.insert(StorageGroup::encode_element(&fresh.public_key()));
            }
        }
        history.commitment = history.commitment_for(key.bundle.setup_context());
        let bundle = key.encode().to_bytes();
        let public = key.predecessor().to_bytes();
        let private_result = EncodedGoldenOperatorKey::from_bytes(&bundle);
        let public_result = StorageKeyPredecessor::from_bytes(&public);
        if valid {
            assert_eq!(private_result?.decode()?.encode().to_bytes(), bundle);
            assert_eq!(public_result?.to_bytes(), public);
        } else if sizes[1] > MAX_RECIPIENTS {
            let expected = format!(
                "epoch {} has {} historical recipients, maximum {MAX_RECIPIENTS}",
                hex::encode([1; 32]),
                sizes[1]
            );
            assert!(
                matches!(private_result, Err(DeserializationError::InvalidValue(message)) if message == expected)
            );
            let error = public_result.unwrap_err().downcast::<DeserializationError>()?;
            assert!(
                matches!(error, DeserializationError::InvalidValue(message) if message == expected)
            );
        } else {
            let expected = format!(
                "invalid storage key history initial DKG epochs, expected 1, got {}",
                sizes.iter().filter(|&&count| count == 0).count()
            );
            let error = private_result?.decode().unwrap_err();
            assert!(matches!(
                error,
                GoldenOperatorKeyError::InvalidHistory(
                    StorageKeyHistoryError::InitialEpochs { .. }
                )
            ));
            assert_eq!(error.to_string(), expected);
            assert_eq!(public_result.unwrap_err().to_string(), expected);
        }
        Ok(())
    }

    #[rstest::rstest]
    #[case::before_counts(2, 1)]
    #[case::before_commitments(3, 2)]
    fn rejects_superseded_rotation_formats(
        #[case] private_version: u8,
        #[case] public_version: u8,
    ) -> anyhow::Result<()> {
        let key = reshare_to_one(&operator_keys(), 10)?;
        let mut history = Vec::new();
        if private_version == 2 {
            let roots: super::super::EpochSetups =
                key.previous.setups.iter().map(|(epoch, (root, _))| (*epoch, *root)).collect();
            roots.write_into(&mut history);
        } else {
            key.previous.setups.write_into(&mut history);
        }
        key.previous.recipient_keys.write_into(&mut history);

        let encoded = key.encode();
        let mut bundle = Zeroizing::new(b"miden-validator-storage-key".to_vec());
        bundle.push(private_version);
        bundle.extend_from_slice(encoded.bundle.key_epoch.as_bytes());
        bundle.extend_from_slice(&history);
        for field in [
            &encoded.bundle.setup_context,
            &encoded.bundle.public_key_set,
            &*encoded.secret_share,
        ] {
            bundle.write_u32(u32::try_from(field.len())?);
            bundle.extend_from_slice(field);
        }
        let mut public = b"miden-validator-storage-public".to_vec();
        public.push(public_version);
        encoded.bundle.setup_context.write_into(&mut public);
        encoded.bundle.public_key_set.write_into(&mut public);
        public.extend_from_slice(&history);

        assert!(matches!(EncodedGoldenOperatorKey::from_bytes(&bundle),
            Err(DeserializationError::InvalidValue(message)) if message == "unsupported storage key bundle format"));
        assert_eq!(
            StorageKeyPredecessor::from_bytes(&public).unwrap_err().to_string(),
            "invalid storage public header"
        );
        Ok(())
    }

    #[test]
    fn rejects_reordered_recipient_keys() -> anyhow::Result<()> {
        let key = reshare_to_one(&operator_keys(), 10)?;
        let first = key.previous.recipient_keys.first().unwrap();
        let reorder = |bytes: &mut [u8]| {
            let offset = bytes.windows(first.len()).position(|window| window == first).unwrap();
            bytes[offset..offset + 2 * first.len()].rotate_left(first.len());
        };
        let mut bundle = key.encode().to_bytes();
        reorder(&mut bundle);
        let error = EncodedGoldenOperatorKey::from_bytes(&bundle).unwrap_err();
        assert!(error.to_string().contains("noncanonical storage key history"));
        let mut public = key.predecessor().to_bytes();
        reorder(&mut public);
        let error = StorageKeyPredecessor::from_bytes(&public).unwrap_err();
        assert_eq!(error.to_string(), "noncanonical storage public state");
        Ok(())
    }

    #[test]
    fn rejects_invalid_recipient_history_in_private_and_public_files() -> anyhow::Result<()> {
        let next = reshare_to_one(&operator_keys(), 10)?;
        for invalid in [None, Some([0; 33]), Some([0xff; 33])] {
            let mut encoded = next.encode();
            encoded.previous.recipient_keys.pop_first();
            encoded.previous.recipient_keys.extend(invalid);
            let mut public = next.predecessor();
            public.previous.clone_from(&encoded.previous);
            assert!(EncodedGoldenOperatorKey::from_bytes(&encoded.to_bytes()).is_err());
            assert!(StorageKeyPredecessor::from_bytes(&public.to_bytes()).is_err());
        }
        Ok(())
    }

    #[test]
    fn reshared_bundle_rejects_reuse_of_either_recipient_key() -> anyhow::Result<()> {
        let old = operator_keys();
        let [(key_config, key), (zero_config, zero)] =
            completed_runs(&old, StorageKeyEpoch::new([10; 32]), 1)?;
        let next = old[0].predecessor().complete(&key_config, &key, &zero_config, &zero)?;
        let bytes = next.encode().into_parts().unwrap_err().to_bytes();
        let loaded = EncodedGoldenOperatorKey::from_bytes(&bytes)?.decode()?;
        assert_eq!(loaded.sealing_key(), old[0].sealing_key());
        let state = StorageKeyPredecessor::from_bytes(&loaded.predecessor().to_bytes())?;
        for config in [key_config, zero_config] {
            let result = state.config(
                SharingKind::Key,
                [4; 32],
                StorageKeyEpoch::new([11; 32]),
                config.recipients().clone(),
            );
            assert!(result.unwrap_err().to_string().contains("reused"));
        }
        Ok(())
    }
}
