//! Public predecessor state and local share operations for a storage-key transition.

use std::io::Cursor;

use anyhow::ensure;
use golden_core::{GoldenGroup, Share};
use golden_ehtdh1::wire::{from_wire_bytes, to_wire_bytes};
use golden_ehtdh1::{SetupContext, material_from_vess_outputs};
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

use super::{
    GoldenOperatorKey,
    GoldenSealingBundle,
    ReshareHistory,
    StorageGroup,
    StorageKeyEpoch,
    StorageKeyPublicState,
};

impl GoldenOperatorKey {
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

impl StorageKeyPublicState {
    const HEADER: &[u8] = b"miden-validator-storage-public\x03";

    /// Encodes public material for comparison with the old validators' local bundles.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Self::HEADER.to_vec();
        to_wire_bytes(self.bundle.setup_context()).write_into(&mut bytes);
        to_wire_bytes(self.bundle.public_key_set()).write_into(&mut bytes);
        self.history.write_into(&mut bytes);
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
        let history = ReshareHistory::read_from(&mut source)?;
        let epoch = StorageKeyEpoch::new(setup.epoch);
        ensure!(!history.setups.contains_key(&epoch), "repeated storage epoch");
        let bundle = GoldenSealingBundle::new(epoch, setup, public)?;
        let state = Self::new(bundle, history)?;
        ensure!(bytes == state.to_bytes(), "noncanonical storage public state");
        Ok(state)
    }

    /// Rejects epoch reuse even across several consecutive rotations.
    pub fn check_epoch(&self, epoch: StorageKeyEpoch) -> anyhow::Result<()> {
        ensure!(
            epoch != self.bundle.key_epoch() && !self.history.setups.contains_key(&epoch),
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
                !self.history.recipient_keys.contains(&StorageGroup::encode_element(key)),
                "VESS recipient key reused from an earlier rotation"
            );
        }
        let old = self.old_state(kind)?;
        // Largest f satisfying both secrecy (f < t) and availability (t <= n - f).
        let bound = |n: usize, t: usize| (t - 1).min(n - t);
        let setup = self.bundle.setup_context();
        let bounds = CorruptionBounds {
            old: bound(setup.participants.len(), setup.threshold),
            new: bound(recipients.recipients().len(), recipients.threshold()),
        };
        Ok(ReshareConfig::new(
            transition,
            setup.epoch,
            *epoch.as_bytes(),
            old,
            recipients,
            bounds,
        )?)
    }

    fn old_state(&self, kind: SharingKind) -> anyhow::Result<OldEpochState<StorageGroup>> {
        let setup = self.bundle.setup_context();
        let public = self.bundle.public_key_set();
        let (joint, root) = match kind {
            SharingKind::Key => (public.joint_public_key, setup.decryption_transcript_root),
            SharingKind::Zero => (StorageGroup::identity(), setup.context_transcript_root),
        };
        let shares = public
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
        Ok(OldEpochState::new(public.threshold, joint, shares, root, kind)?)
    }

    /// Validates both completed runs and retains the original sealing metadata for old records.
    pub fn complete(
        &self,
        key_config: &ReshareConfig<StorageGroup>,
        key: &ReshareOutput<StorageGroup>,
        zero_config: &ReshareConfig<StorageGroup>,
        zero: &ReshareOutput<StorageGroup>,
    ) -> anyhow::Result<GoldenOperatorKey> {
        let setup = self.bundle.setup_context();
        for (kind, config) in [(SharingKind::Key, key_config), (SharingKind::Zero, zero_config)] {
            ensure!(
                config.old_epoch() == setup.epoch
                    && config.predecessor().root() == self.old_state(kind)?.root(),
                "unexpected {kind:?} sharing predecessor"
            );
        }
        let material = material_from_vess_outputs(key_config, key, zero_config, zero)?;
        ensure!(
            material.public_key_set.joint_public_key
                == self.bundle.public_key_set().joint_public_key,
            "resharing changed the storage key or predecessor"
        );
        let epoch = StorageKeyEpoch::new(material.setup_context.epoch);
        self.check_epoch(epoch)?;
        let mut history = self.history.clone();
        for config in [key_config, zero_config] {
            for key in config.recipients().recipients().values() {
                ensure!(
                    history.recipient_keys.insert(StorageGroup::encode_element(key)),
                    "repeated VESS recipient key"
                );
            }
        }
        let count = if self.history.setups.is_empty() {
            0
        } else {
            u32::try_from(setup.participants.len())?
        };
        history.setups.insert(self.bundle.key_epoch(), (setup.root(), count));
        history.commitment = history.commitment_for(&material.setup_context);
        let bundle = GoldenSealingBundle::new(
            epoch,
            material.setup_context.clone(),
            material.public_key_set.clone(),
        )?;
        let public = Self::new(bundle, history)?;
        Ok(GoldenOperatorKey::with_share(public, material.secret_share.clone())?)
    }
}

#[cfg(any(test, feature = "testing"))]
pub(crate) mod testing {
    use golden_core::ParticipantIndex;
    use golden_ehtdh1::derive_vess_context_transition_id;
    use golden_vess::{
        RecipientKey,
        ReshareConfig,
        ReshareOutput,
        SharingKind,
        VessParams,
        VessSetup,
        select_accepted_dealers,
    };
    use rand_core_06::OsRng;

    use super::{GoldenOperatorKey, StorageGroup, StorageKeyEpoch};

    // Public test key only. ChaCha20 seed [17; 32] drove three Golden 0.5.0 rotations from
    // operator_keys() to committees of three, two and one, each with threshold one.
    pub const ROTATION_BUNDLE: &[u8] = include_bytes!("../../tests/fixtures/rotation-v4.bundle");
    pub const ROTATION_PUBLIC: &[u8] = include_bytes!("../../tests/fixtures/rotation-v3.public");

    pub(super) fn completed_runs(
        old: &[GoldenOperatorKey],
        epoch: StorageKeyEpoch,
        recipients: u32,
    ) -> anyhow::Result<[(ReshareConfig<StorageGroup>, ReshareOutput<StorageGroup>); 2]> {
        let previous = old
            .first()
            .ok_or_else(|| anyhow::anyhow!("resharing requires an operator"))?
            .public_state();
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

    pub fn reshare_to_one(
        old: &[GoldenOperatorKey],
        epoch: u8,
    ) -> anyhow::Result<GoldenOperatorKey> {
        let [(kc, key), (zc, zero)] = completed_runs(old, StorageKeyEpoch::new([epoch; 32]), 1)?;
        old[0].public_state().complete(&kc, &key, &zc, &zero)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use golden_vess::RecipientKey;
    use golden_vess::params::MAX_RECIPIENTS;
    use miden_protocol::utils::serde::{ByteWriter, DeserializationError};

    use super::testing::{
        ROTATION_BUNDLE as BUNDLE,
        ROTATION_PUBLIC as PUBLIC,
        completed_runs,
        reshare_to_one,
    };
    use super::*;
    use crate::storage_key::tests::operator_keys;
    use crate::{EncodedGoldenOperatorKey, GoldenOperatorKeyError, StorageKeyHistoryError};

    #[test]
    fn resharing_requires_an_operator() {
        let error = reshare_to_one(&[], 10).unwrap_err();
        assert_eq!(error.to_string(), "resharing requires an operator");
    }

    #[test]
    fn accepted_rotation_files_retain_their_exact_encoding() -> anyhow::Result<()> {
        let key = EncodedGoldenOperatorKey::from_bytes(BUNDLE)?.decode()?;
        let public = StorageKeyPublicState::from_bytes(PUBLIC)?;
        assert_eq!(key.public_state(), &public);
        assert_eq!(key.encode().to_bytes().as_slice(), BUNDLE);
        assert_eq!(public.to_bytes(), PUBLIC);
        assert_eq!(
            hex::encode(public.history.commitment),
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
                StorageKeyPublicState::from_bytes(&PUBLIC[..end]).is_err(),
                "accepted {end} public bytes"
            );
        }
        for extra in [&[0][..], &[1, 2, 3]] {
            assert!(EncodedGoldenOperatorKey::from_bytes(&[BUNDLE, extra].concat()).is_err());
            assert!(StorageKeyPublicState::from_bytes(&[PUBLIC, extra].concat()).is_err());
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
                key.public.history.recipient_keys.pop_first();
                let fresh = RecipientKey::<StorageGroup>::generate(&mut OsRng)?;
                key.public
                    .history
                    .recipient_keys
                    .insert(StorageGroup::encode_element(&fresh.public_key()));
            },
            Change::SetupRoot => key.public.history.setups.get_mut(&first).unwrap().0[0] ^= 1,
            Change::CommitteeSizes => {
                key.public.history.setups.get_mut(&first).unwrap().1 -= 1;
                key.public.history.setups.get_mut(&second).unwrap().1 += 1;
            },
            Change::CurrentSetup => {
                let mut other = reshare_to_one(&operator_keys(), 12)?;
                other.public.history = key.public.history;
                key = other;
            },
        }
        let expected = format!(
            "invalid storage key history commitment, expected {}, got {}",
            hex::encode(key.public.history.commitment_for(key.setup_context())),
            hex::encode(key.public.history.commitment)
        );
        let private = EncodedGoldenOperatorKey::from_bytes(&key.encode().to_bytes())?;
        let error = private.decode().unwrap_err();
        assert!(matches!(
            error,
            GoldenOperatorKeyError::InvalidHistory(StorageKeyHistoryError::Commitment { .. })
        ));
        assert_eq!(error.to_string(), expected);
        let public = StorageKeyPublicState::from_bytes(&key.public_state().to_bytes());
        assert_eq!(public.unwrap_err().to_string(), expected);
        Ok(())
    }

    #[rstest::rstest]
    #[case::key(SharingKind::Key)]
    #[case::zero(SharingKind::Zero)]
    fn rejects_another_sharing_of_the_same_key_and_epoch(
        #[case] kind: SharingKind,
    ) -> anyhow::Result<()> {
        let old = operator_keys();
        let mut other = old[0].public_state().clone();
        match kind {
            SharingKind::Key => other.bundle.setup_context.decryption_transcript_root[0] ^= 1,
            SharingKind::Zero => other.bundle.setup_context.context_transcript_root[0] ^= 1,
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
        let first = old[0].public_state().complete(&kc, &key, &zc, &zero)?;
        let next = reshare_to_one(std::slice::from_ref(&first), 11)?;
        let mut encoded = next.encode();
        let mut public = next.public_state().clone();
        EncodedGoldenOperatorKey::from_bytes(&encoded.to_bytes())?.decode()?;
        StorageKeyPublicState::from_bytes(&public.to_bytes())?;
        for key in first.public.history.recipient_keys.iter().take(2) {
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
        public.history.clone_from(&encoded.previous);
        let error =
            EncodedGoldenOperatorKey::from_bytes(&encoded.to_bytes())?.decode().unwrap_err();
        let expected = if adjust {
            assert!(matches!(
                error,
                GoldenOperatorKeyError::InvalidHistory(StorageKeyHistoryError::Commitment { .. })
            ));
            format!(
                "invalid storage key history commitment, expected {}, got {}",
                hex::encode(public.history.commitment_for(public.bundle.setup_context())),
                hex::encode(next.public.history.commitment)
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
        let error = StorageKeyPublicState::from_bytes(&public.to_bytes()).unwrap_err();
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
        let history = &mut key.public.history;
        history.setups.clear();
        for (i, &count) in sizes.iter().enumerate() {
            let epoch = StorageKeyEpoch::new([u8::try_from(i)?; 32]);
            history.setups.insert(epoch, ([9; 32], u32::try_from(count)?));
            for _ in 0..2 * count {
                let fresh = RecipientKey::<StorageGroup>::generate(&mut OsRng)?;
                history.recipient_keys.insert(StorageGroup::encode_element(&fresh.public_key()));
            }
        }
        history.commitment = history.commitment_for(key.public.bundle.setup_context());
        let bundle = key.encode().to_bytes();
        let public = key.public_state().to_bytes();
        let private_result = EncodedGoldenOperatorKey::from_bytes(&bundle);
        let public_result = StorageKeyPublicState::from_bytes(&public);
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
            let roots: super::super::EpochSetups = key
                .public
                .history
                .setups
                .iter()
                .map(|(epoch, (root, _))| (*epoch, *root))
                .collect();
            roots.write_into(&mut history);
        } else {
            key.public.history.setups.write_into(&mut history);
        }
        key.public.history.recipient_keys.write_into(&mut history);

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
            StorageKeyPublicState::from_bytes(&public).unwrap_err().to_string(),
            "invalid storage public header"
        );
        Ok(())
    }

    #[test]
    fn rejects_reordered_recipient_keys() -> anyhow::Result<()> {
        let key = reshare_to_one(&operator_keys(), 10)?;
        let first = key.public.history.recipient_keys.first().unwrap();
        let reorder = |bytes: &mut [u8]| {
            let offset = bytes.windows(first.len()).position(|window| window == first).unwrap();
            bytes[offset..offset + 2 * first.len()].rotate_left(first.len());
        };
        let mut bundle = key.encode().to_bytes();
        reorder(&mut bundle);
        let error = EncodedGoldenOperatorKey::from_bytes(&bundle).unwrap_err();
        assert!(error.to_string().contains("noncanonical storage key history"));
        let mut public = key.public_state().to_bytes();
        reorder(&mut public);
        let error = StorageKeyPublicState::from_bytes(&public).unwrap_err();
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
            let mut public = next.public_state().clone();
            public.history.clone_from(&encoded.previous);
            assert!(EncodedGoldenOperatorKey::from_bytes(&encoded.to_bytes()).is_err());
            assert!(StorageKeyPublicState::from_bytes(&public.to_bytes()).is_err());
        }
        Ok(())
    }

    #[test]
    fn reshared_bundle_rejects_reuse_of_either_recipient_key() -> anyhow::Result<()> {
        let old = operator_keys();
        let [(key_config, key), (zero_config, zero)] =
            completed_runs(&old, StorageKeyEpoch::new([10; 32]), 1)?;
        let next = old[0].public_state().complete(&key_config, &key, &zero_config, &zero)?;
        let bytes = next.encode().into_parts().unwrap_err().to_bytes();
        let loaded = EncodedGoldenOperatorKey::from_bytes(&bytes)?.decode()?;
        assert_eq!(loaded.sealing_key(), old[0].sealing_key());
        let state = StorageKeyPublicState::from_bytes(&loaded.public_state().to_bytes())?;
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
