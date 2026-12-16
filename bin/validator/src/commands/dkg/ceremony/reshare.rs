//! Authenticated Simple VESS boards for a storage-key rotation.

use std::collections::BTreeMap;
use std::path::PathBuf;

use anyhow::{Context, ensure};
use futures::future::try_join_all;
use golden_core::{ParticipantIndex, TranscriptBuilder};
use golden_ehtdh1::derive_vess_context_transition_id;
use golden_vess::wire::{MAX_WIRE_BYTES, WireMessage, from_wire_bytes, to_wire_bytes};
use golden_vess::{
    EpochEncryptionKey,
    RecipientKey,
    ReshareConfig,
    ReshareDealing,
    SharingKind,
    VessParams,
    VessSetup,
    select_accepted_dealers,
};
use miden_node_tracing::info;
use miden_protocol::crypto::dsa::ecdsa_k256_keccak::PublicKey;
use miden_protocol::utils::serde::Serializable;
use miden_validator::{GoldenOperatorKey, StorageKeyPublicState};
use rand_core_06::OsRng;

use super::super::wire::WireCodec;
use super::super::{CeremonyAttempt, ValidatorStorageKey, check_output_file};
use super::completion::ReshareCompletion;
use super::{Ceremony, Session, StorageGroup};

const DOMAIN: &[u8] = b"miden-validator-reshare-v1";

#[derive(clap::Args)]
pub(in crate::commands::dkg) struct RotationOptions {
    /// Trusted public state from dkg export-public.
    #[arg(long, value_name = "FILE")]
    previous_public: PathBuf,

    /// Repeat for every previous validator, including absent members.
    #[arg(long = "old-validator", required = true, value_name = "PUBLIC_KEY")]
    old: Vec<String>,

    /// Repeat for every validator that will receive a share, including continuing members.
    #[arg(long = "new-validator", required = true, value_name = "PUBLIC_KEY")]
    new: Vec<String>,

    /// Local accepted bundle. Required only for members of the old set.
    #[arg(long, value_name = "FILE")]
    old_bundle: Option<PathBuf>,

    /// New private bundle. Required only for members of the new set.
    #[arg(long, value_name = "FILE")]
    output_file: Option<PathBuf>,
}

/// The old and new rosters assign indices independently, in the same order as initial DKG.
struct Roster(BTreeMap<Vec<u8>, ParticipantIndex>);

impl Roster {
    fn new(keys: &[String]) -> anyhow::Result<Self> {
        let mut keys = keys
            .iter()
            .map(|key| PublicKey::from_hex(key).map(|key| key.to_bytes()))
            .collect::<Result<Vec<_>, _>>()?;
        keys.sort();
        let mut members = BTreeMap::new();
        for (offset, key) in keys.into_iter().enumerate() {
            let index = ParticipantIndex::new(u32::try_from(offset + 1)?)?;
            ensure!(members.insert(key, index).is_none(), "duplicate validator in rotation roster");
        }
        Ok(Self(members))
    }

    fn identity(&self, index: ParticipantIndex) -> String {
        self.0
            .iter()
            .find_map(|(key, i)| (*i == index).then(|| hex::encode(key)))
            .expect("message index came from this roster")
    }

    fn index(&self, key: &PublicKey) -> Option<ParticipantIndex> {
        self.0.get(&key.to_bytes()).copied()
    }
}

pub(in crate::commands::dkg) struct Rotation {
    previous: StorageKeyPublicState,
    old: Roster,
    new: Roster,
    dealer: Option<GoldenOperatorKey>,
    recipient: Option<(ParticipantIndex, PathBuf)>,
}

impl Rotation {
    pub(in crate::commands::dkg) fn new(
        ceremony: &Ceremony,
        options: RotationOptions,
    ) -> anyhow::Result<Self> {
        let previous = StorageKeyPublicState::from_bytes(&fs_err::read(options.previous_public)?)?;
        previous.check_epoch(ceremony.epoch)?;
        let setup = previous.sealing_bundle().setup_context();
        let old = Roster::new(&options.old)?;
        let new = Roster::new(&options.new)?;
        ensure!(
            old.0.values().eq(&setup.participants),
            "old roster has {} entries, expected storage indices {:?}",
            old.0.len(),
            setup.participants
        );
        ensure!(
            ceremony.threshold.get() <= new.0.len(),
            "threshold {} exceeds new roster size {}",
            ceremony.threshold,
            new.0.len()
        );
        let mut dealers = 0;
        let mut recipients = 0;
        for key in &ceremony.validator_set {
            let was_member = old.index(key).is_some();
            let is_member = new.index(key).is_some();
            ensure!(was_member || is_member, "validator {key} outside both rotation rosters");
            dealers += usize::from(was_member);
            recipients += usize::from(is_member);
        }
        ensure!(
            recipients == new.0.len(),
            "expected {} new validators, found {recipients}",
            new.0.len()
        );
        ensure!(
            dealers >= setup.threshold,
            "expected at least {} old validators, found {dealers}",
            setup.threshold
        );

        let local = ceremony.signer.public_key();
        let dealer = match (old.index(&local), options.old_bundle) {
            (Some(index), Some(file)) => {
                let key = ValidatorStorageKey { file }.load()?;
                ensure!(
                    key.participant() == index,
                    "old bundle does not match validator {local}, expected index {}, got {}",
                    index.get(),
                    key.participant().get()
                );
                let actual = key.public_state();
                ensure!(
                    actual == &previous,
                    "old public state mismatch for validator {local}, expected {}, got {}",
                    previous.fingerprint(),
                    actual.fingerprint()
                );
                Some(key)
            },
            (None, None) => None,
            _ => {
                anyhow::bail!("supply --old-bundle exactly when participating as an old validator")
            },
        };
        let recipient = match (new.index(&local), options.output_file) {
            (Some(index), Some(file)) => {
                check_output_file(&file)?;
                Some((index, file))
            },
            (None, None) => None,
            _ => anyhow::bail!("supply --output-file exactly when receiving a new share"),
        };
        Ok(Self { previous, old, new, dealer, recipient })
    }

    pub(in crate::commands::dkg) async fn run(
        self,
        ceremony: &Ceremony,
        mut session: Session,
        attempt: &CeremonyAttempt,
    ) -> anyhow::Result<()> {
        let mut transcript = TranscriptBuilder::with_prefix(DOMAIN, b"transition");
        transcript.bytes(b"session", &session.id.encode());
        transcript.bytes(b"previous", &self.previous.to_bytes());
        for key in self.old.0.keys() {
            transcript.bytes(b"old", key);
        }
        for key in self.new.0.keys() {
            transcript.bytes(b"new", key);
        }
        let transition = transcript.root();
        session.confirm_reshare(transition).await.context("rotation inputs disagree")?;

        let (key_config, key_secret) =
            self.register(ceremony, &mut session, SharingKind::Key, transition).await?;
        let zero_id = derive_vess_context_transition_id(&key_config);
        let (zero_config, zero_secret) =
            self.register(ceremony, &mut session, SharingKind::Zero, zero_id).await?;
        ensure!(
            !key_config.recipients().recipients().values().any(|key| zero_config
                .recipients()
                .recipients()
                .values()
                .any(|other| key == other)),
            "recipient encryption key reused across VESS runs"
        );
        // The zero configuration commits to the key configuration through its transition ID.
        session
            .confirm_reshare(zero_config.root())
            .await
            .context("VESS registries disagree")?;

        info!(
            "VESS recipient registries confirmed",
            dkg.recipients = self.new.0.len() #[nonstandard]
        );

        let keys = self.board(&mut session, &key_config).await?;
        info!("VESS key dealing board confirmed", dkg.dealings = keys.len() #[nonstandard]);
        let zeros = self.board(&mut session, &zero_config).await?;
        info!("VESS zero dealing board confirmed", dkg.dealings = zeros.len() #[nonstandard]);
        let keys = select_accepted_dealers(&key_config, keys.values())?;
        let zeros = select_accepted_dealers(&zero_config, zeros.values())?;

        let public_output = if let Some((index, file)) = self.recipient {
            let key =
                key_secret.context("missing key recipient")?.complete_reshare(&keys, index)?;
            let zero =
                zero_secret.context("missing zero recipient")?.complete_reshare(&zeros, index)?;
            let operator = self.previous.complete(&key_config, &key, &zero_config, &zero)?;
            attempt.checkpoint().await?;
            Ceremony::persist_key(&file, &operator)?;
            let (_, commitment) = operator.export_sealing_bundle();
            Some((operator.public_state().fingerprint(), commitment))
        } else {
            None
        };

        attempt.checkpoint().await?;
        let completion = ReshareCompletion::new(session.id, &keys, &zeros);
        session
            .confirm_completion(&completion)
            .await
            .context("resharing completion unconfirmed")?;
        if let Some((fingerprint, commitment)) = public_output {
            println!("Storage public state fingerprint: {fingerprint}");
            println!("DKG output commitment: {commitment}");
        }
        info!("Every incoming validator confirmed storage key bundle persistence");
        Ok(())
    }

    async fn register(
        &self,
        ceremony: &Ceremony,
        session: &mut Session,
        kind: SharingKind,
        run: [u8; 32],
    ) -> anyhow::Result<(ReshareConfig<StorageGroup>, Option<RecipientKey<StorageGroup>>)> {
        let (secret, local) = if let Some((index, _)) = &self.recipient {
            let secret = RecipientKey::<StorageGroup>::generate(&mut OsRng)?;
            let public = EpochEncryptionKey::<StorageGroup>::new(run, *index, secret.public_key())?;
            (Some(secret), Some((*index, public)))
        } else {
            (None, None)
        };
        let registrations = session.collect_reshare(&self.new, local).await?;
        let mut entries = Vec::new();
        for (index, registration) in registrations {
            ensure!(
                registration.run_id() == run && registration.participant() == index,
                "VESS registration from {} expected index {} and run {}, got {} and {}",
                self.new.identity(index),
                index.get(),
                hex::encode(run),
                registration.participant().get(),
                hex::encode(registration.run_id())
            );
            entries.push((index, *registration.public_key()));
        }
        let setup = VessSetup::new(VessParams::Compact, ceremony.threshold.get(), entries)?;
        Ok((self.previous.config(kind, run, ceremony.epoch, setup)?, secret))
    }

    /// Finalize every contribution in old index order before Golden selects valid dealers.
    async fn board(
        &self,
        session: &mut Session,
        config: &ReshareConfig<StorageGroup>,
    ) -> anyhow::Result<BTreeMap<ParticipantIndex, ReshareDealing<StorageGroup>>> {
        let local = self
            .dealer
            .as_ref()
            .map(|key| key.reshare_dealing(config).map(|message| (key.participant(), message)))
            .transpose()?;
        let board = session.collect_reshare(&self.old, local).await?;
        let mut transcript = TranscriptBuilder::with_prefix(DOMAIN, b"board");
        transcript.bytes(b"config", &config.root());
        for (&index, message) in &board {
            ensure!(
                message.dealer == index && message.config_root == config.root(),
                "VESS dealing from {} expected index {} and config {}, got {} and {}",
                self.old.identity(index),
                index.get(),
                hex::encode(config.root()),
                message.dealer.get(),
                hex::encode(message.config_root)
            );
            transcript.participant(b"dealer", index);
            transcript.bytes(b"dealing", &message.dealing.root());
        }
        session
            .confirm_reshare(transcript.root())
            .await
            .context("VESS boards disagree")?;
        Ok(board)
    }
}

impl Session {
    async fn confirm_reshare(&mut self, root: [u8; 32]) -> anyhow::Result<()> {
        try_join_all(self.authenticated_peers.iter_mut().map(|peer| async move {
            ensure!(
                peer.exchange_reshare(&root, root.len()).await? == root,
                "resharing commitment mismatch from {}",
                peer.validator_public_key()
            );
            Ok::<_, anyhow::Error>(())
        }))
        .await?;
        Ok(())
    }

    /// Only authenticated members of the sending roster may contribute to this round.
    async fn collect_reshare<T: WireMessage>(
        &mut self,
        roster: &Roster,
        local: Option<(ParticipantIndex, T)>,
    ) -> anyhow::Result<BTreeMap<ParticipantIndex, T>> {
        let bytes = local.as_ref().map_or_else(Vec::new, |(_, message)| to_wire_bytes(message));
        let messages = try_join_all(self.authenticated_peers.iter_mut().map(|peer| {
            let bytes = &bytes;
            async move {
                let index = roster.index(peer.validator_public_key());
                let limit = if index.is_some() { MAX_WIRE_BYTES } else { 0 };
                let received = peer.exchange_reshare(bytes, limit).await?;
                match index {
                    Some(i) => Ok::<_, anyhow::Error>(Some((i, from_wire_bytes::<T>(&received)?))),
                    None => Ok(None),
                }
            }
        }))
        .await?;
        Ok(messages.into_iter().flatten().chain(local).collect())
    }
}
