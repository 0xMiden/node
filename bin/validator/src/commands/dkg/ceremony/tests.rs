use std::num::NonZeroUsize;
use std::sync::Arc;

use iroh::address_lookup::memory::MemoryLookup;
use iroh::endpoint::presets;
use iroh::{Endpoint, EndpointId, SecretKey as IrohSecretKey};
use miden_protocol::crypto::dsa::ecdsa_k256_keccak::{PublicKey, SigningKey};
use miden_protocol::utils::serde::Deserializable;
use miden_validator::{StorageKeyEpoch, ValidatorSigner};
use rand_core_06::OsRng;

use super::super::wire::WireCodec;
use super::ceremony_config::CeremonyConfig;
use super::session::{CeremonyNonce, SessionId};
use super::{Ceremony, CeremonyKind, ParticipantRegistry};

mod authentication;
mod configuration;
mod connections;

type TestResult = Result<(), Box<dyn std::error::Error>>;
type TestResultWith<T> = Result<T, Box<dyn std::error::Error>>;

fn test_signing_key(seed: u8) -> SigningKey {
    SigningKey::read_from_bytes(&[seed; 32]).expect("test signing key must decode")
}

#[rstest::rstest]
#[case::participate(CeremonyKind::Participate, 0)]
#[case::reshare(CeremonyKind::Reshare, 1)]
fn ceremony_config_v4_encoding(#[case] kind: CeremonyKind, #[case] tag: u8) {
    let expected = CeremonyConfig::new(
        &[test_signing_key(1).public_key(), test_signing_key(2).public_key()],
        2,
        StorageKeyEpoch::new(std::array::from_fn(|i| u8::try_from(i).unwrap())),
        kind,
    );
    let mut encoded = hex::decode(concat!(
        "aa0d5c2e2729fb7d11ec031b3f2b9d26b73e8d46c3fd560777a4175d34b8fd5a",
        "02000000",
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
    ))
    .unwrap();
    encoded.push(tag);
    assert_eq!(CeremonyConfig::decode(&encoded).unwrap(), expected);
    assert_eq!(expected.encode(), encoded);

    let last = encoded.len() - 1;
    assert!(CeremonyConfig::decode(&encoded[..last]).is_err());
    encoded.push(0);
    assert!(CeremonyConfig::decode(&encoded).is_err());
    encoded.pop();
    encoded[last] = 2;
    assert_eq!(
        CeremonyConfig::decode(&encoded).unwrap_err().to_string(),
        "unknown ceremony mode 2"
    );
}

#[test]
fn ceremony_config_roundtrip() -> TestResult {
    let keys = (1..=5).map(|seed| test_signing_key(seed).public_key()).collect::<Vec<_>>();
    for (i, _) in keys.iter().enumerate() {
        for threshold in 1..=u32::try_from(i + 1)? {
            for kind in [CeremonyKind::Participate, CeremonyKind::Reshare] {
                let epoch = StorageKeyEpoch::new(std::array::from_fn(|offset| {
                    u8::try_from(offset + i * 32).unwrap()
                }));
                let config = CeremonyConfig::new(&keys[..=i], threshold, epoch, kind);
                assert_eq!(CeremonyConfig::decode(&config.encode())?, config);
            }
        }
    }
    Ok(())
}

fn test_ceremony(
    signing_key: &SigningKey,
    endpoint_secret: IrohSecretKey,
    peers: Vec<(EndpointId, PublicKey)>,
) -> Ceremony {
    let mut validator_set = vec![signing_key.public_key()];
    validator_set.extend(peers.iter().map(|(_, key)| key.clone()));
    Ceremony {
        kind: CeremonyKind::Participate,
        validator_set,
        endpoint_secret,
        enable_public_relay: false,
        bind_address: Some("127.0.0.1:0".parse().unwrap()),
        peers: peers.into_iter().map(|(id, key)| (id, (id.into(), key))).collect(),
        threshold: NonZeroUsize::new(2).unwrap(),
        epoch: StorageKeyEpoch::new([9; 32]),
        signer: Arc::new(ValidatorSigner::new_local(signing_key.clone())),
    }
}

async fn bind_test_endpoint(secret_key: IrohSecretKey) -> TestResultWith<(Endpoint, MemoryLookup)> {
    let address_lookup = MemoryLookup::new();
    let endpoint = Endpoint::builder(presets::Minimal)
        .secret_key(secret_key)
        .alpns(vec![Ceremony::ALPN.to_vec()])
        .address_lookup(address_lookup.clone())
        .clear_ip_transports()
        .bind_addr("127.0.0.1:0")?
        .bind()
        .await?;
    Ok((endpoint, address_lookup))
}

#[rstest::rstest]
#[case::cancel(true, "storage key ceremony cancelled")]
#[case::timeout(false, "storage key ceremony timed out after 2m")]
#[tokio::test]
async fn interruption_while_waiting_for_peer_completion(
    #[case] cancel: bool,
    #[case] expected: &str,
) -> TestResult {
    use std::time::Duration;

    use miden_node_utils::shutdown::CancellationToken;

    use crate::commands::ValidatorStorageKey;
    use crate::commands::dkg::ParticipateOptions;

    let root = tempfile::tempdir()?;
    let file = root.path().join("local.bundle");
    let secret_file = root.path().join("local.secret");
    let mut secrets = [IrohSecretKey::generate(), IrohSecretKey::generate()];
    secrets.sort_by_key(IrohSecretKey::public);
    let [local, remote] = secrets;
    fs_err::write(&secret_file, local.to_bytes())?;
    let local_key = SigningKey::new();
    let remote_key = SigningKey::new();
    let peer =
        test_ceremony(&remote_key, remote.clone(), vec![(local.public(), local_key.public_key())]);
    let (endpoint, _) = bind_test_endpoint(remote).await?;
    let addr = endpoint.bound_sockets()[0];
    let mut options = ParticipateOptions::for_tests(
        &file,
        &local_key,
        &secret_file,
        vec![(remote_key.public_key(), endpoint.id())],
        2,
    );
    options.ceremony.peers[1] = format!("{}@{addr}", endpoint.id());
    let timeout = Duration::from_secs(120);
    options.ceremony.timeout = timeout.into();
    let shutdown = CancellationToken::new();

    // Withhold the peer's confirmation after it receives the local persistence announcement.
    let receive_completion = async {
        let peers = peer.authenticate_peers(&endpoint).await?;
        let peers = peer.exchange_configs(peers).await?;
        let session = peer.exchange_nonces(peers).await?;
        let session = peer.confirm_session(session).await?;
        let registry = peer.exchange_dkg_public_keys(session).await?;
        let mut participants = peer.confirm_dkg_registry(registry).await?;
        let dealings = peer.create_dealings(&participants)?;
        let dealings = peer.exchange_dealings(&mut participants, dealings).await?;
        peer.confirm_dealings(&mut participants, dealings).await?;
        let (connection, send, mut receive) =
            participants.session.authenticated_peers.pop().unwrap().into_streams();
        receive.read_exact(&mut [0; 96]).await?;
        Ok::<_, anyhow::Error>((connection, send, receive))
    };
    let command = options.handle(shutdown.clone());
    tokio::pin!(command);
    let _streams = tokio::select! {
        result = &mut command => panic!("command finished before peer confirmation: {result:?}"),
        streams = receive_completion => streams?,
    };
    let written = zeroize::Zeroizing::new(fs_err::read(&file)?);
    if cancel {
        shutdown.cancel();
    } else {
        tokio::time::pause();
        tokio::time::advance(timeout).await;
        tokio::time::resume();
    }
    let error = tokio::time::timeout(Duration::from_secs(5), command).await?.unwrap_err();
    assert_eq!(error.to_string(), expected);
    let key = ValidatorStorageKey { file }.load()?;
    assert!(key.encode().to_bytes() == written);
    endpoint.close().await;
    Ok(())
}

#[tokio::test]
async fn registry_confirmation_rejects_different_registry_roots() -> TestResult {
    let endpoint_secret_a = IrohSecretKey::from_bytes(&[31; 32]);
    let endpoint_secret_b = IrohSecretKey::from_bytes(&[32; 32]);
    let (endpoint_a, lookup_a) = bind_test_endpoint(endpoint_secret_a.clone()).await?;
    let (endpoint_b, lookup_b) = bind_test_endpoint(endpoint_secret_b.clone()).await?;
    lookup_a.add_endpoint_info(endpoint_b.addr());
    lookup_b.add_endpoint_info(endpoint_a.addr());

    let signing_key_a = test_signing_key(33);
    let signing_key_b = test_signing_key(34);
    let ceremony_a = test_ceremony(
        &signing_key_a,
        endpoint_secret_a,
        vec![(endpoint_b.id(), signing_key_b.public_key())],
    );
    let ceremony_b = test_ceremony(
        &signing_key_b,
        endpoint_secret_b,
        vec![(endpoint_a.id(), signing_key_a.public_key())],
    );

    let (peers_a, peers_b) = tokio::try_join!(
        ceremony_a.authenticate_peers(&endpoint_a),
        ceremony_b.authenticate_peers(&endpoint_b),
    )?;
    let (peers_a, peers_b) = tokio::try_join!(
        ceremony_a.exchange_configs(peers_a),
        ceremony_b.exchange_configs(peers_b),
    )?;
    let (session_a, session_b) = tokio::try_join!(
        ceremony_a.exchange_nonces(peers_a),
        ceremony_b.exchange_nonces(peers_b),
    )?;
    let (session_a, session_b) = tokio::try_join!(
        ceremony_a.confirm_session(session_a),
        ceremony_b.confirm_session(session_b),
    )?;
    let (participants_a, mut participants_b) = tokio::try_join!(
        ceremony_a.exchange_dkg_public_keys(session_a),
        ceremony_b.exchange_dkg_public_keys(session_b),
    )?;

    let mut entries = participants_b
        .registry
        .entries_with_proofs()
        .map(|(index, public_key, proof)| (index, *public_key, proof.clone()))
        .collect::<Vec<_>>();
    let first_index = entries[0].0;
    entries[0].0 = entries[1].0;
    entries[1].0 = first_index;
    participants_b.registry = ParticipantRegistry::new(entries)?;

    let (result_a, result_b) = tokio::join!(
        ceremony_a.confirm_dkg_registry(participants_a),
        ceremony_b.confirm_dkg_registry(participants_b),
    );
    for result in [result_a, result_b] {
        let error = result.err().expect("different DKG registry roots must be rejected");
        assert!(format!("{error:#}").contains("built a different DKG registry"));
    }

    endpoint_a.close().await;
    endpoint_b.close().await;
    Ok(())
}

#[tokio::test]
async fn session_confirmation_rejects_different_session_ids() -> TestResult {
    let endpoint_secret_a = IrohSecretKey::from_bytes(&[18; 32]);
    let endpoint_secret_b = IrohSecretKey::from_bytes(&[19; 32]);
    let (endpoint_a, lookup_a) = bind_test_endpoint(endpoint_secret_a.clone()).await?;
    let (endpoint_b, lookup_b) = bind_test_endpoint(endpoint_secret_b.clone()).await?;
    lookup_a.add_endpoint_info(endpoint_b.addr());
    lookup_b.add_endpoint_info(endpoint_a.addr());

    let signing_key_a = test_signing_key(29);
    let signing_key_b = test_signing_key(30);
    let ceremony_a = test_ceremony(
        &signing_key_a,
        endpoint_secret_a,
        vec![(endpoint_b.id(), signing_key_b.public_key())],
    );
    let ceremony_b = test_ceremony(
        &signing_key_b,
        endpoint_secret_b,
        vec![(endpoint_a.id(), signing_key_a.public_key())],
    );

    let (peers_a, peers_b) = tokio::try_join!(
        ceremony_a.authenticate_peers(&endpoint_a),
        ceremony_b.authenticate_peers(&endpoint_b),
    )?;
    let (peers_a, peers_b) = tokio::try_join!(
        ceremony_a.exchange_configs(peers_a),
        ceremony_b.exchange_configs(peers_b),
    )?;
    let (session_a, mut session_b) = tokio::try_join!(
        ceremony_a.exchange_nonces(peers_a),
        ceremony_b.exchange_nonces(peers_b),
    )?;
    assert_eq!(session_a.id, session_b.id);

    session_b.id = SessionId::derive(
        &ceremony_b.config()?,
        vec![
            (signing_key_a.public_key(), CeremonyNonce::random(&mut OsRng)),
            (signing_key_b.public_key(), CeremonyNonce::random(&mut OsRng)),
        ],
    );
    assert_ne!(session_a.id, session_b.id);

    let (result_a, result_b) =
        tokio::join!(ceremony_a.confirm_session(session_a), ceremony_b.confirm_session(session_b),);
    let errors = [result_a, result_b].map(|result| {
        let error = result.err().expect("different session IDs must be rejected");
        format!("{error:#}")
    });
    assert!(
        errors.iter().any(|error| error.contains("derived a different session ID")),
        "expected a session ID mismatch in {errors:?}",
    );

    endpoint_a.close().await;
    endpoint_b.close().await;
    Ok(())
}
