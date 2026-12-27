use miden_protocol::Hasher;

use super::*;
use crate::commands::dkg::ceremony::session::{CeremonyNonce, SessionId};

const COMPLETION_BYTES: usize = 96;

#[tokio::test]
async fn exported_bundle_requires_the_original_ceremony_commitment() -> anyhow::Result<()> {
    use miden_node_utils::shutdown::CancellationToken;

    use crate::commands::privacy::{PrivacyCommand, PrivacyOptions};
    use crate::commands::tests::parse_sealing_start;
    use crate::commands::{ValidatorCommand, ValidatorStorageKey, load_storage_keys};

    async fn persist_ceremony(path: &std::path::Path) -> anyhow::Result<DkgCompletion> {
        let mut network = TestCeremony::create_dealings(1, 1).await?;
        let mut local = network.complete_dkg().await?.pop().unwrap();
        local.ceremony.persist(path, local.output)?;
        local.participants.confirm_completion(local.completion).await?;
        for endpoint in network.endpoints {
            endpoint.close().await;
        }
        Ok(local.completion)
    }

    let root = tempfile::tempdir()?;
    let file = root.path().join("operator.bundle");
    let public = root.path().join("sealing.bundle");
    let original = persist_ceremony(&file).await?;
    let other = persist_ceremony(&root.path().join("other.bundle")).await?;
    PrivacyOptions {
        command: PrivacyCommand::ExportSealingKey {
            storage_key: ValidatorStorageKey { file },
            output: public.clone(),
        },
    }
    .handle(CancellationToken::new())
    .await?;

    let load = |completion: DkgCompletion| {
        let ValidatorCommand::Start {
            processors,
            storage_key_path,
            sealing_key_path,
            sealing_key_commitment,
            admin_address,
            ..
        } = parse_sealing_start(&[
            "--sealing-key-path",
            public.to_str().unwrap(),
            "--sealing-key-commitment",
            &completion.output_commitment().to_string(),
        ])?
        else {
            panic!("expected the start command");
        };
        load_storage_keys(
            processors,
            storage_key_path,
            sealing_key_path,
            sealing_key_commitment,
            admin_address,
        )
    };
    let (_, admin) = load(original)?;
    assert!(admin.is_none());
    let error = load(other).expect_err("an unrelated ceremony must be rejected");
    assert_eq!(
        error.root_cause().to_string(),
        format!(
            "sealing bundle DKG output commitment mismatch: expected {}, got {}",
            other.output_commitment(),
            original.output_commitment(),
        )
    );
    Ok(())
}

#[derive(Clone, Copy)]
enum Mismatch {
    Session,
    Dealings,
    PublicKeySet,
    SetupContext,
}

#[rstest::rstest]
#[case::session(Mismatch::Session)]
#[case::dealings(Mismatch::Dealings)]
#[case::public_key_set(Mismatch::PublicKeySet)]
#[case::setup_context(Mismatch::SetupContext)]
#[tokio::test]
async fn completion_rejects_mismatch(#[case] mismatch: Mismatch) -> anyhow::Result<()> {
    let root = tempfile::tempdir()?;
    let mut network = TestCeremony::create_dealings(2, 2).await?;
    let mut validators = network.complete_dkg().await?;
    let mut local = validators.pop().unwrap();
    let mut peer = validators.pop().unwrap();
    local.ceremony.persist(&root.path().join("local.bundle"), local.output)?;
    peer.ceremony.persist(&root.path().join("peer.bundle"), peer.output.clone())?;

    let mut dealings_commitment = peer.dealings_commitment;
    match mismatch {
        Mismatch::Session => {
            peer.participants.session.id = SessionId::derive(
                &peer.ceremony.config()?,
                vec![(peer.ceremony.signer.public_key(), CeremonyNonce::random(&mut OsRng))],
            );
        },
        Mismatch::Dealings => {
            dealings_commitment =
                DkgDealingsCommitment::decode(&Hasher::hash(b"different dealings").as_bytes())?;
        },
        Mismatch::PublicKeySet => {
            peer.output.public_key_set.joint_public_key =
                StorageGroup::mul_generator(&StorageScalar::one());
        },
        Mismatch::SetupContext => peer.output.setup_context.epoch[0] ^= 1,
    }
    let different = DkgCompletion::new(&peer.participants, dealings_commitment, &peer.output);
    assert_ne!(local.completion, different);
    let (local_result, peer_result) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(
            local.participants.confirm_completion(local.completion),
            peer.participants.confirm_completion(different),
        )
    })
    .await?;
    for result in [local_result, peer_result] {
        let error = result.expect_err("different completions must not report success");
        assert!(format!("{error:#}").contains("reported a different ceremony completion"));
    }
    for endpoint in network.endpoints {
        endpoint.close().await;
    }
    Ok(())
}

#[tokio::test]
async fn completion_waits_for_peer_persistence() -> anyhow::Result<()> {
    let root = tempfile::tempdir()?;
    let mut network = TestCeremony::create_dealings(2, 3).await?;
    let mut validators = network.complete_dkg().await?;
    let mut local = validators.pop().unwrap();
    let mut ready = validators.pop().unwrap();
    let mut peer = validators.pop().unwrap();
    local.ceremony.persist(&root.path().join("local.bundle"), local.output)?;
    ready.ceremony.persist(&root.path().join("ready.bundle"), ready.output)?;
    let completion = local.participants.confirm_completion(local.completion);
    let ready_completion = ready.participants.confirm_completion(ready.completion);
    tokio::pin!(completion, ready_completion);
    let early_completion = async {
        tokio::select! {
            result = &mut completion => result,
            result = &mut ready_completion => result,
        }
    };
    assert!(
        tokio::time::timeout(Duration::from_millis(100), early_completion)
            .await
            .is_err()
    );

    peer.ceremony.persist(&root.path().join("peer.bundle"), peer.output)?;
    tokio::time::timeout(Duration::from_secs(10), async {
        tokio::try_join!(
            completion,
            ready_completion,
            peer.participants.confirm_completion(peer.completion),
        )
    })
    .await??;
    for endpoint in network.endpoints {
        endpoint.close().await;
    }
    Ok(())
}

#[tokio::test]
async fn completion_fails_when_peer_cannot_persist() -> anyhow::Result<()> {
    let root = tempfile::tempdir()?;
    let local_file = root.path().join("local.bundle");
    let peer_file = root.path().join("peer.bundle");
    fs_err::write(&peer_file, b"existing bundle")?;
    let mut network = TestCeremony::create_dealings(2, 2).await?;
    let mut validators = network.complete_dkg().await?;
    let mut local = validators.pop().unwrap();
    let mut peer = validators.pop().unwrap();
    local.ceremony.persist(&local_file, local.output)?;
    let endpoint = network
        .endpoints
        .iter()
        .find(|endpoint| endpoint.id() == peer.ceremony.endpoint_secret.public())
        .unwrap();

    let (local_result, peer_result) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(local.participants.confirm_completion(local.completion), async {
            let result = async {
                peer.ceremony.persist(&peer_file, peer.output)?;
                peer.participants.confirm_completion(peer.completion).await
            }
            .await;
            endpoint.close().await;
            result
        },)
    })
    .await?;
    let error = peer_result.expect_err("the peer must not overwrite an existing bundle");
    assert!(error.to_string().contains("storage key bundle already exists"));
    let error = local_result.expect_err("missing peer completion must not report success");
    assert!(format!("{error:#}").contains("failed to read peer ceremony completion"));
    assert_eq!(fs_err::read(peer_file)?, b"existing bundle");
    assert!(local_file.exists(), "a peer failure must not delete the local bundle");
    for endpoint in network.endpoints {
        endpoint.close().await;
    }
    Ok(())
}

#[rstest::rstest]
#[case::disconnect(None, "failed to read peer ceremony completion")]
#[case::truncated_message(Some(COMPLETION_BYTES - 1), "failed to read peer ceremony completion")]
#[case::trailing_byte(Some(COMPLETION_BYTES + 1), "trailing bytes on wire stream")]
#[tokio::test]
async fn completion_rejects_invalid_stream(
    #[case] length: Option<usize>,
    #[case] expected: &str,
) -> anyhow::Result<()> {
    let root = tempfile::tempdir()?;
    let mut network = TestCeremony::create_dealings(2, 2).await?;
    let mut validators = network.complete_dkg().await?;
    let mut local = validators.pop().unwrap();
    let mut peer = validators.pop().unwrap();
    local.ceremony.persist(&root.path().join("local.bundle"), local.output)?;
    let (connection, mut send, mut receive) =
        peer.participants.session.authenticated_peers.pop().unwrap().into_streams();
    let (result, interrupted) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(local.participants.confirm_completion(local.completion), async {
            receive.read_exact(&mut [0; COMPLETION_BYTES]).await?;
            if let Some(length) = length {
                let mut bytes = peer.completion.encode();
                bytes.resize(length, 0);
                send.write_all(&bytes).await?;
                send.finish()?;
            } else {
                connection.close(0u8.into(), b"completion interrupted");
            }
            Ok::<_, anyhow::Error>(())
        },)
    })
    .await?;
    interrupted?;
    let error = result.expect_err("invalid completion stream must not report success");
    assert!(format!("{error:#}").contains(expected), "{error:#}");
    for endpoint in network.endpoints {
        endpoint.close().await;
    }
    Ok(())
}

#[rstest::rstest]
#[case::clean_fin(false)]
#[case::late_trailing_byte(true)]
#[tokio::test]
async fn completion_waits_for_stream_end(#[case] trailing: bool) -> anyhow::Result<()> {
    let root = tempfile::tempdir()?;
    let mut network = TestCeremony::create_dealings(2, 2).await?;
    let mut validators = network.complete_dkg().await?;
    let mut local = validators.pop().unwrap();
    let mut peer = validators.pop().unwrap();
    local.ceremony.persist(&root.path().join("local.bundle"), local.output)?;
    peer.ceremony.persist(&root.path().join("peer.bundle"), peer.output)?;
    let (_connection, mut send, mut receive) =
        peer.participants.session.authenticated_peers.pop().unwrap().into_streams();
    tokio::time::timeout(Duration::from_secs(10), async {
        let confirmation = local.participants.confirm_completion(local.completion);
        tokio::pin!(confirmation);
        let message = peer.completion.encode();
        send.write_all(&message).await?;
        tokio::select! {
            result = &mut confirmation => panic!("completion before FIN: {result:?}"),
            bytes = receive.read_to_end(COMPLETION_BYTES) => assert_eq!(bytes?, message),
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(100), &mut confirmation)
                .await
                .is_err()
        );
        if trailing {
            send.write_all(&[0]).await?;
        }
        send.finish()?;
        if trailing {
            let error = confirmation.await.unwrap_err();
            assert_eq!(
                format!("{error:#}"),
                "invalid end of peer ceremony completion: trailing bytes on wire stream"
            );
        } else {
            confirmation.await?;
            assert_eq!(send.stopped().await?, None);
        }
        Ok::<_, anyhow::Error>(())
    })
    .await??;
    for endpoint in network.endpoints {
        endpoint.close().await;
    }
    Ok(())
}
