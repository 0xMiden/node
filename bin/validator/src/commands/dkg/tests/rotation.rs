use std::net::{Ipv4Addr, UdpSocket};
use std::path::Path;

use clap::Parser;
use golden_ehtdh1::CombineError;
use iroh::SecretKey as IrohSecretKey;
use miden_node_utils::shutdown::CancellationToken;
use miden_protocol::Word;
use miden_protocol::crypto::dsa::ecdsa_k256_keccak::SigningKey;
use miden_protocol::transaction::TransactionId;
use miden_protocol::utils::serde::Serializable;
use miden_validator::{
    EncodedGoldenSealingBundle,
    PrivateRecordChainId,
    PrivateRecordCombiner,
    PrivateRecordContext,
    PrivateRecordError,
    PrivateRecordId,
    PrivateRecordSealer,
    PrivateRecordShareRequest,
    StorageKeyEpoch,
    StorageKeyPublicState,
    StoredPrivateRecord,
};
use rand_core_06::OsRng;

use crate::commands::{
    ValidatorCommand,
    ValidatorStorageKey,
    decrypt_private_record,
    issue_private_record_share,
};

#[derive(Clone, Copy, Debug)]
enum Scenario {
    Success,
    DisagreeOnOfflineValidator,
    BlockPublication,
}

/// The old set is A, B, C. B is offline, A leaves, and C moves from index three to index one. C, D
/// and E must all contribute to recover a record sealed before the threshold rose from two to
/// three.
#[rstest::rstest]
#[case::success(Scenario::Success)]
#[case::disagreement(Scenario::DisagreeOnOfflineValidator)]
#[case::failed_write(Scenario::BlockPublication)]
#[tokio::test]
async fn rotate_storage_key_over_direct_connections(
    #[case] scenario: Scenario,
) -> anyhow::Result<()> {
    let root = tempfile::tempdir()?;
    let fixture =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/testdata/insecure-storage-key");
    let bundle = |index| fixture.join(format!("validator-{index}/storage-key.bundle"));
    let old = ValidatorStorageKey { file: bundle(1) }.load()?;
    assert_eq!(old.setup_context().threshold, 2);
    let public = root.path().join("previous.public");
    let first_bundle = bundle(1);
    let export = || {
        ValidatorCommand::try_parse_from([
            "miden-validator",
            "privacy",
            "dkg",
            "export-public",
            "--bundle-file",
            first_bundle.to_str().unwrap(),
            "--output-file",
            public.to_str().unwrap(),
        ])
    };
    export()?.handle(CancellationToken::new()).await?;
    assert!(export()?.handle(CancellationToken::new()).await.is_err());
    assert_eq!(&StorageKeyPublicState::from_bytes(&fs_err::read(&public)?)?, old.public_state());
    assert!(old.public_state().check_epoch(old.key_epoch()).is_err());

    let mut keys = (0..5).map(|_| SigningKey::new()).collect::<Vec<_>>();
    keys.sort_by_key(|key| key.public_key().to_bytes());
    let tx = TransactionId::from_raw(Word::from([1u32, 2, 3, 4]));
    let bytes = fs_err::read(fixture.join("sealing-key-v1.bundle"))?;
    let sealing = EncodedGoldenSealingBundle::from_bytes(&bytes)?
        .decode(old.sealing_bundle().output_commitment())?;
    assert_eq!(sealing.encode().to_bytes(), bytes);
    let record = PrivateRecordSealer::from_sealing_key(&sealing).seal(
        &mut OsRng,
        PrivateRecordId::new(tx, &keys[0].public_key()),
        PrivateRecordContext::new(PrivateRecordChainId::new([7; 32]), old.key_epoch(), tx),
        b"sealed before rotation",
    )?;
    let request = PrivateRecordShareRequest::for_record(&record);
    let old_share = old.issue_private_record_share(&mut OsRng, &request, &record)?;
    let second = ValidatorStorageKey { file: bundle(2) }.load()?;
    let third = ValidatorStorageKey { file: bundle(3) }.load()?;
    let second_share = second.issue_private_record_share(&mut OsRng, &request, &record)?;
    let opened = PrivateRecordCombiner::from_operator_key(&third)?.open(
        &request,
        &record,
        &[old_share.clone(), second_share],
    )?;
    assert_eq!(opened.as_slice(), b"sealed before rotation");

    let results = run_rotation(root.path(), &fixture, &public, &keys, scenario).await?;
    match scenario {
        Scenario::Success => {
            for result in results {
                result?;
            }
        },
        Scenario::DisagreeOnOfflineValidator => {
            assert!(results.iter().all(Result::is_err), "{results:?}");
            assert!(
                results
                    .iter()
                    .any(|result| format!("{result:?}").contains("resharing commitment mismatch")),
                "{results:?}"
            );
            assert!(!root.path().join("new-2.bundle").exists());
            return Ok(());
        },
        Scenario::BlockPublication => {
            let shared = root.path().join("new-3.bundle");
            let publisher =
                ValidatorStorageKey { file: shared.clone() }.load()?.participant().get();
            assert!((2..=3).contains(&publisher));
            // Results follow A, C, D, E. Only D and E compete for the shared path.
            let conflict = format!("storage key output already exists: {}", shared.display());
            assert_eq!(results.len(), 4);
            for (index, result) in results.into_iter().enumerate() {
                let expected = if index >= 2 && index != publisher as usize {
                    &conflict
                } else {
                    "resharing completion unconfirmed"
                };
                assert_eq!(result.unwrap_err().to_string(), expected, "validator {index}");
            }
            return Ok(());
        },
    }
    let output = |member| root.path().join(format!("new-{member}.bundle"));
    let record_file = root.path().join("record.bin");
    fs_err::write(&record_file, miden_node_persistence::encode(&record))?;
    let mut share_files = Vec::new();
    let mut shares = Vec::new();
    let first = ValidatorStorageKey { file: output(2) }.load()?;
    assert!(first.public_state().check_epoch(old.key_epoch()).is_err());
    for member in 2..5 {
        let key = ValidatorStorageKey { file: output(member) }.load()?;
        assert_eq!(key.key_epoch(), StorageKeyEpoch::new([10; 32]));
        assert_eq!(key.sealing_key(), old.sealing_key());
        assert_eq!(key.public_state(), first.public_state());
        assert_eq!(key.participant().get() as usize, member - 1);
        let share_file = root.path().join(format!("share-{}.bin", key.participant().get()));
        issue_private_record_share::issue(&record_file, &share_file, &key)?;
        shares.push(fs_err::read(&share_file)?);
        share_files.push(share_file);
    }
    let plaintext = root.path().join("plaintext.bin");
    let decrypt = |files| decrypt_private_record::decrypt(&record_file, files, &plaintext, &first);
    let error = decrypt(&share_files[..2]).unwrap_err();
    assert!(matches!(
        error.downcast_ref::<PrivateRecordError>(),
        Some(PrivateRecordError::ShareCombination(CombineError::InsufficientShares {
            required: 3,
            provided: 2,
        }))
    ));
    assert!(!plaintext.exists());
    decrypt(&share_files)?;
    assert_eq!(fs_err::read(&plaintext)?, b"sealed before rotation");

    let current = StorageKeyPublicState::from_bytes(&first.public_state().to_bytes())?;
    let combiner = PrivateRecordCombiner::from_public_state(&current)?;
    assert_eq!(combiner.open(&request, &record, &shares)?.as_slice(), b"sealed before rotation");
    assert!(combiner.open(&request, &record, &shares[..2]).is_err());
    shares[0] = old_share;
    assert!(combiner.open(&request, &record, &shares).is_err());

    let mut fields = record.into_storage_fields();
    fields.setup_context_id = first.setup_context_id();
    let wrong = StoredPrivateRecord::from_storage_fields(fields)?;
    assert!(matches!(
        first.issue_private_record_share(&mut OsRng, &request, &wrong),
        Err(PrivateRecordError::SetupContextMismatch)
    ));
    Ok(())
}

async fn run_rotation(
    root: &Path,
    fixture: &Path,
    public: &Path,
    keys: &[SigningKey],
    scenario: Scenario,
) -> anyhow::Result<Vec<anyhow::Result<()>>> {
    let active = [0, 2, 3, 4];
    let endpoints = active.map(|_| IrohSecretKey::generate());
    let sockets = active
        .iter()
        .map(|_| UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)))
        .collect::<Result<Vec<_>, _>>()?;
    let mut commands = Vec::new();
    for (local, &member) in active.iter().enumerate() {
        let secret = root.join(format!("endpoint-{member}"));
        fs_err::write(&secret, endpoints[local].to_bytes())?;
        let mut args = vec![
            "miden-validator".to_owned(),
            "privacy".into(),
            "dkg".into(),
            "reshare".into(),
            "--endpoint-secret".into(),
            secret.display().to_string(),
            "--signing-key.hex".into(),
            hex::encode(keys[member].to_bytes()),
            "--bind-address".into(),
            sockets[local].local_addr()?.to_string(),
            "--previous-public".into(),
            public.display().to_string(),
            "--epoch".into(),
            "0a".repeat(32),
            "--threshold".into(),
            "3".into(),
            "--timeout".into(),
            "2m".into(),
        ];
        for key in keys[..3].iter().rev() {
            let identity = if matches!(scenario, Scenario::DisagreeOnOfflineValidator)
                && member == 4
                && key.public_key() == keys[1].public_key()
            {
                SigningKey::new().public_key()
            } else {
                key.public_key()
            };
            args.extend(["--old-validator".into(), identity.to_string()]);
        }
        for key in &keys[2..] {
            args.extend(["--new-validator".into(), key.public_key().to_string()]);
        }
        for (peer, &other) in active.iter().enumerate() {
            if peer != local {
                args.extend([
                    "--peer".into(),
                    keys[other].public_key().to_string(),
                    format!("{}@{}", endpoints[peer].public(), sockets[peer].local_addr()?),
                ]);
            }
        }
        if member == 4 && matches!(scenario, Scenario::Success) {
            check_recipient_inputs(&args, public).await?;
        }
        if member >= 2 {
            // Both recipients pass preflight before either can publish to the shared path.
            let destination = if matches!(scenario, Scenario::BlockPublication) && member == 4 {
                3
            } else {
                member
            };
            args.extend([
                "--output-file".into(),
                root.join(format!("new-{destination}.bundle")).display().to_string(),
            ]);
        }
        if member == 0 && matches!(scenario, Scenario::Success) {
            check_retiring_validator_inputs(&args, root, fixture, public, &keys[0]).await?;
        }
        if member < 3 {
            args.extend([
                "--old-bundle".into(),
                fixture
                    .join(format!("validator-{}/storage-key.bundle", member + 1))
                    .display()
                    .to_string(),
            ]);
        }
        commands.push(ValidatorCommand::try_parse_from(args)?);
    }
    drop(sockets);
    Ok(futures::future::join_all(
        commands.into_iter().map(|cmd| cmd.handle(CancellationToken::new())),
    )
    .await)
}

async fn check_recipient_inputs(args: &[String], existing: &Path) -> anyhow::Result<()> {
    let mut args = args.to_vec();
    let missing = ValidatorCommand::try_parse_from(&args)?
        .handle(CancellationToken::new())
        .await
        .unwrap_err();
    assert_eq!(missing.to_string(), "supply --output-file exactly when receiving a new share");

    args.extend(["--output-file".into(), existing.display().to_string()]);
    let error = ValidatorCommand::try_parse_from(args)?
        .handle(CancellationToken::new())
        .await
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        format!("storage key bundle already exists: {}", existing.display())
    );
    Ok(())
}

async fn check_retiring_validator_inputs(
    args: &[String],
    root: &Path,
    fixture: &Path,
    public: &Path,
    signer: &SigningKey,
) -> anyhow::Result<()> {
    let rejection = async |bundle: &Path, output: Option<&Path>| -> anyhow::Result<String> {
        let mut wrong = args.to_vec();
        wrong.extend(["--old-bundle".into(), bundle.display().to_string()]);
        if let Some(output) = output {
            wrong.extend(["--output-file".into(), output.display().to_string()]);
        }
        let error = ValidatorCommand::try_parse_from(wrong)?
            .handle(CancellationToken::new())
            .await
            .unwrap_err();
        Ok(format!("{error:#}"))
    };

    let error = rejection(
        &fixture.join("validator-1/storage-key.bundle"),
        Some(&root.join("missing/out.bundle")),
    )
    .await?;
    assert_eq!(error, "supply --output-file exactly when receiving a new share");

    let error = rejection(&fixture.join("validator-2/storage-key.bundle"), None).await?;
    assert!(
        error.contains(&format!("old bundle does not match validator {}", signer.public_key()))
    );
    assert!(error.contains("expected index 1, got 2"));

    let different = root.join("different.bundle");
    let other = crate::commands::tests::test_operator_keys(9, 8).remove(0);
    fs_err::write(&different, other.encode().to_bytes())?;
    let error = rejection(&different, None).await?;
    let expected = hex::encode(miden_protocol::Hasher::hash(&fs_err::read(public)?).as_bytes());
    let actual =
        hex::encode(miden_protocol::Hasher::hash(&other.public_state().to_bytes()).as_bytes());
    assert_ne!(expected, actual);
    assert_eq!(
        error,
        format!(
            "old public state mismatch for validator {}, expected {expected}, got {actual}",
            signer.public_key()
        )
    );
    Ok(())
}
