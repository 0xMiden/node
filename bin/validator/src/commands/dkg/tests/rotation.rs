use std::net::{Ipv4Addr, UdpSocket};
use std::path::Path;

use clap::Parser;
use iroh::SecretKey as IrohSecretKey;
use miden_node_utils::shutdown::CancellationToken;
use miden_protocol::Word;
use miden_protocol::crypto::dsa::ecdsa_k256_keccak::SigningKey;
use miden_protocol::transaction::TransactionId;
use miden_protocol::utils::serde::Serializable;
use miden_validator::{
    PrivateRecordChainId,
    PrivateRecordCombiner,
    PrivateRecordContext,
    PrivateRecordError,
    PrivateRecordId,
    PrivateRecordSealer,
    PrivateRecordShareRequest,
    StorageKeyEpoch,
    StorageKeyPredecessor,
    StoredPrivateRecord,
};
use rand_core_06::OsRng;

use crate::commands::{ValidatorCommand, ValidatorStorageKey};

/// The old set is A, B, C. B is offline, A leaves, and C moves from index three to index one. C, D
/// and E must all contribute to decrypt a record sealed before the transition.
#[tokio::test]
async fn rotate_storage_key_over_direct_connections() -> anyhow::Result<()> {
    let root = tempfile::tempdir()?;
    let fixture =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/testdata/insecure-storage-key");
    let bundle = |index| fixture.join(format!("validator-{index}/storage-key.bundle"));
    let old = ValidatorStorageKey { file: bundle(1) }.load()?;
    let public = root.path().join("previous.public");
    ValidatorCommand::try_parse_from([
        "miden-validator",
        "privacy",
        "dkg",
        "export-public",
        "--bundle-file",
        bundle(1).to_str().unwrap(),
        "--output-file",
        public.to_str().unwrap(),
    ])?
    .handle(CancellationToken::new())
    .await?;
    assert_eq!(StorageKeyPredecessor::from_bytes(&fs_err::read(&public)?)?, old.predecessor());
    assert!(old.predecessor().check_epoch(old.key_epoch()).is_err());

    let mut keys = (0..5).map(|_| SigningKey::new()).collect::<Vec<_>>();
    keys.sort_by_key(|key| key.public_key().to_bytes());
    let tx = TransactionId::from_raw(Word::from([1u32, 2, 3, 4]));
    let record = PrivateRecordSealer::from_operator_key(&old).seal(
        &mut OsRng,
        PrivateRecordId::new(tx, &keys[0].public_key()),
        PrivateRecordContext::new(PrivateRecordChainId::new([7; 32]), old.key_epoch(), tx),
        b"sealed before rotation",
    )?;
    let request = PrivateRecordShareRequest::for_record(&record);
    let old_share = old.issue_private_record_share(&mut OsRng, &request, &record)?;

    run_rotation(root.path(), &fixture, &public, &keys).await?;
    let output = |member| root.path().join(format!("new-{member}.bundle"));
    let mut shares = Vec::new();
    let first = ValidatorStorageKey { file: output(2) }.load()?;
    assert!(first.predecessor().check_epoch(old.key_epoch()).is_err());
    for member in 2..5 {
        let key = ValidatorStorageKey { file: output(member) }.load()?;
        assert_eq!(key.key_epoch(), StorageKeyEpoch::new([10; 32]));
        assert_eq!(key.sealing_key(), old.sealing_key());
        assert_eq!(key.predecessor(), first.predecessor());
        assert_eq!(key.participant().get() as usize, member - 1);
        shares.push(key.issue_private_record_share(&mut OsRng, &request, &record)?);
    }
    let combiner = PrivateRecordCombiner::from_operator_key(&first)?;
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
) -> anyhow::Result<()> {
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
            args.extend(["--old-validator".into(), key.public_key().to_string()]);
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
        if member >= 2 {
            args.extend([
                "--output-file".into(),
                root.join(format!("new-{member}.bundle")).display().to_string(),
            ]);
        }
        if member == 0 {
            let mut wrong = args.clone();
            wrong.extend([
                "--old-bundle".into(),
                fixture.join("validator-2/storage-key.bundle").display().to_string(),
            ]);
            let error = ValidatorCommand::try_parse_from(wrong)?
                .handle(CancellationToken::new())
                .await
                .unwrap_err();
            assert!(format!("{error:#}").contains("old bundle does not match"));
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
    futures::future::try_join_all(
        commands.into_iter().map(|cmd| cmd.handle(CancellationToken::new())),
    )
    .await?;

    Ok(())
}
