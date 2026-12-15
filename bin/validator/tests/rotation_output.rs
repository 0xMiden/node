//! Operator-visible fingerprints for storage-key handover and subsequent exports.

use std::net::{Ipv4Addr, UdpSocket};
use std::path::Path;
use std::process::{Command, Output};

use iroh::SecretKey;
use miden_protocol::Hasher;
use miden_protocol::crypto::dsa::ecdsa_k256_keccak::SigningKey;
use miden_protocol::utils::serde::Serializable;
use miden_validator::EncodedGoldenOperatorKey;
use zeroize::Zeroizing;

fn validator(root: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_miden-validator"));
    command.current_dir(root).args(["privacy", "dkg"]);
    command
}

fn rotate(root: &Path, conflict: bool) -> anyhow::Result<Vec<Output>> {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let mut keys = [SigningKey::new(), SigningKey::new()];
    // Process order follows the canonical roster. Each operator lists itself first on the CLI.
    keys.sort_by_key(|key| key.public_key().to_bytes());
    let validators = keys.each_ref().map(|k| k.public_key().to_string());
    let endpoints = [SecretKey::generate(), SecretKey::generate()];
    let sockets = [
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?,
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?,
    ];
    let mut commands = Vec::new();
    for i in 0..2 {
        let peer = 1 - i;
        let secret = format!("endpoint-{i}");
        fs_err::write(root.join(&secret), endpoints[i].to_bytes())?;
        let mut command = validator(root);
        command
            .args(["reshare", "--previous-public"])
            .arg(fixture.join("rotation-v3.public"))
            .args([
                "--old-validator",
                &validators[0],
                "--new-validator",
                &validators[i],
                "--new-validator",
                &validators[peer],
                "--endpoint-secret",
                &secret,
                "--signing-key.hex",
                &hex::encode(keys[i].to_bytes()),
                "--bind-address",
                &sockets[i].local_addr()?.to_string(),
                "--peer",
                &validators[peer],
                &format!("{}@{}", endpoints[peer].public(), sockets[peer].local_addr()?),
                "--epoch",
                &"0d".repeat(32),
                "--threshold",
                "2",
                "--timeout",
                "1m",
                "--output-file",
            ])
            .arg(if conflict {
                "shared.bundle".to_string()
            } else {
                format!("{i}.bundle")
            });
        if i == 0 {
            command.arg("--old-bundle").arg(fixture.join("rotation-v4.bundle"));
        }
        commands.push(command);
    }
    drop(sockets);
    Ok(std::thread::scope(|scope| {
        let handles = commands
            .into_iter()
            .map(|mut command| scope.spawn(move || command.output()))
            .collect::<Vec<_>>();
        handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect::<std::io::Result<Vec<_>>>()
    })?)
}

#[rstest::rstest]
#[case::successful_handover(false)]
#[case::failed_publication(true)]
fn recipients_print_a_common_fingerprint_only_after_success(
    #[case] conflict: bool,
) -> anyhow::Result<()> {
    let root = tempfile::tempdir()?;
    let outputs = rotate(root.path(), conflict)?;
    assert_eq!(outputs.len(), 2);
    if conflict {
        let bytes = Zeroizing::new(fs_err::read(root.path().join("shared.bundle"))?);
        let publisher =
            EncodedGoldenOperatorKey::from_bytes(&bytes)?.decode()?.participant().get() as usize;
        assert!((1..=2).contains(&publisher));
        for (i, output) in outputs.into_iter().enumerate() {
            let stderr = String::from_utf8(output.stderr)?;
            assert_eq!(output.status.code(), Some(1), "{stderr}");
            assert_eq!(String::from_utf8(output.stdout)?, "");
            let expected = if i + 1 == publisher {
                "Error: resharing completion unconfirmed, discard any new bundle"
            } else {
                "Error: storage key output already exists: shared.bundle"
            };
            let diagnostic = stderr.lines().find(|line| line.starts_with("Error: "));
            assert_eq!(diagnostic, Some(expected), "{stderr}");
        }
        return Ok(());
    }

    let mut states = Vec::new();
    for (i, output) in outputs.into_iter().enumerate() {
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        let bytes = Zeroizing::new(fs_err::read(root.path().join(format!("{i}.bundle")))?);
        let key = EncodedGoldenOperatorKey::from_bytes(&bytes)?.decode()?;
        assert_eq!(key.participant().get() as usize, i + 1);
        let file = format!("{i}.public");
        let mut export_command = validator(root.path());
        export_command.args([
            "export-public",
            "--bundle-file",
            &format!("{i}.bundle"),
            "--output-file",
            &file,
        ]);
        let export = export_command.output()?;
        assert!(export.status.success(), "{}", String::from_utf8_lossy(&export.stderr));
        let state = fs_err::read(root.path().join(&file))?;
        let digest = hex::encode(Hasher::hash(&state).as_bytes());
        let expected = format!("Storage public state fingerprint: {digest}\n");
        assert_eq!(String::from_utf8(output.stdout)?, expected);
        assert_eq!(String::from_utf8(export.stdout)?, expected);
        let sentinel = b"previous export must survive";
        fs_err::write(root.path().join(&file), sentinel)?;
        let repeated = export_command.output()?;
        let stderr = String::from_utf8(repeated.stderr)?;
        assert_eq!(repeated.status.code(), Some(1), "{stderr}");
        assert_eq!(String::from_utf8(repeated.stdout)?, "");
        let diagnostic = stderr
            .lines()
            .skip_while(|line| !line.starts_with("Error: "))
            .take(4)
            .collect::<Vec<_>>();
        assert_eq!(
            diagnostic,
            [
                &format!("Error: failed to export public state to {file}"),
                "",
                "Caused by:",
                &format!("    0: storage key output already exists: {file}"),
            ],
            "{stderr}"
        );
        assert_eq!(fs_err::read(root.path().join(&file))?, sentinel);
        states.push(state);
    }
    assert_eq!(states[0], states[1]);
    Ok(())
}
