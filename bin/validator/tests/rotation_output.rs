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

#[rstest::rstest]
#[case::initial_dkg("participate")]
#[case::resharing("reshare")]
fn expired_ceremony_never_publishes_a_single_validator_bundle(
    #[case] command: &str,
) -> anyhow::Result<()> {
    let root = tempfile::tempdir()?;
    let signing_key = SigningKey::new();
    fs_err::write(root.path().join("endpoint.secret"), SecretKey::generate().to_bytes())?;
    let mut cli = validator(root.path());
    cli.arg(command);
    if command == "reshare" {
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let validator = signing_key.public_key().to_string();
        cli.arg("--previous-public")
            .arg(fixture.join("rotation-v3.public"))
            .arg("--old-bundle")
            .arg(fixture.join("rotation-v4.bundle"))
            .args(["--old-validator", &validator, "--new-validator", &validator]);
    }
    let output = cli
        .args([
            "--endpoint-secret",
            "endpoint.secret",
            "--signing-key.hex",
            &hex::encode(signing_key.to_bytes()),
            "--bind-address",
            "127.0.0.1:0",
            "--epoch",
            &"0d".repeat(32),
            "--threshold",
            "1",
            "--output-file",
            "new.bundle",
            "--timeout",
            "0",
        ])
        .output()?;
    let stderr = String::from_utf8(output.stderr)?;
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert_eq!(String::from_utf8(output.stdout)?, "");
    assert!(stderr.contains("storage key ceremony timed out"), "{stderr}");
    assert!(
        stderr
            .contains("Discard all new bundles from this attempt. Retry with fresh output paths."),
        "{stderr}"
    );
    assert!(!root.path().join("new.bundle").exists());
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Scenario {
    Success,
    Conflict,
    MixedCommands,
    Retirement,
}

fn rotate(root: &Path, scenario: Scenario) -> anyhow::Result<([String; 2], Vec<Output>)> {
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
        command.env("MIDEN_STDOUT_FILTER", "info").env("NO_COLOR", "1");
        if i == 1 && scenario == Scenario::MixedCommands {
            command.arg("participate");
        } else {
            command
                .args(["reshare", "--previous-public"])
                .arg(fixture.join("rotation-v3.public"))
                .args(["--old-validator", &validators[0]]);
            if scenario == Scenario::Retirement {
                command.args(["--new-validator", &validators[1]]);
            } else {
                command.args([
                    "--new-validator",
                    &validators[i],
                    "--new-validator",
                    &validators[peer],
                ]);
            }
        }
        command.args([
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
            if scenario == Scenario::Retirement { "1" } else { "2" },
            "--timeout",
            "1m",
        ]);
        if scenario != Scenario::Retirement || i == 1 {
            command.arg("--output-file").arg(if scenario == Scenario::Conflict {
                "shared.bundle".to_string()
            } else {
                format!("{i}.bundle")
            });
        }
        if i == 0 {
            command.arg("--old-bundle").arg(fixture.join("rotation-v4.bundle"));
        }
        commands.push(command);
    }
    drop(sockets);
    let outputs = std::thread::scope(|scope| {
        let handles = commands
            .into_iter()
            .map(|mut command| scope.spawn(move || command.output()))
            .collect::<Vec<_>>();
        handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect::<std::io::Result<Vec<_>>>()
    })?;
    Ok((validators, outputs))
}

fn assert_rotation_progress(
    stderr: &str,
    recipients: usize,
    published: Option<&str>,
    confirmed: bool,
) {
    let count = recipients.to_string();
    let mut expected = vec![
        ("VESS recipient registries confirmed", Some(("dkg.recipients", count.as_str()))),
        ("VESS key dealing board confirmed", Some(("dkg.dealings", "1"))),
        ("VESS zero dealing board confirmed", Some(("dkg.dealings", "1"))),
    ];
    if let Some(path) = published {
        expected.push(("Local storage key bundle written", Some(("dkg.storage_key_file", path))));
    }
    if confirmed {
        expected.push(("Every incoming validator confirmed storage key bundle persistence", None));
    }
    let events = stderr
        .lines()
        .filter_map(|line| line.split_once(" INFO ").map(|(_, event)| event))
        .filter(|event| event.contains("VESS ") || event.contains("storage key bundle"))
        .collect::<Vec<_>>();
    assert_eq!(events.len(), expected.len(), "{stderr}");
    for (event, (message, field)) in events.into_iter().zip(expected) {
        if let Some((_, forest)) = event.split_once("[info]: ") {
            let (text, fields) = forest
                .split_once(" | ")
                .map_or((forest, None), |(text, fields)| (text, Some(fields)));
            assert_eq!(text, format!("{message:?}"), "{stderr}");
            let expected_field = field.map(|(key, value)| format!("{key}: {value}"));
            assert_eq!(fields, expected_field.as_deref(), "{stderr}");
        } else {
            let rendered = match field {
                Some((key, value)) => format!("{message} {key}={value}"),
                None => message.to_owned(),
            };
            assert_eq!(event, rendered, "{stderr}");
        }
    }
}

#[test]
fn compact_rotation_progress_includes_fields() {
    let stderr = "2026-01-01T00:00:00Z  INFO VESS recipient registries confirmed dkg.recipients=2
2026-01-01T00:00:01Z  INFO VESS key dealing board confirmed dkg.dealings=1
2026-01-01T00:00:02Z  INFO VESS zero dealing board confirmed dkg.dealings=1
2026-01-01T00:00:03Z  INFO Local storage key bundle written dkg.storage_key_file=0.bundle
2026-01-01T00:00:04Z  INFO Every incoming validator confirmed storage key bundle persistence";
    assert_rotation_progress(stderr, 2, Some("0.bundle"), true);
}

#[test]
fn retiring_validator_confirms_handover_without_publishing() -> anyhow::Result<()> {
    let root = tempfile::tempdir()?;
    let (_, outputs) = rotate(root.path(), Scenario::Retirement)?;
    let [retiring, incoming]: [Output; 2] = outputs.try_into().unwrap();
    for output in [&retiring, &incoming] {
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    }
    assert_rotation_progress(&String::from_utf8(retiring.stderr)?, 1, None, true);
    assert_eq!(String::from_utf8(retiring.stdout)?, "");
    assert!(!root.path().join("0.bundle").exists());
    assert_rotation_progress(&String::from_utf8(incoming.stderr)?, 1, Some("1.bundle"), true);
    let bytes = Zeroizing::new(fs_err::read(root.path().join("1.bundle"))?);
    let key = EncodedGoldenOperatorKey::from_bytes(&bytes)?.decode()?;
    assert_eq!(key.participant().get(), 1);
    let fingerprint = key.public_state().fingerprint();
    let (_, commitment) = key.export_sealing_bundle();
    assert_eq!(
        String::from_utf8(incoming.stdout)?,
        format!(
            "Storage public state fingerprint: {fingerprint}\nDKG output commitment: {commitment}\n"
        )
    );
    Ok(())
}

#[rstest::rstest]
#[case::successful_handover(Scenario::Success)]
#[case::failed_publication(Scenario::Conflict)]
fn recipients_print_a_common_fingerprint_only_after_success(
    #[case] scenario: Scenario,
) -> anyhow::Result<()> {
    let root = tempfile::tempdir()?;
    let (_, outputs) = rotate(root.path(), scenario)?;
    assert_eq!(outputs.len(), 2);
    if scenario == Scenario::Conflict {
        let bytes = Zeroizing::new(fs_err::read(root.path().join("shared.bundle"))?);
        let publisher =
            EncodedGoldenOperatorKey::from_bytes(&bytes)?.decode()?.participant().get() as usize;
        assert!((1..=2).contains(&publisher));
        for (i, output) in outputs.into_iter().enumerate() {
            let stderr = String::from_utf8(output.stderr)?;
            assert_eq!(output.status.code(), Some(1), "{stderr}");
            assert_eq!(String::from_utf8(output.stdout)?, "");
            assert!(
                stderr.contains(
                    "Discard all new bundles from this attempt. Retry with fresh output paths."
                ),
                "{stderr}"
            );
            let published = (i + 1 == publisher).then_some("shared.bundle");
            assert_rotation_progress(&stderr, 2, published, false);
            let expected = if i + 1 == publisher {
                "Error: resharing completion unconfirmed"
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
        let stderr = String::from_utf8(output.stderr)?;
        assert!(output.status.success(), "{stderr}");
        assert_rotation_progress(&stderr, 2, Some(&format!("{i}.bundle")), true);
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
        let (_, commitment) = key.export_sealing_bundle();
        assert_eq!(
            String::from_utf8(output.stdout)?,
            format!("{expected}DKG output commitment: {commitment}\n")
        );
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

#[test]
fn mixed_commands_fail_before_establishing_a_session() -> anyhow::Result<()> {
    let root = tempfile::tempdir()?;
    let (validators, outputs) = rotate(root.path(), Scenario::MixedCommands)?;
    assert_eq!(outputs.len(), 2);
    let mut reported = false;
    for (i, output) in outputs.into_iter().enumerate() {
        let stderr = String::from_utf8(output.stderr)?;
        assert_eq!(output.status.code(), Some(1), "{stderr}");
        assert_eq!(String::from_utf8(output.stdout)?, "");
        assert!(!root.path().join(format!("{i}.bundle")).exists());
        assert!(!stderr.contains("DKG peer session established"), "{stderr}");
        // The first peer to abort can disconnect the other before it compares configurations.
        let expected = if i == 0 {
            "local Reshare, peer Participate"
        } else {
            "local Participate, peer Reshare"
        };
        let expected =
            format!("Error: ceremony mode mismatch with {}: {expected}", validators[1 - i]);
        let diagnostic = stderr.lines().find(|line| line.starts_with("Error: "));
        if diagnostic == Some(expected.as_str()) {
            reported = true;
        } else {
            // The peer must have received our config to reject it. A disconnect can only interrupt
            // our read of its config.
            assert_eq!(diagnostic, Some("Error: failed to read ceremony config"), "{stderr}");
            let causes = stderr
                .lines()
                .skip_while(|line| *line != "Caused by:")
                .skip(1)
                .take_while(|line| line.starts_with("    "))
                .map(str::trim)
                .collect::<Vec<_>>();
            assert!(
                matches!(
                    causes.as_slice(),
                    [
                        "0: failed to read wire message",
                        "1: connection lost",
                        "2: closed by peer: 0"
                    ] | [
                        "0: failed to read wire message",
                        "1: stream reset by peer: error 0"
                            | "1: stream finished early (0 bytes read)"
                    ]
                ),
                "{stderr}"
            );
        }
    }
    assert!(reported, "neither operator reported the mismatched commands");
    Ok(())
}

#[test]
fn export_reports_a_missing_destination_directory() -> anyhow::Result<()> {
    let root = tempfile::tempdir()?;
    let bundle = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/rotation-v4.bundle");
    let output = validator(root.path())
        .args(["export-public", "--bundle-file"])
        .arg(bundle)
        .args(["--output-file", "missing/state.public"])
        .output()?;
    let stderr = String::from_utf8(output.stderr)?;
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert_eq!(String::from_utf8(output.stdout)?, "");
    let diagnostic = stderr
        .lines()
        .skip_while(|line| !line.starts_with("Error: "))
        .take(4)
        .collect::<Vec<_>>();
    assert_eq!(
        diagnostic,
        [
            "Error: failed to export public state to missing/state.public",
            "",
            "Caused by:",
            "    0: failed to create temporary storage key output: missing/state.public",
        ],
        "{stderr}"
    );
    assert!(!root.path().join("missing").exists());
    Ok(())
}
