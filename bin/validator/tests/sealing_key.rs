use std::process::Command;

use miden_validator::EncodedGoldenOperatorKey;

#[test]
fn ceremony_prints_commitment_with_info_logs_disabled() -> anyhow::Result<()> {
    let directory = tempfile::tempdir()?;
    let run_dkg = |args: &[&str]| -> anyhow::Result<String> {
        let output = Command::new(env!("CARGO_BIN_EXE_miden-validator"))
            .env_clear()
            .env("MIDEN_STDOUT_FILTER", "warn")
            .current_dir(directory.path())
            .args(["privacy", "dkg"])
            .args(args)
            .output()?;
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        Ok(String::from_utf8(output.stdout)?)
    };

    run_dkg(&["generate-endpoint", "--output-file", "endpoint.secret"])?;
    let stdout = run_dkg(&[
        "participate",
        "--endpoint-secret",
        "endpoint.secret",
        "--bind-address",
        "127.0.0.1:0",
        "--threshold",
        "1",
        "--epoch",
        &"11".repeat(32),
        "--signing-key.hex",
        &"01".repeat(32),
        "--output-file",
        "operator.bundle",
    ])?;

    let bytes = fs_err::read(directory.path().join("operator.bundle"))?;
    let operator = EncodedGoldenOperatorKey::from_bytes(&bytes)?.decode()?;
    let (_, commitment) = operator.export_sealing_bundle();
    assert!(stdout.contains(&commitment.to_string()), "expected {commitment} in {stdout:?}");
    Ok(())
}

#[test]
fn sealing_key_commitment_from_environment() -> anyhow::Result<()> {
    let directory = tempfile::tempdir()?;
    let operator = EncodedGoldenOperatorKey::from_bytes(include_bytes!(
        "../../../scripts/testdata/insecure-storage-key/validator-1/storage-key.bundle"
    ))?
    .decode()?;
    let (bundle, commitment) = operator.export_sealing_bundle();
    fs_err::write(directory.path().join("sealing.bundle"), bundle.to_bytes())?;

    // Stop at the missing data directory once the public bundle has passed verification.
    let start =
        |env: Option<&str>, explicit: Option<&str>, exit_code: i32| -> anyhow::Result<String> {
            let mut command = Command::new(env!("CARGO_BIN_EXE_miden-validator"));
            command.env_clear().current_dir(directory.path()).args([
                "start",
                "--listen",
                "127.0.0.1:0",
                "--data-directory",
                "missing",
                "--recovery.url",
                "http://127.0.0.1:57291",
                "--signing-key.hex",
                &"01".repeat(32),
                "--private-processor-public-key",
                "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
                "--sealing-key-path",
                "sealing.bundle",
            ]);
            if let Some(value) = env {
                command.env("MIDEN_VALIDATOR_SEALING_KEY_COMMITMENT", value);
            }
            if let Some(value) = explicit {
                command.args(["--sealing-key-commitment", value]);
            }
            let output = command.output()?;
            let stderr = String::from_utf8(output.stderr)?;
            assert_eq!(output.status.code(), Some(exit_code), "{stderr}");
            Ok(stderr)
        };

    let missing = start(None, None, 2)?;
    assert_eq!(
        missing.split("\n\n").next().unwrap(),
        "error: the following required arguments were not provided:\n  --sealing-key-commitment <HEX>"
    );
    let hex = commitment.to_string();
    let wrong = "00".repeat(32);
    for malformed in [
        start(Some("invalid"), None, 2)?,
        start(None, Some("invalid"), 2)?,
        start(Some(&hex), Some("invalid"), 2)?,
    ] {
        assert_eq!(
            malformed.lines().next().unwrap(),
            "error: invalid value 'invalid' for '--sealing-key-commitment <HEX>': Odd number of digits"
        );
    }

    let expected =
        format!("sealing bundle DKG output commitment mismatch: expected {wrong}, got {hex}");
    for mismatch in [
        start(Some(&wrong), None, 1)?,
        start(None, Some(&wrong), 1)?,
        start(Some(&hex), Some(&wrong), 1)?,
    ] {
        assert!(mismatch.lines().any(|line| line.trim() == expected), "{mismatch}");
    }
    for result in [
        start(None, Some(&hex), 1)?,
        start(Some(&hex), None, 1)?,
        start(Some("invalid"), Some(&hex), 1)?,
        start(Some(&wrong), Some(&hex), 1)?,
    ] {
        assert!(result.contains("failed to load validator data directory"), "{result}");
    }
    Ok(())
}
