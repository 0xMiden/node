use std::process::Command;

use miden_validator::EncodedGoldenOperatorKey;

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
    let start = |env: Option<&str>, explicit: Option<&str>| -> anyhow::Result<String> {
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
            "--encryption-key.hex",
            &"02".repeat(32),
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
        assert!(!output.status.success());
        Ok(String::from_utf8(output.stderr)?)
    };

    let missing = start(None, None)?;
    assert!(missing.contains("--sealing-key-commitment <HEX>"), "{missing}");
    let malformed = start(Some("invalid"), None)?;
    assert!(
        malformed.contains("invalid value") && malformed.contains("--sealing-key-commitment"),
        "{malformed}"
    );
    let hex = commitment.to_string();
    for result in [start(Some(&hex), None)?, start(Some("invalid"), Some(&hex))?] {
        assert!(result.contains("failed to load validator data directory"), "{result}");
    }
    Ok(())
}
