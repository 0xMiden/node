use std::process::Command;

use miden_node_private_record::test_operator_keys;

#[test]
fn startup_rejects_invalid_secrets_without_printing_them() -> anyhow::Result<()> {
    let root = tempfile::tempdir()?;
    let (bundle, commitment) = test_operator_keys()[0].export_sealing_bundle();
    fs_err::write(root.path().join("sealing.bundle"), bundle.to_bytes())?;
    let key = "0a".repeat(32);
    for (signing, encryption, expected) in [
        (
            "invalid-signing",
            key.as_str(),
            "expected a 32-byte hex key in MIDEN_PROCESSOR_SIGNING_KEY",
        ),
        (
            key.as_str(),
            "invalid-encryption",
            "expected a 32-byte hex key in MIDEN_PROCESSOR_ENCRYPTION_KEY",
        ),
        (key.as_str(), key.as_str(), "use distinct signing and encryption keys"),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_miden-private-processor"))
            .current_dir(root.path())
            .env_clear()
            .env("MIDEN_PROCESSOR_SIGNING_KEY", signing)
            .env("MIDEN_PROCESSOR_ENCRYPTION_KEY", encryption)
            .args([
                "--address",
                "127.0.0.1:0",
                "--genesis-commitment",
                &miden_protocol::Word::empty().to_hex(),
                "--sealing-key-path",
                "sealing.bundle",
                "--sealing-key-commitment",
                &commitment.to_string(),
            ])
            .output()?;
        assert_eq!(output.status.code(), Some(1));
        let stderr = String::from_utf8(output.stderr)?;
        let stdout = String::from_utf8(output.stdout)?;
        for secret in [signing, encryption] {
            assert!(!stderr.contains(secret) && !stdout.contains(secret));
        }
        assert_eq!(stderr.trim(), format!("Error: {expected}"));
    }
    Ok(())
}
