use std::io::Write;
use std::path::Path;

use anyhow::{Context, ensure};
use fs_err::PathExt;
use golden_ehtdh1::Ehtdh1Material;
use miden_node_tracing::info;
use miden_validator::GoldenOperatorKey;

use super::Ceremony;
use super::dkg::StorageGroup;

impl Ceremony {
    /// Writes a validated storage-key bundle to a new file without replacing an existing file.
    ///
    /// Success here only confirms local persistence. The command must still receive matching peer
    /// completion messages before reporting that the bundle is safe to use.
    pub fn persist(
        &self,
        output_file: &Path,
        output: Ehtdh1Material<StorageGroup>,
    ) -> anyhow::Result<()> {
        ensure!(
            !output_file.fs_err_try_exists()?,
            "storage key bundle already exists: {}",
            output_file.display(),
        );
        let operator_key = GoldenOperatorKey::new(
            self.epoch,
            output.setup_context,
            output.public_key_set,
            output.secret_share,
        )
        .context("generated invalid storage key material")?;
        Self::persist_key(output_file, &operator_key)
    }

    pub(super) fn persist_key(
        output_file: &Path,
        operator_key: &GoldenOperatorKey,
    ) -> anyhow::Result<()> {
        Self::persist_bytes(output_file, &operator_key.encode().to_bytes())?;
        info!(
            "Local storage key bundle written",
            dkg.storage_key_file = output_file #[nonstandard]
        );
        Ok(())
    }

    pub(in crate::commands::dkg) fn persist_bytes(
        output_file: &Path,
        bytes: &[u8],
    ) -> anyhow::Result<()> {
        // Keep the temporary file on the same filesystem for atomic publication.
        let parent = output_file
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let mut temporary = tempfile::Builder::new();
        temporary.prefix(".storage-key-");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            temporary.permissions(std::fs::Permissions::from_mode(0o600));
        }
        let mut temporary = temporary
            .tempfile_in(parent)
            .context("failed to create temporary storage key output")?;
        temporary.write_all(bytes).context("failed to write storage key output")?;
        temporary.as_file().sync_all().context("failed to sync storage key output")?;
        if let Err(error) = temporary.persist_noclobber(output_file) {
            let context = if error.error.kind() == std::io::ErrorKind::AlreadyExists {
                "storage key output already exists"
            } else {
                "failed to publish storage key output"
            };
            return Err(error).with_context(|| format!("{context}: {}", output_file.display()));
        }
        #[cfg(unix)]
        fs_err::File::open(parent)?
            .sync_all()
            .context("failed to sync storage key output directory")?;
        Ok(())
    }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn publication_reports_an_overlong_destination_and_cleans_up() -> anyhow::Result<()> {
    let root = tempfile::tempdir()?;
    // Only the final filename is overlong. Creating and syncing the temporary file can succeed.
    let output = root.path().join("x".repeat(4096));
    let error = Ceremony::persist_bytes(&output, b"test").unwrap_err();
    assert_eq!(
        error.to_string(),
        format!("failed to publish storage key output: {}", output.display())
    );
    let cause = error.downcast::<tempfile::PersistError>()?;
    assert_eq!(cause.error.kind(), std::io::ErrorKind::InvalidFilename);
    drop(cause);
    assert_eq!(fs_err::read_dir(root.path())?.count(), 0);
    Ok(())
}
