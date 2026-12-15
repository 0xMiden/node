use std::fs::File;
use std::io::{self, Write};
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
        Self::publish_output(output_file, |file| file.write_all(bytes), File::sync_all)
    }

    fn publish_output(
        output_file: &Path,
        write: impl FnOnce(&mut File) -> io::Result<()>,
        sync: impl Fn(&File) -> io::Result<()>,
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
        let failure = |message: &str| format!("{message}: {}", output_file.display());
        let mut temporary = temporary
            .tempfile_in(parent)
            .with_context(|| failure("failed to create temporary storage key output"))?;
        write(temporary.as_file_mut())
            .with_context(|| failure("failed to write storage key output"))?;
        sync(temporary.as_file()).with_context(|| failure("failed to sync storage key output"))?;
        if let Err(error) = temporary.persist_noclobber(output_file) {
            let context = if error.error.kind() == std::io::ErrorKind::AlreadyExists {
                "storage key output already exists"
            } else {
                "failed to publish storage key output"
            };
            return Err(error).with_context(|| failure(context));
        }
        #[cfg(unix)]
        sync(fs_err::File::open(parent)?.file()).with_context(|| {
            format!("failed to sync storage key output directory: {}", parent.display())
        })?;
        Ok(())
    }
}

#[cfg(test)]
#[test]
fn missing_output_directory_preserves_the_io_error() -> anyhow::Result<()> {
    let root = tempfile::tempdir()?;
    let output = root.path().join("missing").join("state.public");
    let error = Ceremony::persist_bytes(&output, b"test").unwrap_err();
    assert_eq!(
        error.to_string(),
        format!("failed to create temporary storage key output: {}", output.display())
    );
    assert_eq!(error.downcast::<std::io::Error>()?.kind(), std::io::ErrorKind::NotFound);
    assert_eq!(fs_err::read_dir(root.path())?.count(), 0);
    Ok(())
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

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Failure {
    Write,
    SyncFile,
    #[cfg(unix)]
    SyncDirectory,
}

#[cfg(test)]
#[cfg_attr(unix, rstest::rstest, case::directory(Failure::SyncDirectory))]
#[cfg_attr(not(unix), rstest::rstest)]
#[case::write(Failure::Write)]
#[case::file(Failure::SyncFile)]
fn persistence_reports_io_failures(#[case] failure: Failure) -> anyhow::Result<()> {
    let root = tempfile::tempdir()?;
    let output = root.path().join("state.public");
    let error = Ceremony::publish_output(
        &output,
        |file| {
            if failure == Failure::Write {
                return Err(io::ErrorKind::WriteZero.into());
            }
            file.write_all(b"test")
        },
        |file| {
            let fail = match failure {
                Failure::Write => unreachable!("write failed before sync"),
                Failure::SyncFile => file.metadata()?.is_file(),
                #[cfg(unix)]
                Failure::SyncDirectory => file.metadata()?.is_dir(),
            };
            if fail {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            file.sync_all()
        },
    )
    .unwrap_err();
    let (expected, kind, published) = match failure {
        Failure::Write => (
            format!("failed to write storage key output: {}", output.display()),
            io::ErrorKind::WriteZero,
            false,
        ),
        Failure::SyncFile => (
            format!("failed to sync storage key output: {}", output.display()),
            io::ErrorKind::PermissionDenied,
            false,
        ),
        #[cfg(unix)]
        Failure::SyncDirectory => (
            format!("failed to sync storage key output directory: {}", root.path().display()),
            io::ErrorKind::PermissionDenied,
            true,
        ),
    };
    assert_eq!(error.to_string(), expected);
    assert_eq!(error.downcast::<io::Error>()?.kind(), kind);
    assert_eq!(fs_err::read_dir(root.path())?.count(), usize::from(published));
    if published {
        assert_eq!(fs_err::read(output)?, b"test");
    }
    Ok(())
}
