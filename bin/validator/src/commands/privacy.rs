//! Storage-key ceremonies and private-record recovery commands.

use std::fs::File;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use anyhow::Context;
use miden_node_utils::shutdown::CancellationToken;

/// Inputs for one privacy operation.
#[derive(clap::Args)]
pub struct PrivacyOptions {
    #[command(subcommand)]
    pub(super) command: PrivacyCommand,
}

/// Operations for establishing storage keys and recovering records.
#[derive(clap::Subcommand)]
pub(super) enum PrivacyCommand {
    /// Runs peer-to-peer storage-key setup commands.
    Dkg(super::dkg::DkgOptions),
    /// Exports a public bundle for `start --sealing-key-path` without the operator's private share.
    ExportSealingKey {
        #[command(flatten)]
        storage_key: super::ValidatorStorageKey,
        /// New file that receives the public sealing bundle.
        #[arg(long, value_name = "FILE")]
        output: PathBuf,
    },
    /// Exports records, issues shares, and recovers plaintext.
    Record(RecordOptions),
}

/// Inputs for one private-record operation.
#[derive(clap::Args)]
pub(super) struct RecordOptions {
    #[command(subcommand)]
    command: RecordCommand,
}

/// Offline operations on private-record bundles and shares.
#[derive(clap::Subcommand)]
enum RecordCommand {
    /// Exports one processor-qualified private-record bundle.
    Export(super::PrivateRecordExportOptions),
    /// Issues this validator's share for an exported record.
    IssueShare(super::PrivateRecordShareOptions),
    /// Combines collected shares and writes the authenticated plaintext.
    Decrypt(super::PrivateRecordDecryptOptions),
}

impl PrivacyOptions {
    pub(super) async fn handle(self, shutdown: CancellationToken) -> anyhow::Result<()> {
        match self.command {
            PrivacyCommand::Dkg(options) => options.handle(shutdown).await,
            PrivacyCommand::ExportSealingKey { storage_key, output } => {
                let (bundle, commitment) = storage_key.load()?.export_sealing_bundle();
                persist_bundle(&output, &bundle.to_bytes())?;
                println!("DKG output commitment: {commitment}");
                Ok(())
            },
            PrivacyCommand::Record(options) => match options.command {
                RecordCommand::Export(options) => {
                    super::export_private_record::export(options).await
                },
                RecordCommand::IssueShare(options) => {
                    super::issue_private_record_share::issue_from_options(options)
                },
                RecordCommand::Decrypt(options) => {
                    super::decrypt_private_record::decrypt_from_options(options)
                },
            },
        }
    }
}

/// Publishes a complete key bundle without replacing an existing file.
pub(super) fn persist_bundle(output_file: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    publish_output(output_file, |file| file.write_all(bytes), File::sync_all)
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

#[cfg(test)]
#[test]
fn missing_output_directory_preserves_the_io_error() -> anyhow::Result<()> {
    let root = tempfile::tempdir()?;
    let output = root.path().join("missing").join("state.public");
    let error = persist_bundle(&output, b"test").unwrap_err();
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
    let error = persist_bundle(&output, b"test").unwrap_err();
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
    let error = publish_output(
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
