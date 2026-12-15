//! Storage-key ceremonies and private-record recovery commands.

use std::io::Write;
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
    /// Exports one validator-qualified private-record bundle.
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
                let bundle = storage_key.load()?.sealing_bundle().encode();
                persist_bundle(&output, &bundle.to_bytes())?;
                println!("DKG output commitment: {}", hex::encode(bundle.output_commitment()));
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
        .context("failed to create temporary storage key bundle")?;
    temporary.write_all(bytes).context("failed to write storage key bundle")?;
    temporary.as_file().sync_all().context("failed to sync storage key bundle")?;
    temporary
        .persist_noclobber(output_file)
        .context("failed to move storage key bundle into place")?;
    #[cfg(unix)]
    fs_err::File::open(parent)?
        .sync_all()
        .context("failed to sync storage key output directory")?;
    Ok(())
}
