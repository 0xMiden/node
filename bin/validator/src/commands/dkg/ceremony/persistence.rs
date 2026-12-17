use std::path::Path;

use anyhow::{Context, ensure};
use fs_err::PathExt;
use golden_ehtdh1::Ehtdh1Material;
use miden_node_tracing::info;
use miden_validator::GoldenOperatorKey;

use super::Ceremony;
use super::dkg::StorageGroup;
use crate::commands::privacy::persist_bundle;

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
        persist_bundle(output_file, &operator_key.encode().to_bytes())?;
        info!(
            "Local storage key bundle written",
            dkg.storage_key_file = output_file #[nonstandard]
        );
        Ok(())
    }
}
