use std::path::{Path, PathBuf};

pub(crate) fn checkpoint_path(database_path: &Path) -> PathBuf {
    database_path.with_added_extension("code-registry.checkpoint")
}
