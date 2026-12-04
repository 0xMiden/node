use super::ReadTransaction;
use crate::{DatabaseError, ScopedBlockNum};

impl ReadTransaction<'_> {
    /// Checks that account history at the requested block remains available.
    pub fn check_account_history_target(&self, block: ScopedBlockNum) -> Result<(), DatabaseError> {
        crate::db::queries::check_account_history_target(self.inner, *block)
    }
}
