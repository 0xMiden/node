use miden_protocol::block::BlockNumber;

use super::ReadTransaction;
use crate::DatabaseError;

impl ReadTransaction<'_> {
    /// Checks that account history at the requested block remains available.
    pub fn check_account_history_target(&self, block: BlockNumber) -> Result<(), DatabaseError> {
        crate::db::queries::check_account_history_target(self.inner, block)
    }
}
