use std::sync::Arc;

use miden_protocol::Word;
use miden_protocol::account::AccountCode;
use miden_protocol::assembly::mast::SparseMastForest;
use miden_protocol::code::ProcedureRoot;

use super::ReadTransaction;
use crate::DatabaseError;
use crate::read::ReadView;

const SQL: &str = include_str!("query.sql");

impl ReadTransaction<'_> {
    /// Returns the account code stored under `code_commitment`, or `None` if it is absent.
    pub fn select_account_code(
        &self,
        code_commitment: Word,
    ) -> Result<Option<AccountCode>, DatabaseError> {
        // `code_commitment` is the primary key, so the statement returns zero or one row.
        self.inner
            .query(SQL, &[&code_commitment], |row| row.get::<Vec<u8>>(0))?
            .into_iter()
            .next()
            .map(|bytes| miden_node_persistence::decode::<AccountCode>(&bytes))
            .transpose()
            .map_err(DatabaseError::from)
    }
}

impl ReadView<'_> {
    /// Loads the executable code for an account without returning unrelated registry procedures.
    ///
    /// The account code table maps a commitment to an ordered list of procedure roots. The
    /// registry supplies their bodies for clients that execute without syncing the registry.
    pub fn executable_account_code(
        &self,
        commitment: Word,
    ) -> Result<Option<AccountCode>, DatabaseError> {
        let Some(code) = self.select_account_code(commitment)? else {
            return Ok(None);
        };
        let auth = ProcedureRoot::from_raw(code.procedures()[0].as_word());
        let Some(forest) = self.code_registry().resolve(&auth) else {
            return Ok(Some(code));
        };
        let roots = code
            .procedure_roots()
            .map(|root| forest.find_procedure_root(root))
            .collect::<Option<Vec<_>>>();
        let Some(roots) = roots else {
            return Ok(Some(code));
        };
        // Keep reachable internal procedures as roots so callers can resolve them by digest.
        let (mast, _) =
            SparseMastForest::from_procedure_roots_with_externals(&forest, &roots, |_| false)
                .and_then(|selected| selected.to_mast_forest_with_externals())
                .map_err(|err| {
                    miden_node_db::DatabaseError::deserialization("account procedure bodies", err)
                })?;
        AccountCode::from_parts(Arc::new(mast), code.procedures().to_vec())
            .map(Some)
            .map_err(DatabaseError::from)
    }
}

#[cfg(test)]
mod tests;
