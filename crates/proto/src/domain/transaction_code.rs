//! Executable account code for self-contained transaction replay.

use std::sync::LazyLock;

use miden_protocol::account::AccountCode;
use miden_protocol::assembly::mast::{MastForestError, MastNodeExt, SparseMastForest};
use miden_protocol::transaction::{AccountInputs, TransactionInputs};
use miden_protocol::{MastForest, Word};
use miden_tx::{LoadedMastForest, MastForestStore, TransactionMastStore};

use crate::generated as proto;

/// Resolves procedures shipped with the transaction executor. Only this lookup can access the
/// shared store, so a submission cannot register code for later transactions.
pub fn builtin_procedure(root: &Word) -> Option<LoadedMastForest> {
    static LIBRARIES: LazyLock<TransactionMastStore> = LazyLock::new(TransactionMastStore::new);
    LIBRARIES.get(root)
}

/// Encodes the submitted accounts with external references to built-in procedures.
pub(super) fn replay_inputs(
    inputs: &TransactionInputs,
) -> Result<proto::transaction::TransactionInputs, MastForestError> {
    use proto::transaction::transaction_inputs::Version;

    let mut wire = proto::transaction::TransactionInputsV1::from(inputs);
    // The protobuf conversion emits foreign accounts in the same order as the input map.
    let accounts = std::iter::once(&mut wire.account)
        .chain(wire.foreign_accounts.iter_mut().map(|foreign| &mut foreign.account));
    let codes = std::iter::once(inputs.account().code())
        .chain(inputs.foreign_accounts().values().map(AccountInputs::code));
    for (account, code) in accounts.zip(codes) {
        if let Some(mast) = compact_code(code)? {
            let encoded = account
                .as_mut()
                .and_then(|account| account.code.as_mut())
                .and_then(|code| code.mast.as_mut())
                .expect("account inputs encode a MAST forest");
            let compact = proto::primitives::MastForest::from(mast);
            if compact.encoded.len() < encoded.encoded.len() {
                *encoded = compact;
            }
        }
    }
    Ok(proto::transaction::TransactionInputs { version: Some(Version::V1(wire)) })
}

/// Keeps all non-library procedures, including those invoked dynamically by digest.
fn compact_code(code: &AccountCode) -> Result<Option<MastForest>, MastForestError> {
    let source = code.mast();
    let mut roots = Vec::new();
    let mut has_builtins = false;
    for &id in source.procedure_roots() {
        let node = &source[id];
        if node.is_external() {
            continue;
        }
        if builtin_procedure(&node.digest()).is_some() {
            has_builtins = true;
        } else {
            roots.push(id);
        }
    }
    if !has_builtins {
        return Ok(None);
    }

    let selected =
        SparseMastForest::from_procedure_roots_with_externals(&source, &roots, |root| {
            builtin_procedure(&root).is_some()
        })?;
    let (mut mast, _) = selected.to_mast_forest_with_externals()?;

    // The account interface must retain even those roots whose bodies are supplied externally.
    if code.procedure_roots().any(|root| mast.find_procedure_root(root).is_none()) {
        (mast, _) = MastForest::merge([&mast, code.to_minimal().mast().as_ref()])?;
    }
    Ok(Some(mast.with_advice_map(source.advice_map().clone())))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use miden_protocol::account::AccountProcedureRoot;
    use miden_standards::StandardsLib;

    use super::*;

    #[test]
    fn builtin_account_entry_points_keep_their_commitment() -> anyhow::Result<()> {
        let package = StandardsLib::default().package();
        let mast = package.mast_forest();
        let roots = mast
            .local_procedure_digests()
            .take(2)
            .map(AccountProcedureRoot::from_raw)
            .collect();
        let code = AccountCode::from_parts(Arc::clone(mast), roots)?;
        let compact = compact_code(&code)?.unwrap();
        let replay = AccountCode::from_parts(Arc::new(compact), code.procedures().to_vec())?;
        assert_eq!(replay.commitment(), code.commitment());
        assert_eq!(replay.mast().local_procedure_digests().count(), 0);
        Ok(())
    }
}
