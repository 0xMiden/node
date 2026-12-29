use std::collections::BTreeSet;
use std::sync::Arc;

use anyhow::Context;
use miden_node_code_registry::CodeRegistry;
use miden_node_proto::domain::transaction_code::builtin_procedure;
use miden_protocol::MastForest;
use miden_protocol::account::AccountCode;
use miden_protocol::assembly::mast::SparseMastForest;
use miden_protocol::code::ProcedureRoot;
use miden_protocol::note::{Note, NoteRecipient, NoteScript};
use miden_tx::DataStore;

use super::{AccountLoadError, NtxDataStore};

/// Builds account code that a validator can replay, taking the procedure bodies from the code
/// registry.
///
/// Validators replay transactions without a code registry, so the sealed inputs must carry every
/// account procedure that the built-in libraries do not provide. A registry lookup returns the
/// entire forest, so only the code reachable from the account procedures is kept. Built-in
/// procedures stay external references.
pub(super) fn executable_account_code(
    code: &AccountCode,
    registry: &CodeRegistry,
) -> Result<AccountCode, AccountLoadError> {
    let mut source = None;
    let mut roots = Vec::new();
    for root in code.procedure_roots() {
        if builtin_procedure(&root).is_some() {
            continue;
        }
        let forest = registry
            .resolve(&ProcedureRoot::from_raw(root))
            .ok_or(AccountLoadError::UnregisteredProcedure(root))?;
        let id = forest
            .find_procedure_root(root)
            .ok_or(AccountLoadError::UnregisteredProcedure(root))?;
        roots.push(id);
        source = Some(forest);
    }
    let Some(source) = source else {
        return Ok(code.clone());
    };

    let selected = SparseMastForest::from_procedure_roots_with_externals(&source, &roots, |root| {
        builtin_procedure(&root).is_some()
    })
    .map_err(AccountLoadError::ExtractCode)?;
    let (mut mast, _) = selected
        .to_mast_forest_with_externals()
        .map_err(AccountLoadError::ExtractCode)?;
    // The account interface must keep the built-in procedures as roots.
    if code.procedure_roots().any(|root| mast.find_procedure_root(root).is_none()) {
        (mast, _) = MastForest::merge([&mast, code.to_minimal().mast().as_ref()])
            .map_err(AccountLoadError::ExtractCode)?;
    }
    AccountCode::from_parts(Arc::new(mast), code.procedures().to_vec())
        .map_err(AccountLoadError::InvalidAccount)
}

impl NtxDataStore {
    /// Supplies the custom scripts that a validator cannot resolve from its built-in libraries.
    ///
    /// Public notes carry script roots. The executor shares one script store across all input
    /// notes, so only the first occurrence of a script needs its body.
    pub(super) async fn include_replay_code(
        &self,
        mut notes: Vec<Note>,
    ) -> anyhow::Result<Vec<Note>> {
        let mut included = BTreeSet::new();
        for note in &mut notes {
            let script = note.script();
            let root = script.root();
            if !included.insert(root)
                || builtin_procedure(&root.as_word()).is_some()
                || !script.mast()[script.entrypoint()].is_external()
            {
                continue;
            }

            // A registry lookup returns the entire forest. Send only the reachable code.
            let loaded = self
                .get_mast_forest(root.into())
                .await?
                .with_context(|| format!("missing note script {root}"))?;
            let source = loaded.mast_forest();
            let id = source
                .find_procedure_root(root.as_word())
                .with_context(|| format!("missing note script entrypoint {root}"))?;
            let selected =
                SparseMastForest::from_procedure_roots_with_externals(source, &[id], |digest| {
                    builtin_procedure(&digest).is_some()
                })?;
            let (mast, remapping) = selected.to_mast_forest_with_externals()?;
            let entrypoint = *remapping.get(&id).context("missing extracted note script root")?;
            let script = NoteScript::from_parts(Arc::new(mast), entrypoint)?;
            let recipient = NoteRecipient::new(note.serial_num(), script, note.storage().clone());
            *note = Note::with_attachments(
                note.assets().clone(),
                *note.metadata().partial_metadata(),
                recipient,
                note.attachments().clone(),
            );
        }
        Ok(notes)
    }
}

#[cfg(test)]
mod tests {
    use miden_node_code_registry::CodeRegistry;
    use miden_protocol::MastForest;
    use miden_protocol::block::{BlockHeader, BlockNumber};
    use miden_protocol::crypto::merkle::mmr::PartialMmr;
    use miden_protocol::protocol_config::ProtocolConfig;
    use miden_protocol::transaction::{InputNotes, PartialBlockchain, TransactionInputs};
    use miden_standards::note::P2idNote;
    use miden_standards::testing::note::NoteBuilder;
    use miden_tx::{MastForestStore, ScriptMastForestStore};

    use super::*;
    use crate::chain_state::ChainState;
    use crate::network_transaction::NetworkTransactionContext;
    use crate::test_utils::{
        mock_block_header_with_code_root,
        mock_network_account,
        mock_network_account_id,
        mock_single_target_note_with_code,
    };

    #[tokio::test]
    async fn replay_resolves_custom_scripts_without_the_registry() -> anyhow::Result<()> {
        let sender = mock_network_account_id();
        let original = mock_single_target_note_with_code(
            sender,
            7,
            Some("@note_script pub proc main push.123456 drop end"),
        )
        .into_note();
        let other = mock_single_target_note_with_code(
            sender,
            8,
            Some("@note_script pub proc main push.987654 drop end"),
        )
        .into_note();
        let root = original.script().root();
        let (forest, _) =
            MastForest::merge([original.script().mast().as_ref(), other.script().mast().as_ref()])?;
        let registry = CodeRegistry::from_forest(forest, 0)?;
        let chain = ChainState::new(
            mock_block_header_with_code_root(BlockNumber::GENESIS, registry.root()),
            PartialMmr::default(),
            ProtocolConfig::mock(),
            Arc::new(registry),
        );
        let (db, _dir) = crate::db::test_setup().await;
        let context = NetworkTransactionContext::test(&db.reader());
        let account = mock_network_account([root]);
        let store = NtxDataStore::new(
            miden_protocol::account::PartialAccount::from(&account).into(),
            chain,
            &context.ntx_context(),
        )?;

        let reference = |root| {
            NoteBuilder::new(sender, rand::rng())
                .script(NoteScript::from_root(root))
                .build()
        };
        let notes = vec![reference(root)?, reference(root)?, reference(P2idNote::script_root())?];
        let before = ScriptMastForestStore::new(None, notes.iter().map(Note::script));
        assert!(before.get(&root.as_word()).is_none());
        let ids = notes.iter().map(Note::id).collect::<Vec<_>>();
        let notes = store.include_replay_code(notes).await?;
        assert_eq!(notes.iter().map(Note::id).collect::<Vec<_>>(), ids);
        for note in &notes[1..] {
            let script = note.script();
            assert!(script.mast()[script.entrypoint()].is_external());
        }

        let blockchain = PartialBlockchain::default();
        let header = BlockHeader::mock(0u32, Some(blockchain.peaks().hash_peaks()), None, &[]);
        let inputs = TransactionInputs::builder()
            .account((&account).into())
            .block_header(header)
            .protocol_config(ProtocolConfig::mock())
            .blockchain(blockchain)
            .input_notes(InputNotes::from_unauthenticated_notes(notes)?)
            .build()?;
        // Rebuild the executor's script store from the wire inputs alone.
        let decoded: TransactionInputs =
            miden_node_persistence::decode(&miden_node_persistence::encode(&inputs))?;
        let scripts = ScriptMastForestStore::new(
            None,
            decoded.input_notes().iter().map(|n| n.note().script()),
        );
        assert!(scripts.get(&root.as_word()).is_some());
        assert!(scripts.get(&other.script().root().as_word()).is_none());
        Ok(())
    }

    #[test]
    fn executable_account_code_carries_custom_procedures_from_the_registry() -> anyhow::Result<()> {
        let account = mock_network_account([P2idNote::script_root()]);
        let code = account.code();
        let unrelated = mock_single_target_note_with_code(
            mock_network_account_id(),
            7,
            Some("@note_script pub proc main push.123456 drop end"),
        )
        .into_note();
        let unrelated = unrelated.script();
        let (forest, _) = MastForest::merge([code.mast().as_ref(), unrelated.mast().as_ref()])?;
        let registry = CodeRegistry::from_forest(forest, 0)?;

        let executable = executable_account_code(&code.to_minimal(), &registry)?;

        assert_eq!(executable.commitment(), code.commitment());
        let custom = code
            .procedure_roots()
            .filter(|root| builtin_procedure(root).is_none())
            .collect::<Vec<_>>();
        assert!(!custom.is_empty(), "the mock account should have custom procedures");
        for root in custom {
            let id =
                executable.mast().find_procedure_root(root).expect("procedure should be a root");
            assert!(!executable.mast()[id].is_external(), "procedure {root} should have its body");
        }
        assert!(executable.mast().find_procedure_root(unrelated.root().as_word()).is_none());
        Ok(())
    }

    #[test]
    fn executable_account_code_rejects_procedures_missing_from_the_registry() {
        let account = mock_network_account([P2idNote::script_root()]);

        let result =
            executable_account_code(&account.code().to_minimal(), &CodeRegistry::default());

        assert!(matches!(result, Err(AccountLoadError::UnregisteredProcedure(_))));
    }
}
