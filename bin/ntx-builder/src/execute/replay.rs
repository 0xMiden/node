use std::collections::BTreeSet;
use std::sync::Arc;

use anyhow::Context;
use miden_node_proto::domain::transaction_code::builtin_procedure;
use miden_protocol::assembly::mast::SparseMastForest;
use miden_protocol::note::{Note, NoteRecipient, NoteScript};
use miden_tx::DataStore;

use super::NtxDataStore;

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
        let store = NtxDataStore::new((&account).into(), chain, &context.ntx_context())?;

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
}
