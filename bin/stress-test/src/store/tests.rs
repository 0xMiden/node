use miden_node_utils::shutdown::CancellationToken;

use super::*;
use crate::seeding::seed_store;

#[tokio::test(flavor = "multi_thread")]
async fn nullifier_prefix_collection_includes_the_final_page() {
    let temp_dir = tempfile::tempdir().unwrap();
    let data_directory = temp_dir.path().join("store");
    // Account creation and one storage update consume notes emitted in separate blocks.
    seed_store(data_directory.clone(), 1, 100, 4, 1, 1).await;

    let account = fs::read_to_string(data_directory.join(ACCOUNTS_FILENAME)).await.unwrap();
    let account_id = AccountId::from_hex(account.trim()).unwrap();
    let note_tags = [u32::from(NoteTag::with_account_target(account_id))];
    let (state, block_writer, proof_writer, writer_task) =
        State::load(&data_directory, StorageOptions::bench())
            .await
            .unwrap()
            .start(CancellationToken::new());
    let chain_tip = state.committed_tip();

    // The normal budget fits both note blocks. With a one-byte budget, the note sync query still
    // includes one complete block per page.
    for budget in [MAX_RESPONSE_PAYLOAD_BYTES, 1] {
        let prefixes = collect_nullifier_prefixes(&state, &note_tags, chain_tip, budget).await;
        assert_eq!(prefixes.len(), 2, "note sync page budget: {budget}");
        let (_, matched_nullifiers) = sync_nullifiers(&state, prefixes, chain_tip).await;
        assert_eq!(matched_nullifiers, 2, "note sync page budget: {budget}");
    }

    let prefixes = collect_nullifier_prefixes(&state, &[], chain_tip, 1).await;
    assert_eq!(prefixes, [] as [u16; 0]);

    drop(proof_writer);
    drop(state);
    block_writer.stop(writer_task).await;
}
