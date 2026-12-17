use miden_node_utils::shutdown::CancellationToken;

use super::*;
use crate::seeding::seed_store;

#[test]
fn transaction_window_counts_both_endpoints() {
    let (start, end) = transaction_block_range(u32::MAX, NonZeroU32::MIN);
    assert_eq!(start, end);

    let two = NonZeroU32::new(2).unwrap();
    let (start, end) = transaction_block_range(10, two);
    assert_eq!(end, start + 1);
    assert!(end <= 10);
    assert_eq!(transaction_block_range(1, two), (0, 1));
    assert_eq!(transaction_block_range(0, two), (0, 0));
    assert_eq!(transaction_block_range(10, NonZeroU32::MAX), (0, 10));
}

#[tokio::test(flavor = "multi_thread")]
async fn transaction_pagination_preserves_requested_block_range() {
    let temp_dir = tempfile::tempdir().unwrap();
    let data_directory = temp_dir.path().join("store");
    seed_store(data_directory.clone(), 1, 100, 4, 1, 1).await;

    let account = fs::read_to_string(data_directory.join(ACCOUNTS_FILENAME)).await.unwrap();
    let account_id = AccountId::from_hex(account.trim()).unwrap();
    let (state, block_writer, proof_writer, writer_task) =
        State::load(&data_directory, StorageOptions::bench())
            .await
            .unwrap()
            .start(CancellationToken::new());
    let chain_tip = state.committed_tip().as_u32();

    // The seeded account is created before the tip and updated at the tip.
    for (block_to, expected_transactions) in [(0, 0), (chain_tip - 1, 1), (chain_tip, 2)] {
        let (_, expected) = sync_transactions(&state, vec![account_id], 0, block_to).await;
        assert_eq!(expected.transactions.len(), expected_transactions);

        let run = sync_transactions_paginated(0, block_to, |from, to| {
            sync_transactions(&state, vec![account_id], from, to)
        })
        .await;

        assert_eq!(run.pages, 1, "range 0..={block_to}");
        assert_eq!(run.response, expected);
        let info = run.response.pagination_info.unwrap();
        assert_eq!(info.block_num, block_to);
        assert_eq!(info.chain_tip, chain_tip);
    }

    drop(proof_writer);
    drop(state);
    block_writer.stop(writer_task).await;
}

#[tokio::test]
async fn transaction_pagination_keeps_the_end_block_across_pages() {
    use proto::miden::node::v1::{PaginationInfo, SyncTransactionsResponse, TransactionRecord};

    let mut pages = [(1000, 1049), (1050, 1100)].into_iter();
    let run = sync_transactions_paginated(1000, 1100, |from, to| {
        let (expected_from, covered_through) = pages.next().expect("unexpected extra page");
        assert_eq!((from, to), (expected_from, 1100));

        let response = SyncTransactionsResponse {
            pagination_info: Some(PaginationInfo {
                chain_tip: 10_000,
                block_num: covered_through,
            }),
            transactions: vec![TransactionRecord {
                block_num: covered_through,
                ..Default::default()
            }],
        };
        std::future::ready((Duration::ZERO, response))
    })
    .await;

    assert_eq!(run.pages, 2);
    assert_eq!(
        run.response.pagination_info,
        Some(PaginationInfo { chain_tip: 10_000, block_num: 1100 })
    );
    let transaction_blocks: Vec<_> =
        run.response.transactions.iter().map(|tx| tx.block_num).collect();
    assert_eq!(transaction_blocks, [1049, 1100]);
}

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
