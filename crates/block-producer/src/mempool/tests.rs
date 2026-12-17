use std::sync::Arc;
use std::time::Duration;

use assert_matches::assert_matches;
use miden_protocol::Word;
use miden_protocol::block::{BlockHeader, BlockNumber};
use miden_protocol::note::NoteHeader;
use miden_protocol::transaction::{OutputNote, PublicOutputNote, TransactionHeader};
use pretty_assertions::assert_eq;
use serial_test::serial;

use super::*;
use crate::mempool::graph::{TransactionGraph, TransactionRemoval};
use crate::test_utils::batch::{
    TransactionBatchConstructor,
    mock_proven_batch_with_fee_collection,
};
use crate::test_utils::note::mock_fee_note;
use crate::test_utils::{MockProvenTxBuilder, MockTransactionCandidateBuilder, mock_account_id};

mod add_transaction;
mod add_user_batch;
mod notifications;

#[test]
fn shared_mempool_lock_is_poisoned_after_panic() {
    let mempool = Mempool::shared(BlockNumber::GENESIS, MempoolConfig::default());
    let poisoned = mempool.clone();

    let _ = std::thread::spawn(move || {
        let _guard = poisoned.lock().expect("fresh mempool lock should not be poisoned");
        panic!("poison shared mempool lock");
    })
    .join();

    assert!(matches!(mempool.lock(), Err(MempoolPoisonError)));
}

impl Mempool {
    /// Returns an empty [`Mempool`] and a perfect clone intended for use as the Unit Under Test and
    /// the reference instance.
    ///
    /// The clone is important as this guarantees that the internal _hash_ state is the same. This
    /// is relevant for internal `HashMap`s which would otherwise give different iteration order
    /// which in turn doesn't let different mempool instances give the same results.
    fn for_tests() -> (Self, Self) {
        let uut = Self::new(
            BlockNumber::GENESIS,
            MempoolConfig {
                expiration_slack: 3,
                state_retention: NonZeroUsize::new(5).unwrap(),
                ..Default::default()
            },
        );

        (uut.clone(), uut)
    }
}

#[test]
fn capacity_counts_batched_uncommitted_transactions() {
    let (mut uut, _) = Mempool::for_tests();
    uut.config.tx_capacity = NonZeroUsize::new(1).unwrap();
    let [first, second, _] = MockProvenTxBuilder::sequential();

    uut.add_transaction(first).unwrap();
    uut.select_any_batch().unwrap();

    assert_eq!(uut.uncommitted_transactions_count(), 1);
    assert_eq!(uut.unbatched_transactions_count(), 0);
    assert_matches!(uut.add_transaction(second), Err(MempoolSubmissionError::CapacityExceeded));
}

#[test]
fn retained_committed_transactions_do_not_consume_capacity() {
    let (mut uut, _) = Mempool::for_tests();
    uut.config.tx_capacity = NonZeroUsize::new(1).unwrap();
    let [first, second, _] = MockProvenTxBuilder::sequential();

    uut.add_transaction(first.clone()).unwrap();
    uut.select_any_batch().unwrap();
    uut.commit_batch(Arc::new(mock_proven_batch_with_fee_collection([
        first.raw_proven_transaction()
    ])));
    let block = uut.select_block();
    let header = BlockHeader::mock(block.block_number, None, None, &[]);
    uut.commit_block(&header);

    assert_eq!(uut.uncommitted_transactions_count(), 0);
    assert_eq!(uut.transactions.count(), 1, "committed state should still be retained");
    uut.add_transaction(second).unwrap();
}

#[test]
fn full_batch_selection_ignores_partial_internal_batch() {
    let (mut uut, _) = Mempool::for_tests();
    uut.config.batch_budget.transactions = 2;

    let tx = MockProvenTxBuilder::with_account_index(100).build();
    let tx = Arc::new(MockTransactionCandidateBuilder::new(tx).build());
    uut.add_transaction(tx).unwrap();
    let reference = uut.clone();

    assert!(uut.select_full_batch().is_none());
    assert_eq!(uut, reference);
}

#[test]
fn full_batch_selection_returns_internal_batch_at_transaction_limit() {
    let (mut uut, _) = Mempool::for_tests();
    uut.config.batch_budget.transactions = 2;

    let tx_a = MockProvenTxBuilder::with_account_index(101).build();
    let tx_a = Arc::new(MockTransactionCandidateBuilder::new(tx_a).build());
    let tx_b = MockProvenTxBuilder::with_account_index(102).build();
    let tx_b = Arc::new(MockTransactionCandidateBuilder::new(tx_b).build());

    uut.add_transaction(tx_a.clone()).unwrap();
    uut.add_transaction(tx_b.clone()).unwrap();

    let batch = uut.select_full_batch().unwrap();
    assert_eq!(batch.transactions().len(), 2);
    assert!(batch.transactions().iter().any(|tx| tx.id() == tx_a.id()));
    assert!(batch.transactions().iter().any(|tx| tx.id() == tx_b.id()));
}

#[test]
fn internal_batch_selection_skips_candidates_exceeding_remaining_budget() {
    let (mut uut, _) = Mempool::for_tests();
    uut.config.batch_budget.output_notes = 3;

    let parent = MockProvenTxBuilder::with_account_index(1000)
        .private_notes_created_range(0..2)
        .build();
    let parent = Arc::new(MockTransactionCandidateBuilder::new(parent).build());
    let (oversized, fitting) = output_budget_ordered_child_transactions();

    uut.add_transaction(parent.clone()).unwrap();
    uut.add_transaction(oversized.clone()).unwrap();
    uut.add_transaction(fitting.clone()).unwrap();
    let reference = uut.clone();

    assert!(uut.select_full_batch().is_none());
    assert_eq!(uut, reference);

    let batch = uut.select_any_batch().unwrap();
    assert_eq!(batch.transactions().len(), 2);
    assert!(batch.transactions().iter().any(|tx| tx.id() == parent.id()));
    assert!(batch.transactions().iter().any(|tx| tx.id() == fitting.id()));
    assert!(!batch.transactions().iter().any(|tx| tx.id() == oversized.id()));
}

fn output_budget_ordered_child_transactions()
-> (Arc<TransactionCandidate>, Arc<TransactionCandidate>) {
    // Candidate selection is ordered by transaction ID, so find a deterministic pair where the
    // oversized child is considered before the fitting child.
    for oversized_account in 1001..1100 {
        let oversized = MockProvenTxBuilder::with_account_index(oversized_account)
            .unauthenticated_notes_range(0..1)
            .private_notes_created_range(10..12)
            .build();
        let oversized = Arc::new(MockTransactionCandidateBuilder::new(oversized).build());

        for fitting_account in 1100..1200 {
            let fitting = MockProvenTxBuilder::with_account_index(fitting_account)
                .unauthenticated_notes_range(1..2)
                .build();
            let fitting = Arc::new(MockTransactionCandidateBuilder::new(fitting).build());

            if oversized.id() < fitting.id() {
                return (oversized, fitting);
            }
        }
    }

    panic!("failed to find deterministic transaction ids for budget-ordering test");
}

// OTEL TRACE TESTS
// ================================================================================================

#[tokio::test]
#[serial(open_telemetry_tracing)]
async fn add_transaction_traces_are_correct() {
    let (mut rx_export, _rx_shutdown) = miden_node_tracing::setup_test_tracing().unwrap();

    let (mut uut, _) = Mempool::for_tests();
    let txs = MockProvenTxBuilder::sequential();
    let tx_id = txs[0].id().to_string();
    uut.add_transaction(txs[0].clone()).unwrap();

    // The exporter is global, so skip spans leaked by tests running concurrently on other threads
    // by matching on this test's transaction ID.
    let span_data = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let span_data = rx_export.recv().await.unwrap();
            if span_data.name == "add_transaction"
                && span_data
                    .attributes
                    .iter()
                    .any(|kv| kv.key == "transaction.id".into() && kv.value.to_string() == tx_id)
            {
                break span_data;
            }
        }
    })
    .await
    .expect("span for the added transaction should be exported");

    assert!(span_data.attributes.iter().any(|kv| kv.key == "code.module.name".into()
        && kv.value == "miden_node_block_producer::mempool".into()));
    assert!(tx_id.starts_with("0x"));
}

// BATCH FAILED TESTS
// ================================================================================================

#[test]
fn children_of_failed_batches_are_ignored() {
    // Batches are proved concurrently. This makes it possible for a child job to complete after the
    // parent has been reverted (and therefore reverting the child job). Such a child job should be
    // ignored.
    let txs = MockProvenTxBuilder::sequential();

    let (mut uut, _) = Mempool::for_tests();
    uut.add_transaction(txs[0].clone()).unwrap();
    let parent_batch = uut.select_any_batch().unwrap();
    assert_eq!(
        parent_batch.transactions().iter().map(|tx| tx.id()).collect::<Vec<_>>(),
        vec![txs[0].id()]
    );

    uut.add_transaction(txs[1].clone()).unwrap();
    let child_batch_a = uut.select_any_batch().unwrap();
    assert_eq!(
        child_batch_a.transactions().iter().map(|tx| tx.id()).collect::<Vec<_>>(),
        vec![txs[1].id()]
    );

    uut.add_transaction(txs[2].clone()).unwrap();
    let next_batch = uut.select_any_batch().unwrap();
    assert_eq!(
        next_batch.transactions().iter().map(|tx| tx.id()).collect::<Vec<_>>(),
        vec![txs[2].id()]
    );

    // Child batch jobs are now dangling.
    uut.rollback_batch(parent_batch.id());
    let reference = uut.clone();

    // Success or failure of the child job should effectively do nothing.
    uut.rollback_batch(child_batch_a.id());
    assert_eq!(uut, reference);

    let proven_batch =
        Arc::new(mock_proven_batch_with_fee_collection([txs[2].raw_proven_transaction()]));
    uut.commit_batch(proven_batch);
    assert_eq!(uut, reference);
}

#[test]
fn failed_batch_transactions_are_requeued() {
    let txs = MockProvenTxBuilder::sequential();

    let (mut uut, mut reference) = Mempool::for_tests();
    uut.add_transaction(txs[0].clone()).unwrap();
    uut.select_any_batch().unwrap();

    uut.add_transaction(txs[1].clone()).unwrap();
    let failed_batch = uut.select_any_batch().unwrap();

    uut.add_transaction(txs[2].clone()).unwrap();
    uut.select_any_batch().unwrap();

    // Middle batch failed, so it and its child transaction should be re-entered into the queue.
    uut.rollback_batch(failed_batch.id());

    reference.add_transaction(txs[0].clone()).unwrap();
    reference.select_any_batch().unwrap();
    reference.add_transaction(txs[1].clone()).unwrap();
    reference.add_transaction(txs[2].clone()).unwrap();
    reference
        .transactions
        .increment_failure_count(failed_batch.transactions().iter().map(|tx| tx.id()));

    assert_eq!(uut, reference);
}

// BLOCK COMMITTED TESTS
// ================================================================================================

/// Expired transactions should be reverted once their expiration block is committed.
#[test]
fn block_commit_reverts_expired_txns() {
    let (mut uut, _) = Mempool::for_tests();
    uut.config.expiration_slack = 0;
    let mut reference = uut.clone();

    let tx_to_commit = MockProvenTxBuilder::with_account_index(0).build();
    let tx_to_commit = Arc::new(MockTransactionCandidateBuilder::new(tx_to_commit).build());

    // Force the tx into the next block by batching it.
    uut.add_transaction(tx_to_commit.clone()).unwrap();
    uut.select_any_batch().unwrap();
    uut.commit_batch(Arc::new(mock_proven_batch_with_fee_collection([
        tx_to_commit.raw_proven_transaction()
    ])));

    // Add a new transaction which will expire when the block is committed.
    let tx_to_revert = MockProvenTxBuilder::with_account_index(1)
        .expiration_block_num(uut.chain_tip().child())
        .build();
    let tx_to_revert = Arc::new(MockTransactionCandidateBuilder::new(tx_to_revert).build());
    uut.add_transaction(tx_to_revert).unwrap();

    // Create and commit the block which should revert the above tx.
    let block = uut.select_block();
    let arb_header = BlockHeader::mock(block.block_number, None, None, &[]);
    uut.commit_block(&arb_header);

    // A reverted transaction behaves as if it never existed.
    reference.add_transaction(tx_to_commit.clone()).unwrap();
    reference.select_any_batch().unwrap();
    reference.commit_batch(Arc::new(mock_proven_batch_with_fee_collection([
        tx_to_commit.raw_proven_transaction()
    ])));
    reference.select_block();
    reference.commit_block(&arb_header);

    assert_eq!(uut, reference);
}

#[test]
fn empty_block_commitment() {
    let (mut uut, _) = Mempool::for_tests();

    for _ in 0..3 {
        let block = uut.select_block();
        let arb_header = BlockHeader::mock(block.block_number, None, None, &[]);
        uut.commit_block(&arb_header);
    }
}

#[test]
fn rolled_back_transaction_can_be_rebatched_after_parent_history_is_pruned() {
    assert_rebatch_after_parent_history_is_pruned(false);
}

#[test]
fn stored_input_notes_remain_authenticated_after_admission_and_rollback() {
    use miden_node_proto::domain::sequencer::TransactionInputs;

    let (mut uut, _) = Mempool::for_tests();
    let transaction = Arc::new(
        MockProvenTxBuilder::with_account_index(1)
            .unauthenticated_notes_range(3..4)
            .build(),
    );
    let inputs = TransactionInputs {
        account_id: transaction.account_id(),
        account_commitment: Some(transaction.account_update().initial_state_commitment()),
        nullifiers: transaction.nullifiers().map(|nullifier| (nullifier, None)).collect(),
        found_unauthenticated_notes: transaction
            .unauthenticated_notes()
            .map(NoteHeader::id)
            .collect(),
        current_block_height: BlockNumber::GENESIS,
    };
    let candidate = TransactionCandidate::new_unchecked(transaction.clone(), inputs).unwrap();
    uut.add_transaction(Arc::new(candidate)).unwrap();

    let batch = uut.select_any_batch().unwrap();
    assert_eq!(batch.transactions()[0].proven_transaction(), transaction);
    assert_eq!(batch.unauthenticated_note_ids().count(), 0);
    uut.rollback_batch(batch.id());

    let retried = uut.select_any_batch().unwrap();
    assert_eq!(retried.transactions()[0].proven_transaction(), transaction);
    assert_eq!(retried.transactions()[0].unauthenticated_note_ids().count(), 0);
    assert_eq!(retried.unauthenticated_note_ids().count(), 0);
}

#[test]
fn rolled_back_block_can_be_rebatched_after_parent_history_is_pruned() {
    assert_rebatch_after_parent_history_is_pruned(true);
}

fn assert_rebatch_after_parent_history_is_pruned(rollback_block: bool) {
    let (mut uut, _) = Mempool::for_tests();
    uut.config.state_retention = NonZeroUsize::new(1).unwrap();
    uut.config.batch_budget.transactions = 1;
    let [parent, child, _] = MockProvenTxBuilder::sequential();
    let child = Arc::new(
        MockTransactionCandidateBuilder::new(child.raw_proven_transaction().clone())
            .with_store_state(parent.account_update().initial_state_commitment())
            .build(),
    );

    uut.add_transaction(parent.clone()).unwrap();
    uut.select_full_batch().unwrap();
    uut.add_transaction(child.clone()).unwrap();
    let child_batch = uut.select_full_batch().unwrap();
    uut.commit_batch(Arc::new(mock_proven_batch_with_fee_collection([
        parent.raw_proven_transaction()
    ])));

    // Retire the parent's committed history while the child is still awaiting its proof.
    for _ in 0..2 {
        let block = uut.select_block();
        uut.commit_block(&BlockHeader::mock(block.block_number, None, None, &[]));
    }

    if rollback_block {
        uut.commit_batch(Arc::new(mock_proven_batch_with_fee_collection([
            child.raw_proven_transaction()
        ])));
        let block = uut.select_block();
        assert_eq!(block.batches.len(), 1);
        uut.rollback_block(block.block_number);
    } else {
        uut.rollback_batch(child_batch.id());
    }
    let retried = uut.select_full_batch().unwrap();
    assert_eq!(retried.transactions()[0].id(), child.id());
}

#[test]
fn batch_baseline_does_not_override_tracked_account_state() {
    let (mut uut, _) = Mempool::for_tests();
    let [parent, _, _] = MockProvenTxBuilder::sequential();
    uut.add_transaction(parent.clone()).unwrap();
    uut.select_any_batch().unwrap();

    let update = parent.account_update();
    let conflicting = MockProvenTxBuilder::with_account(
        update.account_id(),
        update.initial_state_commitment(),
        Word::empty(),
    )
    .build();
    let conflicting = Arc::new(MockTransactionCandidateBuilder::new(conflicting).build());
    let (mut other, _) = Mempool::for_tests();
    other.add_transaction(conflicting).unwrap();
    let batch = other.select_any_batch().unwrap();

    assert_matches!(
        uut.batches.append(batch),
        Err(StateConflict::AccountCommitmentMismatch { .. })
    );
}

/// Regression test for a child transaction that consumes an unauthenticated note produced by a
/// parent transaction which has already been committed and later pruned from retained mempool
/// history.
///
/// The child remains in the transaction graph after the parent block is committed. Once retention
/// pruning removes the parent, the note is no longer represented by an inflight transaction, so the
/// child must stop reporting it as unauthenticated before it is selected into its own batch.
#[test]
fn pruned_committed_notes_are_authenticated_for_inflight_descendants() {
    let (mut uut, _) = Mempool::for_tests();
    uut.config.state_retention = NonZeroUsize::new(1).unwrap();

    let parent = MockProvenTxBuilder::with_account(
        mock_account_id(1),
        Word::empty(),
        Word::new([1u32.into(), 1u32.into(), 2u32.into(), 3u32.into()]),
    )
    .private_notes_created_range(3..4)
    .build();
    let parent = Arc::new(MockTransactionCandidateBuilder::new(parent).build());

    let child = MockProvenTxBuilder::with_account(
        mock_account_id(2),
        Word::empty(),
        Word::new([2u32.into(), 1u32.into(), 2u32.into(), 3u32.into()]),
    )
    .unauthenticated_notes_range(3..4)
    .build();
    let child = Arc::new(MockTransactionCandidateBuilder::new(child).build());

    uut.add_transaction(parent.clone()).unwrap();
    let parent_batch = uut.select_any_batch().unwrap();
    assert_eq!(
        parent_batch.transactions().iter().map(|tx| tx.id()).collect::<Vec<_>>(),
        vec![parent.id()]
    );

    uut.add_transaction(child.clone()).unwrap();
    uut.commit_batch(Arc::new(mock_proven_batch_with_fee_collection([
        parent.raw_proven_transaction()
    ])));

    let block = uut.select_block();
    let header = BlockHeader::mock(block.block_number, None, None, &[]);
    uut.commit_block(&header);

    let block = uut.select_block();
    let header = BlockHeader::mock(block.block_number, None, None, &[]);
    uut.commit_block(&header);

    let child_batch = uut.select_any_batch().unwrap();

    assert_eq!(child_batch.transactions().len(), 1);
    assert_eq!(child_batch.transactions()[0].id(), child.id());
    assert_eq!(child_batch.transactions()[0].unauthenticated_note_ids().count(), 0);
    assert_eq!(child_batch.unauthenticated_note_ids().count(), 0);
}

#[test]
#[should_panic]
fn block_commitment_is_rejected_if_no_block_is_in_flight() {
    let arb_header = BlockHeader::mock(0, None, None, &[]);
    Mempool::for_tests().0.commit_block(&arb_header);
}

#[test]
#[should_panic]
fn cannot_have_multiple_inflight_blocks() {
    let (mut uut, _) = Mempool::for_tests();

    uut.select_block();
    uut.select_block();
}

/// This ensures we've guarded against a batch being marked as proven and then rolled back.
///
/// This shouldn't be possible in a well behaving system, but if a bug leads to this outcome,
/// then yanking a previously proven batch could result in mempool corruption (since the batch
/// could be in a block).
#[test]
fn rollbacks_of_already_proven_batches_are_ignored() {
    let txs = MockProvenTxBuilder::sequential();

    let (mut uut, _) = Mempool::for_tests();
    uut.add_transaction(txs[0].clone()).unwrap();
    let batch = uut.select_any_batch().unwrap();

    let proof = Arc::new(mock_proven_batch_with_fee_collection([txs[0].raw_proven_transaction()]));
    uut.commit_batch(Arc::clone(&proof));
    let reference = uut.clone();

    uut.rollback_batch(batch.id());

    assert_eq!(uut, reference);
}

#[test]
fn proven_batch_id_resolves_to_selected_batch_id() {
    for append_fee_transaction in [false, true] {
        let (mut uut, _) = Mempool::for_tests();
        let mut user_tx = MockProvenTxBuilder::with_account_index(50);
        if append_fee_transaction {
            user_tx = user_tx.output_notes(vec![OutputNote::Public(
                PublicOutputNote::new(mock_fee_note(50)).unwrap(),
            )]);
        }
        let user_tx = user_tx.build();
        let user_tx = Arc::new(MockTransactionCandidateBuilder::new(user_tx).build());

        uut.add_transaction(user_tx.clone()).unwrap();
        let selected = uut.select_any_batch().unwrap();
        let synthetic_tx = MockProvenTxBuilder::with_account_index(51).build();
        let mut transactions = vec![user_tx.raw_proven_transaction()];
        if append_fee_transaction {
            transactions.push(&synthetic_tx);
        }
        let proof = Arc::new(ProvenBatch::mocked_from_transactions(transactions));
        assert_eq!(selected.id().as_batch_id() != proof.id(), append_fee_transaction);

        uut.commit_batch(Arc::clone(&proof));
        let block = uut.select_block();
        assert_eq!(block.batches.as_slice(), &[Arc::clone(&proof)]);

        uut.rollback_block(block.block_number);
        assert_eq!(uut.unbatched_transactions_count(), 1);

        // A late proof must not restore a reverted batch.
        uut.commit_batch(proof);
        assert_eq!(uut.select_block().batches, []);
        assert!(uut.select_any_batch().is_some());
    }
}

#[test]
fn late_fee_free_proof_does_not_match_a_shorter_selection() {
    let (mut uut, _) = Mempool::for_tests();
    let txs = MockProvenTxBuilder::sequential();
    uut.add_transaction(Arc::clone(&txs[0])).unwrap();
    uut.add_transaction(Arc::clone(&txs[1])).unwrap();
    let selected = uut.select_any_batch().unwrap();
    let proof = Arc::new(ProvenBatch::mocked_from_transactions([
        txs[0].raw_proven_transaction(),
        txs[1].raw_proven_transaction(),
    ]));
    uut.rollback_batch(selected.id());

    uut.config.batch_budget.transactions = 1;
    let shorter = uut.select_any_batch().unwrap();
    assert_eq!(
        shorter.transactions().iter().map(|tx| tx.id()).collect::<Vec<_>>(),
        vec![txs[0].id()]
    );
    uut.commit_batch(proof);
    assert_eq!(uut.select_block().batches, []);
}

// BLOCK FAILED TESTS
// ================================================================================================

#[test]
fn block_failure_increments_tx_failures() {
    let (mut uut, mut reference) = Mempool::for_tests();

    let reverted_txs = MockProvenTxBuilder::sequential();

    uut.add_transaction(reverted_txs[0].clone()).unwrap();
    uut.select_any_batch().unwrap();
    uut.commit_batch(Arc::new(mock_proven_batch_with_fee_collection([
        reverted_txs[0].raw_proven_transaction()
    ])));

    // Block 1 will contain just the first batch.
    let block = uut.select_block();

    // Create another dependent batch.
    uut.add_transaction(reverted_txs[1].clone()).unwrap();
    uut.select_any_batch();
    // Create another dependent transaction.
    uut.add_transaction(reverted_txs[2].clone()).unwrap();

    uut.rollback_block(block.block_number);

    // Reference should contain all transactions, no batches, with tx failure from just that block.
    reference.add_transaction(reverted_txs[0].clone()).unwrap();
    reference.add_transaction(reverted_txs[1].clone()).unwrap();
    reference.add_transaction(reverted_txs[2].clone()).unwrap();

    let failed_transactions = block
        .batches
        .iter()
        .flat_map(|batch| batch.transactions().as_slice())
        .map(TransactionHeader::id)
        .filter(|transaction| reference.transactions.contains(transaction))
        .collect::<Vec<_>>();
    reference.transactions.increment_failure_count(failed_transactions.into_iter());

    assert_eq!(uut, reference);
}

#[test]
fn transactions_exceeding_failure_limit_are_removed() {
    let (mut uut, _) = Mempool::for_tests();

    let failing_tx = MockProvenTxBuilder::with_account_index(0).build();
    let failing_tx = Arc::new(MockTransactionCandidateBuilder::new(failing_tx).build());
    let tx_id = failing_tx.id();

    uut.add_transaction(failing_tx).unwrap();

    for _ in 0..TransactionGraph::FAILURE_LIMIT - 1 {
        let reverted = uut.transactions.increment_failure_count(std::iter::once(tx_id));
        assert!(reverted.is_empty());
        assert_eq!(uut.unbatched_transactions_count(), 1);
    }

    let reverted = uut.transactions.increment_failure_count(std::iter::once(tx_id));
    assert!(reverted.contains(&tx_id));
    assert_eq!(reverted.direct().collect::<Vec<_>>(), vec![tx_id]);
    assert!(reverted.dependents().next().is_none());
    assert_eq!(uut.unbatched_transactions_count(), 0);
}

#[test]
fn failure_eviction_distinguishes_direct_and_dependent_transactions() {
    let (mut uut, _) = Mempool::for_tests();
    let [parent, child, _] = MockProvenTxBuilder::sequential();
    let parent_id = parent.id();
    let child_id = child.id();

    uut.add_transaction(parent).unwrap();
    uut.add_transaction(child).unwrap();

    let mut removal = TransactionRemoval::default();
    for _ in 0..TransactionGraph::FAILURE_LIMIT {
        removal = uut.transactions.increment_failure_count(std::iter::once(parent_id));
    }

    assert_eq!(removal.direct().collect::<Vec<_>>(), vec![parent_id]);
    assert_eq!(removal.dependents().collect::<Vec<_>>(), vec![child_id]);
}

#[test]
fn expiration_distinguishes_direct_and_dependent_transactions() {
    let (mut uut, _) = Mempool::for_tests();
    uut.config.expiration_slack = 0;
    let [parent_template, child_template, _] = MockProvenTxBuilder::sequential();
    let parent_update = parent_template.account_update();
    let child_update = child_template.account_update();
    let parent = Arc::new(
        MockTransactionCandidateBuilder::new(
            MockProvenTxBuilder::with_account(
                parent_update.account_id(),
                parent_update.initial_state_commitment(),
                parent_update.final_state_commitment(),
            )
            .expiration_block_num(BlockNumber::from(1))
            .build(),
        )
        .build(),
    );
    let child = Arc::new(
        MockTransactionCandidateBuilder::new(
            MockProvenTxBuilder::with_account(
                child_update.account_id(),
                child_update.initial_state_commitment(),
                child_update.final_state_commitment(),
            )
            .expiration_block_num(BlockNumber::from(10))
            .build(),
        )
        .build(),
    );
    let parent_id = parent.id();
    let child_id = child.id();

    uut.add_transaction(parent).unwrap();
    uut.add_transaction(child).unwrap();

    let removal = uut.transactions.revert_expired(BlockNumber::from(1));

    assert_eq!(removal.direct().collect::<Vec<_>>(), vec![parent_id]);
    assert_eq!(removal.dependents().collect::<Vec<_>>(), vec![child_id]);
}

/// We've decided that transactions from a rolled back batch should be requeued.
///
/// This test checks this at a basic level by ensuring that rolling back a batch is the same as
/// never selecting that batch i.e. that the set of unbatched transactions remains the same.
#[test]
fn transactions_from_reverted_batches_are_requeued() {
    let (mut uut, mut reference) = Mempool::for_tests();

    let tx_set_a = MockProvenTxBuilder::sequential();
    let tx_set_b = MockProvenTxBuilder::sequential();

    uut.add_transaction(tx_set_b[0].clone()).unwrap();
    uut.add_transaction(tx_set_a[0].clone()).unwrap();
    uut.select_any_batch().unwrap();

    uut.add_transaction(tx_set_b[1].clone()).unwrap();
    uut.add_transaction(tx_set_a[1].clone()).unwrap();
    let batch = uut.select_any_batch().unwrap();

    uut.add_transaction(tx_set_b[2].clone()).unwrap();
    uut.add_transaction(tx_set_a[2].clone()).unwrap();
    uut.rollback_batch(batch.id());

    reference.add_transaction(tx_set_b[0].clone()).unwrap();
    reference.add_transaction(tx_set_a[0].clone()).unwrap();
    reference.select_any_batch().unwrap();
    reference.add_transaction(tx_set_b[1].clone()).unwrap();
    reference.add_transaction(tx_set_a[1].clone()).unwrap();
    reference.add_transaction(tx_set_b[2].clone()).unwrap();
    reference.add_transaction(tx_set_a[2].clone()).unwrap();
    reference
        .transactions
        .increment_failure_count([tx_set_a[1].id(), tx_set_b[1].id()].into_iter());

    assert_eq!(uut, reference);
}

fn pass_through_tx() -> Arc<TransactionCandidate> {
    let commitment = Word::from([1_u32, 2, 3, 4]);
    let tx = MockProvenTxBuilder::with_account(mock_account_id(1), commitment, commitment)
        .nullifiers_range(1..2)
        .build();
    Arc::new(MockTransactionCandidateBuilder::new(tx).build())
}

#[test]
fn pass_through_retry_is_pending_only_until_commit() {
    let (mut mempool, _) = Mempool::for_tests();
    let tx = pass_through_tx();
    mempool.add_transaction(tx.clone()).unwrap();
    mempool.select_any_batch().unwrap();
    assert_matches!(
        mempool.add_transaction(tx.clone()),
        Err(MempoolSubmissionError::StateConflict(StateConflict::TransactionAlreadyPending))
    );

    mempool.commit_batch(Arc::new(mock_proven_batch_with_fee_collection([
        tx.raw_proven_transaction()
    ])));
    let block = mempool.select_block();
    mempool.commit_block(&BlockHeader::mock(block.block_number, None, None, &[]));
    assert_matches!(
        mempool.add_transaction(tx),
        Err(MempoolSubmissionError::StateConflict(StateConflict::NullifiersAlreadyExist(_)))
    );
}

/// This test checks that pass through transactions can successfully be added to an empty mempool,
/// and that they work as expected.
#[test]
fn pass_through_txs_on_an_empty_account() {
    let (mut uut, _) = Mempool::for_tests();

    let tx_final = MockProvenTxBuilder::with_account_index(0).build();
    let tx_final = Arc::new(MockTransactionCandidateBuilder::new(tx_final).build());

    let account_update = tx_final.account_update().clone();
    let tx_pass_through_base = MockProvenTxBuilder::with_account(
        account_update.account_id(),
        account_update.initial_state_commitment(),
        account_update.initial_state_commitment(),
    );

    // Note: transactions _must_ have an input note or update an account to be considered valid.
    // Since by definition pass through txs don't update an account, they must have a nullifier.
    let tx_pass_through_a = tx_pass_through_base.clone().nullifiers_range(0..2).build();
    let tx_pass_through_a =
        Arc::new(MockTransactionCandidateBuilder::new(tx_pass_through_a).build());

    let tx_pass_through_b = tx_pass_through_base.nullifiers_range(3..5).build();
    let tx_pass_through_b =
        Arc::new(MockTransactionCandidateBuilder::new(tx_pass_through_b).build());

    uut.add_transaction(tx_pass_through_a.clone()).unwrap();
    uut.add_transaction(tx_pass_through_b.clone()).unwrap();
    uut.add_transaction(tx_final.clone()).unwrap();

    let batch = uut.select_any_batch().unwrap();

    // Ensure the batch correctly aggregates the account update.
    let expected = std::iter::once((
        account_update.account_id(),
        account_update.initial_state_commitment(),
        account_update.final_state_commitment(),
    ));
    itertools::assert_equal(batch.account_updates(), expected);

    // Ensure the batch contains a,b and final. Final should also be the last tx since its order is
    // required.
    assert!(batch.transactions().iter().any(|tx| tx.id() == tx_pass_through_a.id()));
    assert!(batch.transactions().iter().any(|tx| tx.id() == tx_pass_through_b.id()));
    assert_eq!(batch.transactions().last().unwrap().id(), tx_final.id());
}

/// Tests that pass through transactions retain parent-child relations based on notes, even though
/// they act as "siblings" for account purposes.
#[test]
fn pass_through_txs_with_note_dependencies() {
    let (mut uut, mut reference) = Mempool::for_tests();

    // Used to get a valid account ID.
    let tx_final = MockProvenTxBuilder::with_account_index(0).build();
    let account_update = tx_final.account_update();

    let tx_pass_through_base = MockProvenTxBuilder::with_account(
        account_update.account_id(),
        account_update.initial_state_commitment(),
        account_update.initial_state_commitment(),
    );

    // Note: transactions _must_ have an input note or update an account to be considered valid.
    // Since by definition pass through txs don't update an account, they must have a nullifier.
    let tx_pass_through_a = tx_pass_through_base
        .clone()
        .nullifiers_range(0..2)
        .private_notes_created_range(3..4)
        .build();
    let tx_pass_through_a =
        Arc::new(MockTransactionCandidateBuilder::new(tx_pass_through_a).build());

    // This includes a note (3) created by (a).
    let tx_pass_through_b = tx_pass_through_base.unauthenticated_notes_range(3..4).build();
    let tx_pass_through_b =
        Arc::new(MockTransactionCandidateBuilder::new(tx_pass_through_b).build());

    // Select batches such that (a) and (b) go into separate batches.
    //
    // We then rollback batch (a) and check that batch (b) is also reverted which tests that the
    // relationship was correctly inferred by the mempool.
    uut.add_transaction(tx_pass_through_a.clone()).unwrap();
    let batch_a = uut.select_any_batch().unwrap();
    assert_eq!(
        batch_a.transactions().iter().map(|tx| tx.id()).collect::<Vec<_>>(),
        vec![tx_pass_through_a.id()]
    );

    uut.add_transaction(tx_pass_through_b.clone()).unwrap();
    let batch_b = uut.select_any_batch().unwrap();
    assert_eq!(
        batch_b.transactions().iter().map(|tx| tx.id()).collect::<Vec<_>>(),
        vec![tx_pass_through_b.id()]
    );

    // Rollback (a) and check that (b) also reverted by comparing to the reference.
    uut.rollback_batch(batch_a.id());
    reference.add_transaction(tx_pass_through_a).unwrap();
    reference.add_transaction(tx_pass_through_b).unwrap();
    reference
        .transactions
        .increment_failure_count(batch_a.transactions().iter().map(|tx| tx.id()));

    assert_eq!(uut, reference);
}

/// Tests that a batch containing transactions with intra-batch unauthenticated note dependencies
/// can be appended to the batch graph.
#[test]
fn intra_batch_unauthenticated_note() {
    let (mut uut, _) = Mempool::for_tests();

    let tx_final = MockProvenTxBuilder::with_account_index(0).build();
    let account_update = tx_final.account_update();

    let tx_pass_through = MockProvenTxBuilder::with_account(
        account_update.account_id(),
        account_update.initial_state_commitment(),
        account_update.initial_state_commitment(),
    );

    // Transaction A creates note.
    let tx_a = tx_pass_through
        .clone()
        .nullifiers_range(0..2)
        .private_notes_created_range(3..4)
        .build();
    let tx_a = Arc::new(MockTransactionCandidateBuilder::new(tx_a).build());

    // Transaction B consumes the note (unauthenticated).
    let tx_b = tx_pass_through.unauthenticated_notes_range(3..4).build();
    let tx_b = Arc::new(MockTransactionCandidateBuilder::new(tx_b).build());

    // Add both transactions before selecting a batch so they end up in the same batch.
    uut.add_transaction(tx_a.clone()).unwrap();
    uut.add_transaction(tx_b.clone()).unwrap();

    let batch = uut.select_any_batch().unwrap();

    assert!(batch.transactions().iter().any(|tx| tx.id() == tx_a.id()));
    assert!(batch.transactions().iter().any(|tx| tx.id() == tx_b.id()));
}
