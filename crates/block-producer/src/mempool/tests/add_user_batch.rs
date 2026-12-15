use std::num::NonZeroUsize;
use std::sync::Arc;

use assert_matches::assert_matches;
use miden_node_proto::domain::sequencer::TransactionCandidate;
use miden_protocol::batch::{BatchId, ProvenBatch};
use miden_protocol::block::BlockNumber;
use miden_protocol::transaction::{OutputNote, PublicOutputNote, TransactionHeader};
use pretty_assertions::assert_eq;

use crate::domain::batch::BatchParameters;
use crate::errors::{MempoolSubmissionError, StateConflict};
use crate::mempool::Mempool;
use crate::test_utils::batch::TransactionBatchConstructor;
use crate::test_utils::note::mock_fee_note;
use crate::test_utils::{MockProvenTxBuilder, MockTransactionCandidateBuilder};

#[test]
fn user_batch_bypasses_batch_proving() {
    let (mut uut, _) = Mempool::for_tests();

    let conventional_a = build_tx(MockProvenTxBuilder::with_account_index(200));
    let conventional_b = build_tx(MockProvenTxBuilder::with_account_index(201));

    uut.add_transaction(conventional_a.clone()).unwrap();
    uut.add_transaction(conventional_b.clone()).unwrap();

    let user_batch_txs = MockProvenTxBuilder::sequential();
    let user_batch_id =
        BatchId::from_transactions(user_batch_txs.iter().map(|tx| tx.raw_proven_transaction()));
    let user_proof = Arc::new(ProvenBatch::mocked_from_transactions(
        user_batch_txs.iter().map(|tx| tx.raw_proven_transaction()),
    ));
    let user_parameters = BatchParameters { reference_block: 42.into() };
    uut.add_user_batch(&user_batch_txs, user_parameters, Arc::clone(&user_proof))
        .unwrap();

    let conventional = uut.select_any_batch().unwrap();
    assert_eq!(conventional.transactions().len(), 2);
    assert!(conventional.transactions().iter().any(|tx| tx.id() == conventional_a.id()));
    assert!(conventional.transactions().iter().any(|tx| tx.id() == conventional_b.id()));
    assert_eq!(
        conventional.parameters(),
        BatchParameters { reference_block: BlockNumber::GENESIS }
    );

    assert_eq!(user_proof.id(), user_batch_id);
    let block = uut.select_block();
    assert_eq!(block.batches, vec![user_proof]);
}

#[test]
fn user_batch_respects_batch_budget() {
    let (mut uut, _) = Mempool::for_tests();
    uut.config.max_txs_per_batch = 1;

    let user_batch_txs = MockProvenTxBuilder::sequential();
    let result = add_user_batch(&mut uut, &user_batch_txs[..2], BatchParameters::for_tests());

    assert_matches!(result, Err(MempoolSubmissionError::CapacityExceeded));
}

#[test]
fn user_batch_does_not_reserve_a_builder_transaction_slot() {
    let (mut uut, _) = Mempool::for_tests();
    uut.config.batch_budget.transactions = 1;
    uut.config.max_txs_per_batch = 2;

    let user_batch_txs = MockProvenTxBuilder::sequential();
    add_user_batch(&mut uut, &user_batch_txs[..2], BatchParameters::for_tests()).unwrap();

    assert!(uut.select_any_batch().is_none());
    assert_eq!(uut.select_block().batches[0].transactions().as_slice().len(), 2);
}

#[test]
fn user_batch_rejects_a_mismatched_proof() {
    let (mut uut, reference) = Mempool::for_tests();
    let [batch_tx, proof_tx] = [
        build_tx(MockProvenTxBuilder::with_account_index(40)),
        build_tx(MockProvenTxBuilder::with_account_index(41)),
    ];
    let proof = ProvenBatch::mocked_from_transactions([proof_tx.raw_proven_transaction()]);

    let result = uut.add_user_batch(&[batch_tx], BatchParameters::for_tests(), Arc::new(proof));

    assert_matches!(result, Err(MempoolSubmissionError::BatchIdMismatch { .. }));
    assert_eq!(uut, reference);
}

#[test]
fn user_batch_capacity_counts_batched_uncommitted_transactions() {
    let (mut uut, _) = Mempool::for_tests();
    uut.config.tx_capacity = NonZeroUsize::new(1).unwrap();
    let conventional = build_tx(MockProvenTxBuilder::with_account_index(300));
    let user_batch = [build_tx(MockProvenTxBuilder::with_account_index(301))];

    uut.add_transaction(conventional).unwrap();
    uut.select_any_batch().unwrap();

    assert_matches!(
        add_user_batch(&mut uut, &user_batch, BatchParameters::for_tests()),
        Err(MempoolSubmissionError::CapacityExceeded)
    );
}

#[test]
fn user_batch_is_not_selected_for_proving() {
    let (mut uut, _) = Mempool::for_tests();

    let user_batch_txs = MockProvenTxBuilder::sequential();
    add_user_batch(&mut uut, &user_batch_txs[..1], BatchParameters::for_tests()).unwrap();

    assert!(uut.select_any_batch().is_none());
    assert!(uut.select_full_batch().is_none());
    assert_eq!(uut.select_block().batches.len(), 1);
}

#[test]
fn duplicate_pass_through_within_a_batch_is_not_pending() {
    let (mut mempool, _) = Mempool::for_tests();
    let tx = super::pass_through_tx();
    assert_matches!(
        add_user_batch(&mut mempool, &[tx.clone(), tx.clone()], BatchParameters::for_tests()),
        Err(MempoolSubmissionError::StateConflict(StateConflict::NullifiersAlreadyExist(_)))
    );
    mempool.add_transaction(tx).unwrap();
}

#[test]
fn user_batch_reports_a_pending_pass_through_and_rolls_back_earlier_transactions() {
    let (mut mempool, _) = Mempool::for_tests();
    let pending = super::pass_through_tx();
    mempool.add_transaction(pending.clone()).unwrap();
    let first = tx_with_nullifiers(10, 5..6);
    assert_matches!(
        add_user_batch(&mut mempool, &[first.clone(), pending], BatchParameters::for_tests()),
        Err(MempoolSubmissionError::StateConflict(StateConflict::TransactionAlreadyPending))
    );
    mempool.add_transaction(first).unwrap();
}

#[test]
fn user_batch_with_internal_state_conflicts_are_rejected() {
    let (mut uut, reference) = Mempool::for_tests();

    let conflicting_a = tx_with_nullifiers(10, 0..1);
    let conflicting_b = tx_with_nullifiers(11, 0..1);

    let result = add_user_batch(
        &mut uut,
        &[conflicting_a.clone(), conflicting_b.clone()],
        BatchParameters::for_tests(),
    );

    assert_matches!(
        result,
        Err(MempoolSubmissionError::StateConflict(StateConflict::NullifiersAlreadyExist(..)))
    );

    assert_eq!(uut, reference);
}

#[test]
fn user_batch_which_consumes_fee_note_is_accepted() {
    let (mut uut, _) = Mempool::for_tests();
    let fee_note = mock_fee_note(30);
    let producer =
        build_tx(MockProvenTxBuilder::with_account_index(30).output_notes(vec![
            OutputNote::Public(PublicOutputNote::new(fee_note.clone()).unwrap()),
        ]));
    let consumer =
        build_tx(MockProvenTxBuilder::with_account_index(31).unauthenticated_notes(vec![fee_note]));

    add_user_batch(&mut uut, &[producer.clone(), consumer.clone()], BatchParameters::for_tests())
        .unwrap();

    let proof = &uut.select_block().batches[0];
    assert_eq!(
        proof
            .transactions()
            .as_slice()
            .iter()
            .map(TransactionHeader::id)
            .collect::<Vec<_>>(),
        vec![producer.id(), consumer.id()],
    );
}

#[test]
fn user_batch_which_consumes_external_inflight_fee_note_is_rejected() {
    let (mut uut, _) = Mempool::for_tests();
    let fee_note = mock_fee_note(32);
    let producer =
        build_tx(MockProvenTxBuilder::with_account_index(32).output_notes(vec![
            OutputNote::Public(PublicOutputNote::new(fee_note.clone()).unwrap()),
        ]));
    let consumer =
        build_tx(MockProvenTxBuilder::with_account_index(33).unauthenticated_notes(vec![fee_note]));
    uut.add_transaction(producer).unwrap();

    let result = add_user_batch(&mut uut, &[consumer], BatchParameters::for_tests());

    assert_matches!(result, Err(MempoolSubmissionError::ConsumesInflightFeeNotes { .. }));
}

#[test]
fn user_batch_conflicts_with_existing_state_are_rejected() {
    let (mut uut, mut reference) = Mempool::for_tests();

    let existing = tx_with_nullifiers(20, 5..6);
    uut.add_transaction(existing.clone()).unwrap();
    reference.add_transaction(existing.clone()).unwrap();

    let conflicting = tx_with_nullifiers(21, 5..6);
    let companion = tx_with_nullifiers(22, 6..7);

    let result = add_user_batch(
        &mut uut,
        &[conflicting.clone(), companion.clone()],
        BatchParameters::for_tests(),
    );

    assert_matches!(
        result,
        Err(MempoolSubmissionError::StateConflict(StateConflict::NullifiersAlreadyExist(..)))
    );

    assert_eq!(uut, reference);
}

fn build_tx(builder: MockProvenTxBuilder) -> Arc<TransactionCandidate> {
    Arc::new(MockTransactionCandidateBuilder::new(builder.build()).build())
}

fn add_user_batch(
    mempool: &mut Mempool,
    txs: &[Arc<TransactionCandidate>],
    parameters: BatchParameters,
) -> Result<BlockNumber, MempoolSubmissionError> {
    let proof =
        ProvenBatch::mocked_from_transactions(txs.iter().map(|tx| tx.raw_proven_transaction()));
    mempool.add_user_batch(txs, parameters, Arc::new(proof))
}

fn tx_with_nullifiers(
    account_index: u32,
    range: std::ops::Range<u64>,
) -> Arc<TransactionCandidate> {
    build_tx(MockProvenTxBuilder::with_account_index(account_index).nullifiers_range(range))
}
