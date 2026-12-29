//! Stateless verification of intra-batch note aggregation.
//!
//! `ProvenBatch::new` checks batch-level note uniqueness but does not verify that `batch.input_notes()`
//! and `batch.output_notes()` match the transactions in `batch.transactions()`. While the batch
//! kernel is a skeleton, this module replays note aggregation and erasure from the transaction
//! headers during `SignBlock::decode` before `signing_lock` is acquired.

use std::collections::{BTreeMap, BTreeSet};

use miden_protocol::batch::{BatchId, ProvenBatch};
use miden_protocol::block::BlockNumber;
use miden_protocol::note::{NoteHeader, NoteId, Nullifier};
use miden_protocol::transaction::{InputNoteCommitment, OutputNote};

/// An input note that was unauthenticated in a transaction header and promoted to authenticated
/// when the batch was built.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct PromotedInputNote {
    pub note_id: NoteId,
    pub batch_ref_block_num: BlockNumber,
}

#[derive(thiserror::Error, Debug)]
pub(super) enum BatchNoteAggregationError {
    #[error("batch {batch_id} contains duplicate output note {note_id} across transactions")]
    DuplicateTransactionOutputNote { batch_id: BatchId, note_id: NoteId },
    #[error(
        "batch {batch_id} contains duplicate input note nullifier {nullifier} across transactions"
    )]
    DuplicateTransactionInputNote { batch_id: BatchId, nullifier: Nullifier },
    #[error("batch {batch_id} consumes unauthenticated note {note_id} before it is created")]
    NoteConsumedBeforeCreated { batch_id: BatchId, note_id: NoteId },
    #[error("batch {batch_id} output notes do not match aggregated transaction output notes")]
    OutputNotesMismatch { batch_id: BatchId },
    #[error("batch {batch_id} input notes do not match aggregated transaction input notes")]
    InputNotesMismatch { batch_id: BatchId },
}

/// Verifies that every batch's `input_notes` and `output_notes` match the aggregation and erasure
/// of its `TransactionHeader`s, returning any unauthenticated transaction input notes that were
/// promoted to authenticated in the batch.
pub(super) fn validate_batch_note_aggregation(
    batches: &[ProvenBatch],
) -> Result<Vec<PromotedInputNote>, BatchNoteAggregationError> {
    let mut promoted = Vec::new();
    for batch in batches {
        validate_single_batch(batch, &mut promoted)?;
    }
    Ok(promoted)
}

fn validate_single_batch(
    batch: &ProvenBatch,
    promoted: &mut Vec<PromotedInputNote>,
) -> Result<(), BatchNoteAggregationError> {
    let batch_id = batch.id();
    let mut expected_inputs = BTreeMap::<Nullifier, &InputNoteCommitment>::new();
    let mut expected_outputs = BTreeMap::<NoteId, NoteHeader>::new();
    let mut seen_outputs = BTreeSet::<NoteId>::new();
    let mut seen_nullifiers = BTreeSet::<Nullifier>::new();

    for tx in batch.transactions().as_slice() {
        let mut created_in_this_tx = BTreeSet::<NoteId>::new();
        for note_header in tx.output_notes() {
            let note_id = note_header.id();
            if !seen_outputs.insert(note_id) {
                return Err(BatchNoteAggregationError::DuplicateTransactionOutputNote {
                    batch_id,
                    note_id,
                });
            }
            expected_outputs.insert(note_id, *note_header);
            created_in_this_tx.insert(note_id);
        }

        for input_note in tx.input_notes() {
            let nullifier = input_note.nullifier();
            if !seen_nullifiers.insert(nullifier) {
                return Err(BatchNoteAggregationError::DuplicateTransactionInputNote {
                    batch_id,
                    nullifier,
                });
            }

            if let Some(header) = input_note.header() {
                let note_id = header.id();
                if created_in_this_tx.contains(&note_id) {
                    return Err(BatchNoteAggregationError::NoteConsumedBeforeCreated {
                        batch_id,
                        note_id,
                    });
                }
                if expected_outputs.remove(&note_id).is_some() {
                    // Erased intra-batch: created by an earlier transaction in the same batch.
                    continue;
                }
            }

            expected_inputs.insert(nullifier, input_note);
        }
    }

    // Reject circular dependencies: an unauthenticated input note consumed before a later
    // transaction in the same batch created it.
    for input_note in expected_inputs.values() {
        if let Some(header) = input_note.header() {
            let note_id = header.id();
            if expected_outputs.contains_key(&note_id) {
                return Err(BatchNoteAggregationError::NoteConsumedBeforeCreated {
                    batch_id,
                    note_id,
                });
            }
        }
    }

    // ProposedBatch orders surviving outputs by note ID and inputs by nullifier.
    let output_headers = batch.output_notes().iter().map(OutputNote::header);
    if !output_headers.eq(expected_outputs.values()) {
        return Err(BatchNoteAggregationError::OutputNotesMismatch { batch_id });
    }

    if usize::from(batch.input_notes().num_notes()) != expected_inputs.len() {
        return Err(BatchNoteAggregationError::InputNotesMismatch { batch_id });
    }
    for (batch_note, (nullifier, expected)) in batch.input_notes().iter().zip(expected_inputs) {
        if batch_note.nullifier() != nullifier {
            return Err(BatchNoteAggregationError::InputNotesMismatch { batch_id });
        }
        match (expected.header(), batch_note.header()) {
            (None, None) => {},
            (Some(expected_header), Some(actual_header)) if expected_header == actual_header => {},
            (Some(expected_header), None) => {
                promoted.push(PromotedInputNote {
                    note_id: expected_header.id(),
                    batch_ref_block_num: batch.reference_block_num(),
                });
            },
            _ => {
                return Err(BatchNoteAggregationError::InputNotesMismatch { batch_id });
            },
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use miden_protocol::Word;
    use miden_protocol::account::{AccountId, AccountUpdateDetails};
    use miden_protocol::batch::{BatchAccountUpdate, BatchCodePatch, ProvenBatch};
    use miden_protocol::block::BlockNumber;
    use miden_protocol::note::{Note, NoteHeader};
    use miden_protocol::testing::account_id::ACCOUNT_ID_PRIVATE_SENDER;
    use miden_protocol::testing::dummy_execution_proof;
    use miden_protocol::transaction::{
        InputNoteCommitment,
        InputNotes,
        OrderedTransactionHeaders,
        RawOutputNote,
        TransactionCodePatch,
        TransactionHeader,
        TransactionLogsCollection,
    };

    use super::*;

    fn account_id() -> AccountId {
        AccountId::try_from(ACCOUNT_ID_PRIVATE_SENDER).unwrap()
    }

    fn test_note(seed: u32) -> Note {
        Note::mock_noop(Word::from([seed, 0, 0, 0]))
    }

    fn tx_header(
        initial: u32,
        final_state: u32,
        input_notes: Vec<InputNoteCommitment>,
        output_notes: Vec<NoteHeader>,
    ) -> TransactionHeader {
        TransactionHeader::new(
            account_id(),
            Word::from([initial, 0, 0, 0]),
            Word::from([final_state, 0, 0, 0]),
            InputNotes::new(input_notes).unwrap(),
            output_notes,
            Word::empty(),
            TransactionCodePatch::default().commitment(),
        )
        .unwrap()
    }

    fn build_batch(
        transactions: Vec<TransactionHeader>,
        batch_inputs: Vec<InputNoteCommitment>,
        batch_outputs: Vec<OutputNote>,
        ref_block_num: u32,
    ) -> ProvenBatch {
        let initial = transactions.first().unwrap().initial_state_commitment();
        let final_state = transactions.last().unwrap().final_state_commitment();
        let update = BatchAccountUpdate::new(
            account_id(),
            initial,
            final_state,
            AccountUpdateDetails::Private,
        )
        .unwrap();
        let transaction_logs = TransactionLogsCollection::new(
            vec![miden_protocol::transaction::TransactionLogs::default(); transactions.len()],
        )
        .unwrap();
        ProvenBatch::new(
            Word::from([99_u32, 0, 0, 0]),
            BlockNumber::from(ref_block_num),
            vec![update],
            InputNotes::new(batch_inputs).unwrap(),
            batch_outputs,
            BlockNumber::from(ref_block_num + 10),
            OrderedTransactionHeaders::new_unchecked(transactions),
            transaction_logs,
            BatchCodePatch::default(),
            dummy_execution_proof(),
        )
        .unwrap()
    }

    #[test]
    fn accepts_valid_intra_batch_erasure_and_aggregation() {
        let erased = test_note(1);
        let surviving_output = test_note(2);
        let auth_input = InputNoteCommitment::from_parts_unchecked(test_note(3).nullifier(), None);

        let tx1 = tx_header(
            1,
            2,
            vec![auth_input.clone()],
            vec![*erased.header(), *surviving_output.header()],
        );
        let tx2 = tx_header(
            2,
            3,
            vec![InputNoteCommitment::from_parts_unchecked(
                erased.nullifier(),
                Some(*erased.header()),
            )],
            vec![],
        );

        let batch = build_batch(
            vec![tx1, tx2],
            vec![auth_input],
            vec![RawOutputNote::Full(surviving_output).into_output_note().unwrap()],
            5,
        );
        let promoted = validate_batch_note_aggregation(&[batch]).unwrap();
        assert_eq!(promoted, Vec::new());
    }

    #[test]
    fn batch_inputs_follow_nullifier_order_after_promotion() {
        let mut notes = [test_note(11), test_note(12)];
        notes.sort_by_key(Note::nullifier);
        let [first, second] = notes;
        let unauthenticated =
            InputNoteCommitment::from_parts_unchecked(second.nullifier(), Some(*second.header()));
        let promoted = InputNoteCommitment::from_parts_unchecked(second.nullifier(), None);
        let authenticated = InputNoteCommitment::from_parts_unchecked(first.nullifier(), None);
        let tx = tx_header(1, 2, vec![unauthenticated, authenticated.clone()], vec![]);

        let ordered =
            build_batch(vec![tx.clone()], vec![authenticated.clone(), promoted.clone()], vec![], 5);
        assert_eq!(
            validate_batch_note_aggregation(&[ordered]).unwrap(),
            [PromotedInputNote {
                note_id: second.id(),
                batch_ref_block_num: BlockNumber::from(5)
            }]
        );

        let reversed = build_batch(vec![tx], vec![promoted, authenticated], vec![], 5);
        let err = validate_batch_note_aggregation(&[reversed]).unwrap_err();
        assert!(matches!(err, BatchNoteAggregationError::InputNotesMismatch { .. }));
    }

    #[test]
    fn batch_outputs_follow_note_id_order_across_transactions() {
        let mut notes = [test_note(13), test_note(14)];
        notes.sort_by_key(Note::id);
        let [first, second] =
            notes.map(|note| RawOutputNote::Full(note).into_output_note().unwrap());
        let transactions = vec![
            tx_header(1, 2, vec![], vec![*second.header()]),
            tx_header(2, 3, vec![], vec![*first.header()]),
        ];

        let ordered =
            build_batch(transactions.clone(), vec![], vec![first.clone(), second.clone()], 5);
        validate_batch_note_aggregation(&[ordered]).unwrap();

        let reversed = build_batch(transactions, vec![], vec![second, first], 5);
        let err = validate_batch_note_aggregation(&[reversed]).unwrap_err();
        assert!(matches!(err, BatchNoteAggregationError::OutputNotesMismatch { .. }));
    }

    #[test]
    fn rejects_dropped_input_note() {
        let auth_input = InputNoteCommitment::from_parts_unchecked(test_note(1).nullifier(), None);
        let tx = tx_header(1, 2, vec![auth_input], vec![]);
        let batch = build_batch(vec![tx], vec![], vec![], 5);

        let err = validate_batch_note_aggregation(&[batch]).unwrap_err();
        assert!(matches!(err, BatchNoteAggregationError::InputNotesMismatch { .. }));
    }

    #[test]
    fn rejects_forged_output_note() {
        let forged = test_note(7);
        let tx = tx_header(1, 2, vec![], vec![]);
        let batch = build_batch(
            vec![tx],
            vec![],
            vec![RawOutputNote::Full(forged).into_output_note().unwrap()],
            5,
        );

        let err = validate_batch_note_aggregation(&[batch]).unwrap_err();
        assert!(matches!(err, BatchNoteAggregationError::OutputNotesMismatch { .. }));
    }

    #[test]
    fn rejects_unauthenticated_note_consumed_before_created() {
        let note = test_note(4);
        let tx1 = tx_header(
            1,
            2,
            vec![InputNoteCommitment::from_parts_unchecked(
                note.nullifier(),
                Some(*note.header()),
            )],
            vec![],
        );
        let tx2 = tx_header(2, 3, vec![], vec![*note.header()]);
        let batch = build_batch(vec![tx1, tx2], vec![], vec![], 5);

        let err = validate_batch_note_aggregation(&[batch]).unwrap_err();
        assert!(matches!(err, BatchNoteAggregationError::NoteConsumedBeforeCreated { .. }));
    }

    #[test]
    fn collects_promoted_unauthenticated_input_note() {
        let note = test_note(8);
        let tx = tx_header(
            1,
            2,
            vec![InputNoteCommitment::from_parts_unchecked(
                note.nullifier(),
                Some(*note.header()),
            )],
            vec![],
        );
        let promoted_input = InputNoteCommitment::from_parts_unchecked(note.nullifier(), None);
        let batch = build_batch(vec![tx], vec![promoted_input], vec![], 12);

        let promoted = validate_batch_note_aggregation(&[batch]).unwrap();
        assert_eq!(
            promoted,
            vec![PromotedInputNote {
                note_id: note.id(),
                batch_ref_block_num: BlockNumber::from(12),
            }]
        );
    }

    #[test]
    fn rejects_authenticated_note_downgraded_to_unauthenticated() {
        let note = test_note(9);
        let tx = tx_header(
            1,
            2,
            vec![InputNoteCommitment::from_parts_unchecked(note.nullifier(), None)],
            vec![],
        );
        let downgraded =
            InputNoteCommitment::from_parts_unchecked(note.nullifier(), Some(*note.header()));
        let batch = build_batch(vec![tx], vec![downgraded], vec![], 5);

        let err = validate_batch_note_aggregation(&[batch]).unwrap_err();
        assert!(matches!(err, BatchNoteAggregationError::InputNotesMismatch { .. }));
    }

    #[test]
    fn rejects_create_consume_recreate_of_same_note_id() {
        let note = test_note(10);
        let expected_note_id = note.id();
        let tx1 = tx_header(1, 2, vec![], vec![*note.header()]);
        let tx2 = tx_header(
            2,
            3,
            vec![InputNoteCommitment::from_parts_unchecked(
                note.nullifier(),
                Some(*note.header()),
            )],
            vec![],
        );
        let tx3 = tx_header(3, 4, vec![], vec![*note.header()]);
        let batch = build_batch(
            vec![tx1, tx2, tx3],
            vec![],
            vec![RawOutputNote::Full(note).into_output_note().unwrap()],
            5,
        );

        let expected_batch_id = batch.id();
        let err = validate_batch_note_aggregation(&[batch]).unwrap_err();
        assert!(
            matches!(
                err,
                BatchNoteAggregationError::DuplicateTransactionOutputNote { batch_id, note_id }
                    if batch_id == expected_batch_id && note_id == expected_note_id
            ),
            "expected DuplicateTransactionOutputNote for ({expected_batch_id}, {expected_note_id}), got {err:?}",
        );
    }
}
