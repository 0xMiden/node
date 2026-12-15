use miden_protocol::Word;
use miden_protocol::account::AccountId;
use miden_protocol::block::code_tree::CodePatch;
use miden_protocol::block::{BlockBody, BlockNumber, OutputNoteBatch};
use miden_protocol::note::Note;
use miden_protocol::testing::account_id::{
    ACCOUNT_ID_PRIVATE_SENDER,
    ACCOUNT_ID_REGULAR_PRIVATE_ACCOUNT_UPDATABLE_CODE,
};
use miden_protocol::transaction::{
    InputNotes,
    OrderedTransactionHeaders,
    RawOutputNote,
    TransactionHeader,
    TransactionId,
};
use rstest::rstest;

use super::super::ValidatorError;
use super::super::batch_notes::PromotedInputNote;
use super::*;
use crate::db::ValidatedTransactionMetadata;

fn tx_header_for(account_id: AccountId, seed: u32) -> TransactionHeader {
    TransactionHeader::new(
        account_id,
        Word::from([seed, 1, 0, 0]),
        Word::from([seed, 2, 0, 0]),
        InputNotes::default(),
        vec![],
        Word::empty(),
        CodePatch::default().commitment(),
    )
    .unwrap()
}

fn body_with_tx(header: TransactionHeader) -> BlockBody {
    BlockBody::new_unchecked(
        vec![],
        vec![OutputNoteBatch::new()],
        vec![],
        vec![OrderedTransactionHeaders::new_unchecked(vec![header])],
        PublicTransactionLogs::default(),
    )
}

fn private_record_for(tv: &TestValidator, tx_id: TransactionId) -> crate::StoredPrivateRecord {
    let record_id = crate::PrivateRecordId::new(tx_id, &tv.server.signer.public_key());
    let context = crate::PrivateRecordContext::new(
        tv.server.private_record_chain_id,
        tv.server.private_record_sealer.key_epoch(),
        tx_id,
    );
    tv.server
        .private_record_sealer
        .seal(&mut rand_core_06::OsRng, record_id, context, b"effects")
        .unwrap()
}

#[rstest]
#[case::hot_index(true)]
#[case::cold_sqlite_fallback(false)]
#[tokio::test]
async fn validate_block_enforces_transaction_expiration(#[case] populate_memory_index: bool) {
    let mut tv = TestValidator::new().await;
    let genesis = tv.chain_tip.clone();
    tv.apply_empty_block().await; // height 1

    let account_id = AccountId::try_from(ACCOUNT_ID_PRIVATE_SENDER).unwrap();
    let tx = tx_header_for(account_id, 10);
    let metadata = ValidatedTransactionMetadata {
        account_id,
        ref_block_num: genesis.block_num(),
        ref_block_commitment: genesis.commitment(),
        expiration_block_num: BlockNumber::from(1),
    };
    let record = private_record_for(&tv, tx.id());
    tv.server.db.insert_validated_transaction(record, metadata).await.unwrap();
    if populate_memory_index {
        tv.server.index.insert_tx_metadata(tx.id(), metadata);
    }

    let (proposed_header, _) = tv.propose_empty_block().into_header_and_body().unwrap();
    assert_eq!(proposed_header.block_num(), BlockNumber::from(2));
    let chain = tv.server.index.chain_state();

    let err = tv
        .server
        .validate_block(&proposed_header, &body_with_tx(tx), &[], &chain)
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            ValidatorError::ExpiredTransaction {
                expiration_block_num,
                proposed_block_num,
                ..
            } if expiration_block_num == BlockNumber::from(1)
                && proposed_block_num == BlockNumber::from(2)
        ),
        "expected ExpiredTransaction, got {err:?}",
    );
}

#[tokio::test]
async fn validate_block_rejects_transaction_referencing_replaced_pending_block() {
    let mut tv = TestValidator::new().await;
    let genesis_header = tv.chain_tip.clone();
    let chain_at_genesis = tv.chain.clone();

    // Sign pending block 1A.
    let block_1a =
        empty_block_at(&genesis_header, &chain_at_genesis, genesis_header.timestamp() + 1);
    tv.apply_block(block_1a).await;
    let header_1a = tv.chain_tip.clone();

    // Validate a transaction referencing pending block 1A.
    let account_id = AccountId::try_from(ACCOUNT_ID_PRIVATE_SENDER).unwrap();
    let tx = tx_header_for(account_id, 20);
    let metadata = ValidatedTransactionMetadata {
        account_id,
        ref_block_num: header_1a.block_num(),
        ref_block_commitment: header_1a.commitment(),
        expiration_block_num: BlockNumber::from(10),
    };
    let record = private_record_for(&tv, tx.id());
    tv.server.db.insert_validated_transaction(record, metadata).await.unwrap();
    tv.server.index.insert_tx_metadata(tx.id(), metadata);

    // Replacing pending block 1A with a replacement block must reject the tx referencing 1A.
    let replacement_block =
        empty_block_at(&genesis_header, &chain_at_genesis, genesis_header.timestamp() + 2);
    let (replacement_header, _) = replacement_block.clone().into_header_and_body().unwrap();
    let chain_before_replace = tv.server.index.chain_state();
    let err = tv
        .server
        .validate_block(&replacement_header, &body_with_tx(tx.clone()), &[], &chain_before_replace)
        .await
        .unwrap_err();
    assert!(
        matches!(err, ValidatorError::InvalidTransactionReferenceBlock { .. }),
        "expected InvalidTransactionReferenceBlock during replacement, got {err:?}",
    );

    // After signing the replacement, extending to block 2 must still reject the tx referencing 1A.
    tv.call_sign_block(&replacement_block).await.unwrap();
    let mut chain_after_replacement = chain_at_genesis.clone();
    chain_after_replacement.add_block(&genesis_header, true);
    let block_2 = empty_block_at(
        &replacement_header,
        &chain_after_replacement,
        replacement_header.timestamp() + 1,
    );
    let (header_2, _) = block_2.into_header_and_body().unwrap();
    let chain_after_replace = tv.server.index.chain_state();
    let err = tv
        .server
        .validate_block(&header_2, &body_with_tx(tx), &[], &chain_after_replace)
        .await
        .unwrap_err();
    assert!(
        matches!(err, ValidatorError::InvalidTransactionReferenceBlock { .. }),
        "expected InvalidTransactionReferenceBlock after replacement, got {err:?}",
    );
}

#[tokio::test]
async fn validate_block_accepts_pre_migration_transaction_with_null_metadata() {
    let tv = TestValidator::new().await;
    let account_id = AccountId::try_from(ACCOUNT_ID_PRIVATE_SENDER).unwrap();
    let tx = tx_header_for(account_id, 30);
    let record = private_record_for(&tv, tx.id());
    tv.server.db.insert_validated_private_transaction(record).await.unwrap();

    let (proposed_header, _) = tv.propose_empty_block().into_header_and_body().unwrap();
    let chain = tv.server.index.chain_state();
    tv.server
        .validate_block(&proposed_header, &body_with_tx(tx), &[], &chain)
        .await
        .expect("pre-migration row with NULL metadata should be accepted");
}

#[tokio::test]
async fn validate_block_rejects_account_id_mismatch() {
    let tv = TestValidator::new().await;
    let real_account = AccountId::try_from(ACCOUNT_ID_PRIVATE_SENDER).unwrap();
    let forged_account =
        AccountId::try_from(ACCOUNT_ID_REGULAR_PRIVATE_ACCOUNT_UPDATABLE_CODE).unwrap();

    let real_tx = tx_header_for(real_account, 40);
    let forged_tx = tx_header_for(forged_account, 40);
    // TransactionId does not hash account_id, so both headers share the same TransactionId.
    assert_eq!(real_tx.id(), forged_tx.id());

    let metadata = ValidatedTransactionMetadata {
        account_id: real_account,
        ref_block_num: tv.chain_tip.block_num(),
        ref_block_commitment: tv.chain_tip.commitment(),
        expiration_block_num: BlockNumber::from(10),
    };
    let record = private_record_for(&tv, real_tx.id());
    tv.server.db.insert_validated_transaction(record, metadata).await.unwrap();
    tv.server.index.insert_tx_metadata(real_tx.id(), metadata);

    let (proposed_header, _) = tv.propose_empty_block().into_header_and_body().unwrap();
    let chain = tv.server.index.chain_state();
    let err = tv
        .server
        .validate_block(&proposed_header, &body_with_tx(forged_tx), &[], &chain)
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            ValidatorError::TransactionAccountIdMismatch { expected, actual, .. }
                if expected == real_account && actual == forged_account
        ),
        "expected TransactionAccountIdMismatch, got {err:?}",
    );
}

fn mock_child_header(parent: &BlockHeader, block_num: u32) -> BlockHeader {
    let mock = BlockHeader::mock(block_num, None, None, &[]);
    BlockHeader::new(
        parent.commitment(),
        BlockNumber::from(block_num),
        mock.chain_commitment(),
        mock.account_root(),
        mock.nullifier_root(),
        parent.code_tree_root(),
        mock.note_root(),
        Word::empty(),
        parent.validator_config().clone(),
        parent.fee_parameters().clone(),
        parent.protocol_config_commitment(),
        None,
        parent.timestamp() + 1,
    )
}

#[tokio::test]
async fn validate_block_verifies_promoted_input_notes_against_block_notes() {
    let tv = TestValidator::new().await;
    let genesis_header = tv.chain_tip.clone();
    let note = Note::mock_noop(Word::from([55_u32, 0, 0, 0]));
    let output_note = RawOutputNote::Full(note.clone()).into_output_note().unwrap();

    // Persist a block at height 1 containing `note` in its output notes.
    let header_1 = mock_child_header(&genesis_header, 1);
    let body_1 = BlockBody::new_unchecked(
        vec![],
        vec![vec![(0_usize, output_note)]],
        vec![],
        vec![],
        PublicTransactionLogs::default(),
    );
    let signed_1 =
        SignedBlock::new_unchecked(header_1.clone(), body_1, BlockSignatures::new(vec![]).unwrap());
    tv.server
        .db
        .insert_legacy_signed_block(signed_1, tv.protocol_config.clone(), vec![])
        .await
        .unwrap();
    tv.server.index.refresh_chain(&tv.server.db).await.unwrap();

    // Propose block 2 extending block 1.
    let header_1 = tv.server.index.chain_state().pending.unwrap();
    let header_2 = mock_child_header(&header_1, 2);
    let empty_body =
        BlockBody::new_unchecked(vec![], vec![], vec![], vec![], PublicTransactionLogs::default());
    let chain = tv.server.index.chain_state();

    // Promoted note created in block 1 with batch ref block 1 is accepted.
    tv.server
        .validate_block(
            &header_2,
            &empty_body,
            &[PromotedInputNote {
                note_id: note.id(),
                batch_ref_block_num: BlockNumber::from(1),
            }],
            &chain,
        )
        .await
        .expect("promoted note created at or before batch_ref_block_num should succeed");

    // Promoted note created in block 1 but claimed against batch ref block 0 is rejected with
    // distinct creation-height diagnostics.
    let err = tv
        .server
        .validate_block(
            &header_2,
            &empty_body,
            &[PromotedInputNote {
                note_id: note.id(),
                batch_ref_block_num: BlockNumber::GENESIS,
            }],
            &chain,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            ValidatorError::PromotedInputNoteCreatedAfterReferenceBlock {
                note_id,
                created_at,
                batch_ref_block_num,
            } if note_id == note.id()
                && created_at == BlockNumber::from(1)
                && batch_ref_block_num == BlockNumber::GENESIS
        ),
        "expected PromotedInputNoteCreatedAfterReferenceBlock, got {err:?}",
    );

    // Promoted note that does not exist on chain is rejected.
    let unknown_note = Note::mock_noop(Word::from([99_u32, 0, 0, 0]));
    let err = tv
        .server
        .validate_block(
            &header_2,
            &empty_body,
            &[PromotedInputNote {
                note_id: unknown_note.id(),
                batch_ref_block_num: BlockNumber::from(1),
            }],
            &chain,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, ValidatorError::UnknownPromotedInputNote { .. }));
}

#[tokio::test]
async fn validate_block_resolves_evicted_reference_block_from_sqlite() {
    let mut tv = TestValidator::new().await;
    let genesis = tv.chain_tip.clone();
    // Replace the default 10,000-block index with a 2-block window so genesis is evicted once we
    // reach height 3 (confirmed tip 2, window [1, 2], pending 3).
    tv.server.index = std::sync::Arc::new(
        super::super::index::ValidatorIndex::load_with_window(
            &tv.server.db,
            std::num::NonZeroU32::new(2).unwrap(),
        )
        .await
        .unwrap()
        .unwrap(),
    );
    tv.apply_empty_block().await; // height 1
    tv.apply_empty_block().await; // height 2
    tv.apply_empty_block().await; // height 3

    assert_eq!(
        tv.server.index.lookup_commitment(BlockNumber::GENESIS, BlockNumber::from(3)),
        super::super::index::CommitmentLookup::ColdMiss,
    );

    let account_id = AccountId::try_from(ACCOUNT_ID_PRIVATE_SENDER).unwrap();
    let valid_tx = tx_header_for(account_id, 70);
    let valid_meta = ValidatedTransactionMetadata {
        account_id,
        ref_block_num: genesis.block_num(),
        ref_block_commitment: genesis.commitment(),
        expiration_block_num: BlockNumber::from(10),
    };
    let valid_record = private_record_for(&tv, valid_tx.id());
    tv.server
        .db
        .insert_validated_transaction(valid_record, valid_meta)
        .await
        .unwrap();
    tv.server.index.insert_tx_metadata(valid_tx.id(), valid_meta);

    let (proposed_header, _) = tv.propose_empty_block().into_header_and_body().unwrap();
    let chain = tv.server.index.chain_state();
    tv.server
        .validate_block(&proposed_header, &body_with_tx(valid_tx), &[], &chain)
        .await
        .expect("evicted valid reference block should succeed via SQLite cold fallback");

    let bad_tx = tx_header_for(account_id, 71);
    let bad_tx_id = bad_tx.id();
    let bad_meta = ValidatedTransactionMetadata {
        account_id,
        ref_block_num: genesis.block_num(),
        ref_block_commitment: Word::from([123_u32, 0, 0, 0]),
        expiration_block_num: BlockNumber::from(10),
    };
    let bad_record = private_record_for(&tv, bad_tx_id);
    tv.server.db.insert_validated_transaction(bad_record, bad_meta).await.unwrap();
    tv.server.index.insert_tx_metadata(bad_tx_id, bad_meta);

    let err = tv
        .server
        .validate_block(&proposed_header, &body_with_tx(bad_tx), &[], &chain)
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            ValidatorError::InvalidTransactionReferenceBlock { transaction_id, ref_block_num }
                if transaction_id == bad_tx_id && ref_block_num == BlockNumber::GENESIS
        ),
        "expected InvalidTransactionReferenceBlock for ({bad_tx_id}, 0), got {err:?}",
    );
}

#[tokio::test]
async fn apply_stream_updates_validator_index_between_recovered_blocks() {
    use tokio::sync::mpsc;
    use tokio_stream::wrappers::ReceiverStream;

    let key = random_secret_key();
    let config = ValidatorConfig::new(vec![key.public_key()], 1).unwrap();
    let tv = TestValidator::with_validators(key.clone(), config).await;
    let genesis = tv.chain_tip.clone();
    let mut chain = PartialBlockchain::default();

    let (header_1, body_1) = empty_block_at(&genesis, &chain, genesis.timestamp() + 1)
        .into_header_and_body()
        .unwrap();
    let sig_1 = BlockSignatures::new(vec![ValidatorSignature::new(
        key.public_key(),
        key.sign(header_1.commitment()),
    )])
    .unwrap();
    let block_1 = SignedBlock::new_unchecked(header_1.clone(), body_1, sig_1);

    chain.add_block(&genesis, false);
    let (header_2, body_2) = empty_block_at(&header_1, &chain, header_1.timestamp() + 1)
        .into_header_and_body()
        .unwrap();
    let sig_2 = BlockSignatures::new(vec![ValidatorSignature::new(
        key.public_key(),
        key.sign(header_2.commitment()),
    )])
    .unwrap();
    let block_2 = SignedBlock::new_unchecked(header_2.clone(), body_2, sig_2);

    let (tx, rx) = mpsc::channel(2);
    tx.send(Ok(proto::miden::node::v1::BlockSubscriptionResponse {
        committed_chain_tip: 2,
        block: Some(block_1.into()),
        protocol_config: None,
    }))
    .await
    .unwrap();

    let db = tv.server.db.clone();
    let index = std::sync::Arc::clone(&tv.server.index);
    let stop = tokio_util::sync::CancellationToken::new();
    let stop_clone = stop.clone();
    let handle = tokio::spawn(async move {
        super::super::recovery::apply_stream(
            ReceiverStream::new(rx),
            &db,
            index.as_ref(),
            genesis,
            &stop_clone,
            std::time::Duration::from_secs(5),
        )
        .await
    });

    // Wait until block 1 is reflected in the index while block 2 has not yet been sent.
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        loop {
            if tv.server.index.chain_state().pending.as_ref() == Some(&header_1) {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("index must reflect recovered block 1 before stream completes");

    assert_eq!(
        tv.server.index.lookup_commitment(BlockNumber::from(1), BlockNumber::from(1)),
        super::super::index::CommitmentLookup::Found(header_1.commitment()),
    );

    tx.send(Ok(proto::miden::node::v1::BlockSubscriptionResponse {
        committed_chain_tip: 2,
        block: Some(block_2.into()),
        protocol_config: None,
    }))
    .await
    .unwrap();
    handle.await.unwrap().unwrap();

    let final_state = tv.server.index.chain_state();
    assert_eq!(final_state.tip, header_1);
    assert_eq!(final_state.pending, Some(header_2));
}

#[tokio::test]
async fn duplicate_transaction_metadata_reconciles_without_regression() {
    let mut tv = TestValidator::new().await;
    let genesis = tv.chain_tip.clone();
    tv.apply_empty_block().await; // height 1

    let account_id = AccountId::try_from(ACCOUNT_ID_PRIVATE_SENDER).unwrap();
    let tx = tx_header_for(account_id, 88);
    let tx_id = tx.id();
    let expired_meta = ValidatedTransactionMetadata {
        account_id,
        ref_block_num: genesis.block_num(),
        ref_block_commitment: genesis.commitment(),
        expiration_block_num: BlockNumber::from(1),
    };
    let initial_record = private_record_for(&tv, tx_id);
    let (inserted, authoritative) = tv
        .server
        .db
        .insert_validated_transaction(initial_record.clone(), expired_meta)
        .await
        .unwrap();
    assert_eq!(inserted, 1);
    assert_eq!(authoritative, Some(expired_meta));

    // Re-inserting the same TransactionId with a later expiration updates both the encrypted record
    // and persisted metadata without double-counting the row.
    let extended_meta = ValidatedTransactionMetadata {
        expiration_block_num: BlockNumber::from(5),
        ..expired_meta
    };
    let renewed_record = private_record_for(&tv, tx_id);
    let (inserted_again, authoritative) = tv
        .server
        .db
        .insert_validated_transaction(renewed_record.clone(), extended_meta)
        .await
        .unwrap();
    assert_eq!(inserted_again, 0);
    assert_eq!(authoritative, Some(extended_meta));
    assert_eq!(
        tv.server.db.load_private_record(tx_id).await.unwrap(),
        Some(renewed_record.clone())
    );

    // Replaying a shorter-expiration variant (even with a different valid reference block) must not
    // regress the renewed expiration or encrypted record.
    let header_1 = tv.chain_tip.clone();
    let other_ref_shorter_meta = ValidatedTransactionMetadata {
        ref_block_num: header_1.block_num(),
        ref_block_commitment: header_1.commitment(),
        expiration_block_num: BlockNumber::from(3),
        ..expired_meta
    };
    let (replayed_count, authoritative) = tv
        .server
        .db
        .insert_validated_transaction(initial_record, other_ref_shorter_meta)
        .await
        .unwrap();
    assert_eq!(replayed_count, 0);
    assert_eq!(authoritative, Some(extended_meta));
    assert_eq!(tv.server.db.load_private_record(tx_id).await.unwrap(), Some(renewed_record));

    // Validate against a fresh index (no manual cache seeding) so the DB state itself is tested.
    tv.server.index = std::sync::Arc::new(
        super::super::index::ValidatorIndex::load(&tv.server.db).await.unwrap().unwrap(),
    );
    let (proposed_header, _) = tv.propose_empty_block().into_header_and_body().unwrap();
    let chain = tv.server.index.chain_state();
    tv.server
        .validate_block(&proposed_header, &body_with_tx(tx), &[], &chain)
        .await
        .expect("reconciled expiration metadata in SQLite should allow inclusion in block 2");
}

#[tokio::test]
async fn cancelled_sign_block_still_publishes_committed_block_to_index() {
    let mut tv = TestValidator::new().await;
    let genesis_header = tv.chain_tip.clone();
    let chain_at_genesis = tv.chain.clone();
    let block_1 =
        empty_block_at(&genesis_header, &chain_at_genesis, genesis_header.timestamp() + 1);
    tv.apply_block(block_1).await;
    let header_1 = tv.chain_tip.clone();

    let block_2 = tv.propose_empty_block();
    let (header_2, _) = block_2.clone().into_header_and_body().unwrap();

    // Hold SQLite's single writer connection so `SignBlock::handle` reaches `upsert_signed_block`
    // and blocks on the writer while we cancel the RPC future.
    let (write_entered_tx, write_entered_rx) = tokio::sync::oneshot::channel();
    let (release_write_tx, release_write_rx) = std::sync::mpsc::channel();
    let blocker_db = tv.server.db.clone();
    let blocker = tokio::spawn(async move {
        blocker_db
            .write("stall sqlite writer", move |_tx| {
                let _ = write_entered_tx.send(());
                let _ = release_write_rx.recv();
                Ok::<_, miden_node_db::DatabaseError>(())
            })
            .await
            .unwrap();
    });
    write_entered_rx.await.unwrap();

    let cancelled = {
        let commit_started = tv.server.block_commit_started.notified();
        tokio::pin!(commit_started);
        let sign_future = tv.call_sign_block(&block_2);
        tokio::pin!(sign_future);

        // Wait deterministically until the detached commit task owns `signing_guard`, then drop the
        // RPC future when this block exits to simulate client cancellation mid-commit.
        tokio::select! {
            biased;
            () = &mut commit_started => true,
            _ = &mut sign_future => false,
        }
    };
    assert!(cancelled, "RPC future must still be pending when detached commit starts");

    // Release the SQLite writer and wait for the detached commit task to finish and release
    // `signing_lock`.
    release_write_tx.send(()).unwrap();
    blocker.await.unwrap();
    let guard = tv.server.signing_lock.lock().await;
    drop(guard);

    // Both SQLite and the in-memory index must reflect block 2 as pending and block 1 as confirmed.
    assert_eq!(tv.load_chain_tip().await, header_2);
    let state = tv.server.index.chain_state();
    assert_eq!(state.tip, header_1);
    assert_eq!(state.pending, Some(header_2));

    // Replacing the now-confirmed block 1 must be rejected.
    let replacement_1 =
        empty_block_at(&genesis_header, &chain_at_genesis, genesis_header.timestamp() + 2);
    let err = tv.call_sign_block(&replacement_1).await.unwrap_err();
    assert_eq!(err.code(), tonic::Code::InvalidArgument);
}

#[tokio::test]
async fn confirmed_transaction_record_is_not_overwritten_by_renewal() {
    let tv = TestValidator::new().await;
    let genesis = tv.chain_tip.clone();
    let account_id = AccountId::try_from(ACCOUNT_ID_PRIVATE_SENDER).unwrap();
    let tx = tx_header_for(account_id, 91);
    let tx_id = tx.id();
    let initial_meta = ValidatedTransactionMetadata {
        account_id,
        ref_block_num: genesis.block_num(),
        ref_block_commitment: genesis.commitment(),
        expiration_block_num: BlockNumber::from(5),
    };
    let original_record = private_record_for(&tv, tx_id);
    tv.server
        .db
        .insert_validated_transaction(original_record.clone(), initial_meta)
        .await
        .unwrap();

    // Link the transaction into block 1 and then confirm block 1 by advancing to block 2.
    let header_1 = mock_child_header(&genesis, 1);
    let signed_1 = SignedBlock::new_unchecked(
        header_1.clone(),
        body_with_tx(tx),
        BlockSignatures::new(vec![]).unwrap(),
    );
    tv.server
        .db
        .insert_legacy_signed_block(signed_1, tv.protocol_config.clone(), vec![tx_id])
        .await
        .unwrap();
    let header_2 = mock_child_header(&header_1, 2);
    let signed_2 = SignedBlock::new_unchecked(
        header_2,
        BlockBody::new_unchecked(vec![], vec![], vec![], vec![], PublicTransactionLogs::default()),
        BlockSignatures::new(vec![]).unwrap(),
    );
    tv.server
        .db
        .insert_legacy_signed_block(signed_2, tv.protocol_config.clone(), vec![])
        .await
        .unwrap();

    // Attempting to renew after block 1 is confirmed must preserve the original forensic record and
    // metadata unchanged.
    let renewal_meta = ValidatedTransactionMetadata {
        expiration_block_num: BlockNumber::from(20),
        ..initial_meta
    };
    let renewal_record = private_record_for(&tv, tx_id);
    let (count, authoritative) = tv
        .server
        .db
        .insert_validated_transaction(renewal_record, renewal_meta)
        .await
        .unwrap();
    assert_eq!(count, 0);
    assert_eq!(authoritative, Some(initial_meta));
    assert_eq!(tv.server.db.load_private_record(tx_id).await.unwrap(), Some(original_record));
}

#[tokio::test]
async fn cancelled_submit_proven_transaction_still_publishes_to_index() {
    let fixture = proven_transaction_fixture().await;
    let tv = TestValidator::new().await;
    tv.seed_reference_header(&fixture.inputs).await;
    let tx = &fixture.transaction;
    let sealed = tv.seal(tx.id(), &miden_node_persistence::encode(&fixture.inputs));

    // Stall SQLite's writer so `SubmitProvenTransaction::handle` reaches its detached commit task
    // and blocks on the writer while we cancel the RPC future.
    let (write_entered_tx, write_entered_rx) = tokio::sync::oneshot::channel();
    let (release_write_tx, release_write_rx) = std::sync::mpsc::channel();
    let blocker_db = tv.server.db.clone();
    let blocker = tokio::spawn(async move {
        blocker_db
            .write("stall sqlite writer for tx submit", move |_tx| {
                let _ = write_entered_tx.send(());
                let _ = release_write_rx.recv();
                Ok::<_, miden_node_db::DatabaseError>(())
            })
            .await
            .unwrap();
    });
    write_entered_rx.await.unwrap();

    let cancelled = {
        let commit_started = tv.server.tx_commit_started.notified();
        tokio::pin!(commit_started);
        let submit_future = tv.call_submit_proven_transaction(tx, sealed);
        tokio::pin!(submit_future);

        tokio::select! {
            biased;
            () = &mut commit_started => true,
            _ = &mut submit_future => false,
        }
    };
    assert!(cancelled, "submit RPC future must still be pending when detached commit starts");

    release_write_tx.send(()).unwrap();
    blocker.await.unwrap();
    let guard = tv.server.tx_commit_lock.lock().await;
    drop(guard);

    let expected_meta = ValidatedTransactionMetadata {
        account_id: tx.account_id(),
        ref_block_num: tx.ref_block_num(),
        ref_block_commitment: tx.ref_block_commitment(),
        expiration_block_num: tx.expiration_block_num(),
    };
    assert_eq!(tv.server.index.get_tx_metadata(&tx.id()), Some(expected_meta));
    assert_eq!(tv.validated_transaction_count().await, 1);
    assert_eq!(tv.call_status().await.validated_transactions_count, 1);
}
