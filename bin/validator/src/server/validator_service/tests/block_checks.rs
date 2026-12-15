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
use crate::db::{InsertValidatedTransactionResult, ValidatedTransactionMetadata};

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
        tv.server.index.insert_tx_metadata(tx.id(), vec![metadata]);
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
    tv.server.index.insert_tx_metadata(tx.id(), vec![metadata]);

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
    tv.server.index.insert_tx_metadata(real_tx.id(), vec![metadata]);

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
    tv.server.index.insert_tx_metadata(valid_tx.id(), vec![valid_meta]);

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
    tv.server.db.insert_validated_private_transaction(bad_record).await.unwrap();
    tv.server.index.insert_tx_metadata(bad_tx_id, vec![bad_meta]);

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
    assert_eq!(
        tv.server
            .db
            .insert_validated_transaction(initial_record.clone(), expired_meta)
            .await
            .unwrap(),
        InsertValidatedTransactionResult::Stored {
            inserted_count: 1,
            variants: vec![expired_meta],
        },
    );

    // Re-inserting the same TransactionId with a later expiration records the new exact metadata
    // variant without double-counting the row or mutating the immutable forensic record.
    let extended_meta = ValidatedTransactionMetadata {
        expiration_block_num: BlockNumber::from(5),
        ..expired_meta
    };
    let renewed_record = private_record_for(&tv, tx_id);
    let InsertValidatedTransactionResult::Stored { inserted_count, variants } = tv
        .server
        .db
        .insert_validated_transaction(renewed_record, extended_meta)
        .await
        .unwrap()
    else {
        panic!("expected Stored for extended expiration");
    };
    assert_eq!(inserted_count, 0);
    assert_eq!(variants.len(), 2);
    assert!(variants.contains(&expired_meta));
    assert!(variants.contains(&extended_meta));
    assert_eq!(
        tv.server.db.load_private_record(tx_id).await.unwrap(),
        Some(initial_record.clone()),
    );

    // Replaying a shorter-expiration variant for the same reference block preserves the longer
    // expiration variant and immutable forensic record, while a distinct valid reference block
    // coexists alongside both.
    let shorter_same_ref = ValidatedTransactionMetadata {
        expiration_block_num: BlockNumber::from(3),
        ..expired_meta
    };
    let InsertValidatedTransactionResult::Stored { inserted_count, variants } = tv
        .server
        .db
        .insert_validated_transaction(initial_record.clone(), shorter_same_ref)
        .await
        .unwrap()
    else {
        panic!("expected Stored for shorter expiration variant");
    };
    assert_eq!(inserted_count, 0);
    assert_eq!(variants.len(), 3);
    assert!(variants.contains(&expired_meta));
    assert!(variants.contains(&shorter_same_ref));
    assert!(variants.contains(&extended_meta));

    let header_1 = tv.chain_tip.clone();
    let other_ref_shorter_meta = ValidatedTransactionMetadata {
        ref_block_num: header_1.block_num(),
        ref_block_commitment: header_1.commitment(),
        expiration_block_num: BlockNumber::from(3),
        ..expired_meta
    };
    let InsertValidatedTransactionResult::Stored { inserted_count, variants } = tv
        .server
        .db
        .insert_validated_transaction(initial_record.clone(), other_ref_shorter_meta)
        .await
        .unwrap()
    else {
        panic!("expected Stored for valid second reference block");
    };
    assert_eq!(inserted_count, 0);
    assert_eq!(variants.len(), 4);
    assert!(variants.contains(&extended_meta));
    assert!(variants.contains(&other_ref_shorter_meta));
    assert_eq!(tv.server.db.load_private_record(tx_id).await.unwrap(), Some(initial_record));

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
async fn pending_and_confirmed_transaction_forensic_record_is_not_overwritten_by_renewal() {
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

    // Link the transaction into pending block 1.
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

    // A renewal arriving while block 1 is still pending must not overwrite block 1's forensic
    // ciphertext.
    let pending_renewal_meta = ValidatedTransactionMetadata {
        expiration_block_num: BlockNumber::from(15),
        ..initial_meta
    };
    let pending_renewal_record = private_record_for(&tv, tx_id);
    let InsertValidatedTransactionResult::Stored { inserted_count, .. } = tv
        .server
        .db
        .insert_validated_transaction(pending_renewal_record, pending_renewal_meta)
        .await
        .unwrap()
    else {
        panic!("expected Stored for renewal");
    };
    assert_eq!(inserted_count, 0);
    assert_eq!(
        tv.server.db.load_private_record(tx_id).await.unwrap(),
        Some(original_record.clone()),
    );

    // Confirm block 1 by advancing to block 2.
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

    // Another renewal after confirmation must also preserve the original forensic ciphertext.
    let post_confirm_renewal_meta = ValidatedTransactionMetadata {
        expiration_block_num: BlockNumber::from(20),
        ..initial_meta
    };
    let post_confirm_record = private_record_for(&tv, tx_id);
    let InsertValidatedTransactionResult::Stored { inserted_count, .. } = tv
        .server
        .db
        .insert_validated_transaction(post_confirm_record, post_confirm_renewal_meta)
        .await
        .unwrap()
    else {
        panic!("expected Stored for post-confirm renewal");
    };
    assert_eq!(inserted_count, 0);
    assert_eq!(tv.server.db.load_private_record(tx_id).await.unwrap(), Some(original_record));
}

#[tokio::test]
async fn stale_pending_ref_renewal_is_rejected_without_overwriting_genesis_variant() {
    let mut tv = TestValidator::new().await;
    let genesis_header = tv.chain_tip.clone();
    let chain_at_genesis = tv.chain.clone();

    let block_1a =
        empty_block_at(&genesis_header, &chain_at_genesis, genesis_header.timestamp() + 1);
    tv.apply_block(block_1a).await;
    let header_1a = tv.chain_tip.clone();

    let account_id = AccountId::try_from(ACCOUNT_ID_PRIVATE_SENDER).unwrap();
    let tx = tx_header_for(account_id, 92);
    let tx_id = tx.id();
    let genesis_meta = ValidatedTransactionMetadata {
        account_id,
        ref_block_num: genesis_header.block_num(),
        ref_block_commitment: genesis_header.commitment(),
        expiration_block_num: BlockNumber::from(5),
    };
    let original_record = private_record_for(&tv, tx_id);
    tv.server
        .db
        .insert_validated_transaction(original_record.clone(), genesis_meta)
        .await
        .unwrap();

    // Replace pending block 1A with a replacement block before the 1A-referenced renewal commits.
    let replacement_block =
        empty_block_at(&genesis_header, &chain_at_genesis, genesis_header.timestamp() + 2);
    let (replacement_header, _) = replacement_block.clone().into_header_and_body().unwrap();
    tv.call_sign_block(&replacement_block).await.unwrap();
    tv.chain_tip = replacement_header;
    tv.chain = chain_at_genesis.clone();
    tv.chain.add_block(&genesis_header, true);

    let stale_renewal_meta = ValidatedTransactionMetadata {
        account_id,
        ref_block_num: header_1a.block_num(),
        ref_block_commitment: header_1a.commitment(),
        expiration_block_num: BlockNumber::from(20),
    };
    let stale_record = private_record_for(&tv, tx_id);
    assert_eq!(
        tv.server
            .db
            .insert_validated_transaction(stale_record, stale_renewal_meta)
            .await
            .unwrap(),
        InsertValidatedTransactionResult::StaleReferenceBlock,
    );

    // The usable genesis-referenced variant and forensic record remain intact.
    assert_eq!(tv.server.db.load_private_record(tx_id).await.unwrap(), Some(original_record));
    let loaded = tv.server.db.load_validated_transactions(vec![tx_id]).await.unwrap();
    assert_eq!(loaded.get(&tx_id), Some(&vec![genesis_meta]));
    let (header_2, _) = tv.propose_empty_block().into_header_and_body().unwrap();
    let chain = tv.server.index.chain_state();
    tv.server
        .validate_block(&header_2, &body_with_tx(tx), &[], &chain)
        .await
        .expect("genesis-referenced variant should still validate on block 2");
}

#[rstest]
#[case::pending_then_genesis(true)]
#[case::genesis_then_pending(false)]
#[tokio::test]
async fn distinct_reference_block_variants_coexist_regardless_of_submission_order(
    #[case] pending_first: bool,
) {
    let mut tv = TestValidator::new().await;
    let genesis_header = tv.chain_tip.clone();
    let chain_at_genesis = tv.chain.clone();

    let block_1a =
        empty_block_at(&genesis_header, &chain_at_genesis, genesis_header.timestamp() + 1);
    tv.apply_block(block_1a).await;
    let header_1a = tv.chain_tip.clone();

    let account_id = AccountId::try_from(ACCOUNT_ID_PRIVATE_SENDER).unwrap();
    let tx = tx_header_for(account_id, 93);
    let tx_id = tx.id();
    let genesis_meta = ValidatedTransactionMetadata {
        account_id,
        ref_block_num: genesis_header.block_num(),
        ref_block_commitment: genesis_header.commitment(),
        expiration_block_num: BlockNumber::from(1),
    };
    let pending_meta = ValidatedTransactionMetadata {
        account_id,
        ref_block_num: header_1a.block_num(),
        ref_block_commitment: header_1a.commitment(),
        expiration_block_num: BlockNumber::from(2),
    };

    let (first, second) = if pending_first {
        (pending_meta, genesis_meta)
    } else {
        (genesis_meta, pending_meta)
    };
    let InsertValidatedTransactionResult::Stored { variants: first_variants, .. } = tv
        .server
        .db
        .insert_validated_transaction(private_record_for(&tv, tx_id), first)
        .await
        .unwrap()
    else {
        panic!("expected Stored for first variant");
    };
    tv.server.index.insert_tx_metadata(tx_id, first_variants);

    let InsertValidatedTransactionResult::Stored { variants: both_variants, .. } = tv
        .server
        .db
        .insert_validated_transaction(private_record_for(&tv, tx_id), second)
        .await
        .unwrap()
    else {
        panic!("expected Stored for second variant");
    };
    assert_eq!(both_variants.len(), 2);
    tv.server.index.insert_tx_metadata(tx_id, both_variants);

    // Replacing pending block 1A with 1B (parent genesis, height 1) can ONLY pass via the genesis
    // variant (pending_meta references height 1 > parent 0), while extending 1A into block 2
    // (height 2) can ONLY pass via the pending variant (genesis_meta expires at 1 < 2).
    let replacement_1b =
        empty_block_at(&genesis_header, &chain_at_genesis, genesis_header.timestamp() + 2);
    let (header_1b, _) = replacement_1b.into_header_and_body().unwrap();
    let (header_2, _) = tv.propose_empty_block().into_header_and_body().unwrap();
    let chain = tv.server.index.chain_state();

    for use_hot_cache in [true, false] {
        if !use_hot_cache {
            tv.server.index.remove_tx_metadata(&tx_id);
        }
        tv.server
            .validate_block(&header_1b, &body_with_tx(tx.clone()), &[], &chain)
            .await
            .expect("replacement block 1B should validate solely via the genesis variant");
        tv.server
            .validate_block(&header_2, &body_with_tx(tx.clone()), &[], &chain)
            .await
            .expect("child block 2 should validate solely via the pending-ref variant");
    }
}

mod proven_fixture_tests {
    use super::*;

    #[tokio::test]
    async fn cancelled_submit_proven_transaction_still_publishes_to_index() {
        let fixture = proven_transaction_fixture().await;
        let tv = TestValidator::new().await;
        tv.seed_reference_header(&fixture.inputs).await;
        let tx = &fixture.transaction;
        let sealed = tv.seal(tx.id(), &miden_node_persistence::encode(&fixture.inputs));

        // Stall SQLite's writer so `SubmitProvenTransaction::handle` reaches its detached commit
        // task and blocks on the writer while we cancel the RPC future.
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
        assert_eq!(
            tv.server.index.get_tx_metadata(&tx.id()).as_deref(),
            Some([expected_meta].as_slice()),
        );
        assert_eq!(tv.validated_transaction_count().await, 1);
        assert_eq!(tv.call_status().await.validated_transactions_count, 1);
    }

    #[tokio::test]
    async fn cancelled_submit_while_waiting_for_commit_lock_does_not_persist() {
        let fixture = proven_transaction_fixture().await;
        let tv = TestValidator::new().await;
        tv.seed_reference_header(&fixture.inputs).await;
        let tx = &fixture.transaction;
        let sealed = tv.seal(tx.id(), &miden_node_persistence::encode(&fixture.inputs));

        // Hold `tx_commit_lock` so the submission blocks before spawning its detached commit task.
        let held_guard = std::sync::Arc::clone(&tv.server.tx_commit_lock).lock_owned().await;

        let cancelled = {
            let waiting = tv.server.tx_commit_waiting.notified();
            tokio::pin!(waiting);
            let submit_future = tv.call_submit_proven_transaction(tx, sealed);
            tokio::pin!(submit_future);

            tokio::select! {
                biased;
                () = &mut waiting => true,
                _ = &mut submit_future => false,
            }
        };
        assert!(cancelled, "submit RPC future must be pending while waiting on tx_commit_lock");

        drop(held_guard);
        let guard = tv.server.tx_commit_lock.lock().await;
        drop(guard);

        assert_eq!(tv.server.index.get_tx_metadata(&tx.id()), None);
        assert_eq!(tv.validated_transaction_count().await, 0);
        assert_eq!(tv.call_status().await.validated_transactions_count, 0);
    }

    #[tokio::test]
    async fn in_flight_renewal_invalidates_cache_so_readers_fall_back_to_sqlite() {
        let fixture = proven_transaction_fixture().await;
        let tv = TestValidator::new().await;
        tv.seed_reference_header(&fixture.inputs).await;
        let tx = &fixture.transaction;
        let sealed = tv.seal(tx.id(), &miden_node_persistence::encode(&fixture.inputs));

        // Seed an existing shorter-expiration variant in both SQLite and the in-memory cache so the
        // fixture submission acts as a renewal rather than a duplicate short-circuit.
        let initial_meta = ValidatedTransactionMetadata {
            account_id: tx.account_id(),
            ref_block_num: tx.ref_block_num(),
            ref_block_commitment: tx.ref_block_commitment(),
            expiration_block_num: BlockNumber::from(tx.expiration_block_num().as_u32() - 1),
        };
        assert!(tx.expiration_block_num() > initial_meta.expiration_block_num);
        tv.server
            .db
            .insert_validated_transaction(private_record_for(&tv, tx.id()), initial_meta)
            .await
            .unwrap();
        tv.server.index.insert_tx_metadata(tx.id(), vec![initial_meta]);

        // Hold the publication gate so the detached commit task commits the renewal in SQLite and
        // pauses before publishing the renewed variant into `index`.
        let publish_hold =
            std::sync::Arc::clone(&tv.server.tx_commit_publish_lock).lock_owned().await;

        let db_committed = tv.server.tx_commit_db_committed.notified();
        tokio::pin!(db_committed);
        let submit_future = tv.call_submit_proven_transaction(tx, sealed);
        tokio::pin!(submit_future);

        let paused = tokio::select! {
            biased;
            () = &mut db_committed => true,
            _ = &mut submit_future => false,
        };
        assert!(paused, "renewal must pause between SQLite commit and cache publication");

        // Cache entry was invalidated before writing, so both the retry handler and block
        // validation fall back to SQLite and observe the newly committed renewal metadata.
        assert_eq!(tv.server.index.get_tx_metadata(&tx.id()), None);

        // A duplicate-submission retry (even with bad ciphertext, proving it short-circuited via
        // SQLite) succeeds immediately.
        let retry_sealed = tv.seal(tx.id(), b"not valid transaction inputs");
        tv.call_submit_proven_transaction(tx, retry_sealed)
            .await
            .expect("retry reader should short-circuit against committed renewal in SQLite");

        // A block proposal strictly above `initial_meta.expiration_block_num` (and within
        // `tx.expiration_block_num()`) succeeds via SQLite fallback; stale cached `initial_meta`
        // would have rejected it with `ExpiredTransaction`.
        let chain = tv.server.index.chain_state();
        let latest = chain.pending.as_ref().unwrap_or(&chain.tip);
        let proposed_header =
            mock_child_header(latest, initial_meta.expiration_block_num.child().as_u32());
        assert_eq!(proposed_header.block_num(), tx.expiration_block_num());
        let tx_header = TransactionHeader::from(tx);
        tv.server
            .validate_block_transactions(
                &proposed_header,
                &body_with_tx(tx_header),
                latest.block_num(),
            )
            .await
            .expect("signing reader should observe committed renewal in SQLite");

        drop(publish_hold);
        submit_future.await.unwrap();

        let renewed_meta = ValidatedTransactionMetadata {
            account_id: tx.account_id(),
            ref_block_num: tx.ref_block_num(),
            ref_block_commitment: tx.ref_block_commitment(),
            expiration_block_num: tx.expiration_block_num(),
        };
        let cached = tv.server.index.get_tx_metadata(&tx.id()).unwrap();
        assert_eq!(cached.len(), 2);
        assert!(cached.contains(&initial_meta));
        assert!(cached.contains(&renewed_meta));
    }

    #[rstest]
    #[case::hot_cache(true)]
    #[case::cold_sqlite(false)]
    #[tokio::test]
    async fn shorter_expiration_submission_revalidates_matching_and_rejects_mismatched_inputs(
        #[case] keep_in_cache: bool,
    ) {
        let fixture = proven_transaction_fixture().await;
        let tv = TestValidator::new().await;
        tv.seed_reference_header(&fixture.inputs).await;
        let tx = &fixture.transaction;

        // Seed a longer-lived metadata variant for the same TransactionId and reference block.
        let longer_meta = ValidatedTransactionMetadata {
            account_id: tx.account_id(),
            ref_block_num: tx.ref_block_num(),
            ref_block_commitment: tx.ref_block_commitment(),
            expiration_block_num: BlockNumber::from(tx.expiration_block_num().as_u32() + 5),
        };
        tv.server
            .db
            .insert_validated_transaction(private_record_for(&tv, tx.id()), longer_meta)
            .await
            .unwrap();
        if keep_in_cache {
            tv.server.index.insert_tx_metadata(tx.id(), vec![longer_meta]);
        }

        // Submitting the shorter-lived fixture with mismatched sealed inputs must NOT short-circuit
        // against the longer-lived variant; it must fail input verification without mutating
        // persisted or cached metadata.
        let bad_sealed =
            tv.seal(tx.id(), &miden_node_persistence::encode(&fixture.mismatch_inputs));
        let err = tv.call_submit_proven_transaction(tx, bad_sealed).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(
            err.message().contains("re-executed transaction did not match"),
            "got: {}",
            err.message(),
        );
        let loaded_after_err =
            tv.server.db.load_validated_transactions(vec![tx.id()]).await.unwrap();
        assert_eq!(loaded_after_err.get(&tx.id()), Some(&vec![longer_meta]));
        let expected_cache = keep_in_cache.then_some([longer_meta]);
        assert_eq!(
            tv.server.index.get_tx_metadata(&tx.id()).as_deref(),
            expected_cache.as_ref().map(AsRef::as_ref),
        );

        // Submitting the same shorter-lived fixture with valid matching inputs must succeed and
        // record its exact metadata alongside the longer-lived variant so retries survive even
        // after expiration.
        let good_sealed = tv.seal(tx.id(), &miden_node_persistence::encode(&fixture.inputs));
        tv.call_submit_proven_transaction(tx, good_sealed).await.unwrap();

        let exact_meta = ValidatedTransactionMetadata {
            account_id: tx.account_id(),
            ref_block_num: tx.ref_block_num(),
            ref_block_commitment: tx.ref_block_commitment(),
            expiration_block_num: tx.expiration_block_num(),
        };
        let loaded = tv.server.db.load_validated_transactions(vec![tx.id()]).await.unwrap();
        let stored = loaded.get(&tx.id()).unwrap();
        assert_eq!(stored.len(), 2);
        assert!(stored.contains(&longer_meta));
        assert!(stored.contains(&exact_meta));

        // Advance the confirmed tip past the shorter expiration and verify retrying the validated
        // shorter submission still short-circuits via both cache and SQLite.
        let exp = tx.expiration_block_num().as_u32();
        for height in (tx.ref_block_num().as_u32() + 1)..=(exp + 2) {
            tv.server
                .db
                .upsert_block_header_with_protocol_config(
                    BlockHeader::mock(height, None, None, &[]),
                    Some(test_protocol_config()),
                )
                .await
                .unwrap();
        }
        tv.server.index.refresh_chain(&tv.server.db).await.unwrap();
        if !keep_in_cache {
            tv.server.index.remove_tx_metadata(&tx.id());
        }
        let retry_sealed = tv.seal(tx.id(), b"not valid transaction inputs");
        tv.call_submit_proven_transaction(tx, retry_sealed)
            .await
            .expect("retry of previously validated shorter expiration should survive expiration");
    }

    #[tokio::test]
    async fn failed_write_during_renewal_leaves_persisted_metadata_and_count_authoritative() {
        let fixture = proven_transaction_fixture().await;
        let tv = TestValidator::new().await;
        tv.seed_reference_header(&fixture.inputs).await;
        let tx = &fixture.transaction;
        let sealed = tv.seal(tx.id(), &miden_node_persistence::encode(&fixture.inputs));

        let initial_meta = ValidatedTransactionMetadata {
            account_id: tx.account_id(),
            ref_block_num: tx.ref_block_num(),
            ref_block_commitment: tx.ref_block_commitment(),
            expiration_block_num: BlockNumber::from(tx.expiration_block_num().as_u32() - 1),
        };
        tv.server
            .db
            .insert_validated_transaction(private_record_for(&tv, tx.id()), initial_meta)
            .await
            .unwrap();
        tv.server.index.insert_tx_metadata(tx.id(), vec![initial_meta]);
        tv.server
            .validated_transactions_count
            .store(1, std::sync::atomic::Ordering::Relaxed);

        // Inject a deterministic SQLite write failure on metadata upsert.
        tv.server
            .db
            .execute_raw_sql(
                "CREATE TRIGGER fail_meta_upsert
                 BEFORE INSERT ON validated_transaction_metadata
                 BEGIN
                     SELECT RAISE(ABORT, 'injected write failure');
                 END;",
            )
            .await
            .unwrap();

        let err = tv.call_submit_proven_transaction(tx, sealed).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::Internal);

        tv.server.db.execute_raw_sql("DROP TRIGGER fail_meta_upsert;").await.unwrap();

        assert_eq!(tv.server.index.get_tx_metadata(&tx.id()), None);
        let loaded = tv.server.db.load_validated_transactions(vec![tx.id()]).await.unwrap();
        assert_eq!(loaded.get(&tx.id()), Some(&vec![initial_meta]));
        assert_eq!(tv.validated_transaction_count().await, 1);
        assert_eq!(tv.call_status().await.validated_transactions_count, 1);
    }
}
