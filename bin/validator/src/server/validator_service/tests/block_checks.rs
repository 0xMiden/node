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

#[tokio::test]
async fn validate_block_verifies_promoted_input_notes_against_block_notes() {
    let tv = TestValidator::new().await;
    let genesis_header = tv.chain_tip.clone();
    let note = Note::mock_noop(Word::from([55_u32, 0, 0, 0]));
    let output_note = RawOutputNote::Full(note.clone()).into_output_note().unwrap();

    // Persist a block at height 1 containing `note` in its output notes.
    let block_1_header = BlockHeader::mock(1, None, None, &[]);
    let mut header_1 = BlockHeader::new(
        genesis_header.commitment(),
        BlockNumber::from(1),
        block_1_header.chain_commitment(),
        block_1_header.account_root(),
        block_1_header.nullifier_root(),
        genesis_header.code_tree_root(),
        block_1_header.note_root(),
        Word::empty(),
        genesis_header.validator_config().clone(),
        genesis_header.fee_parameters().clone(),
        genesis_header.protocol_config_commitment(),
        None,
        genesis_header.timestamp() + 1,
    );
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
    header_1 = tv.server.index.chain_state().pending.unwrap();
    let header_2 = BlockHeader::new(
        header_1.commitment(),
        BlockNumber::from(2),
        header_1.chain_commitment(),
        header_1.account_root(),
        header_1.nullifier_root(),
        header_1.code_tree_root(),
        header_1.note_root(),
        Word::empty(),
        header_1.validator_config().clone(),
        header_1.fee_parameters().clone(),
        header_1.protocol_config_commitment(),
        None,
        header_1.timestamp() + 1,
    );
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

    // Promoted note created in block 1 but claimed against batch ref block 0 is rejected.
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
    assert!(matches!(err, ValidatorError::UnknownPromotedInputNote { .. }));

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
