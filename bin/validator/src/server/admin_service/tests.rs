//! Tests exercising the administration endpoints end to end.

mod validator_config;

use axum::Json;
use axum::body::{Body, to_bytes};
use axum::extract::{Path, Query, State};
use axum::http::{Request, StatusCode};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use golden_ehtdh1::wire::{from_wire_bytes, to_wire_bytes};
use golden_ehtdh1::{Ciphertext, Combiner, DecryptionShare};
use golden_halo2curves::golden_group::Secp256k1GoldenGroup;
use miden_protocol::Word;
use miden_protocol::account::auth::AuthScheme;
use miden_protocol::block::BlockHeader;
use miden_protocol::crypto::dsa::ecdsa_k256_keccak::SigningKey;
use miden_protocol::protocol_config::ProtocolConfig;
use miden_protocol::transaction::{TransactionId, TransactionInputs};
use miden_protocol::utils::serde::{Deserializable, Serializable};
use miden_testing::{Auth, MockChainBuilder};
use rand_chacha_03::ChaCha20Rng;
use rand_chacha_03::rand_core::SeedableRng;
use tower::ServiceExt;

use super::error::ApiError;
use super::get_transaction::{RecordQuery, get_validated_private_transaction};
use super::issue_decryption_share::{
    IssueDecryptionShareRequest,
    IssueDecryptionShareResponse,
    issue_decryption_share,
};
use super::list_transactions::{
    ListTransactionsQuery,
    ListValidatedPrivateTransactionsResponse,
    MAX_PAGE_LIMIT,
    MAX_RECORD_PAGE_LIMIT,
    list_validated_private_transactions,
};
use super::{ISSUE_SHARE_PATH, LIST_TRANSACTIONS_PATH, ValidatorAdminService, router};
use crate::db::{ValidatorDbReader, ValidatorDbWriter, block_with_header};
use crate::{
    GoldenOperatorKey,
    PrivateRecordChainId,
    PrivateRecordCombiner,
    PrivateRecordContext,
    PrivateRecordError,
    PrivateRecordId,
    PrivateRecordSealer,
    PrivateRecordShareRequest,
    StorageKeyEpoch,
    StoredPrivateRecord,
    operator_keys,
};

fn target_record(
    operator_key: &GoldenOperatorKey,
    transaction_id: TransactionId,
    seed: u8,
    plaintext: &[u8],
) -> StoredPrivateRecord {
    let signer = SigningKey::read_from_bytes(&[9; 32]).unwrap();
    let record_id = PrivateRecordId::new(transaction_id, &signer.public_key());
    let context = PrivateRecordContext::new(
        PrivateRecordChainId::new([7; 32]),
        operator_key.key_epoch(),
        transaction_id,
    );
    PrivateRecordSealer::from_operator_key(operator_key)
        .seal(&mut ChaCha20Rng::from_seed([seed; 32]), record_id, context, plaintext)
        .unwrap()
}

fn transaction_inputs() -> TransactionInputs {
    let mut builder = MockChainBuilder::new();
    let account = builder
        .add_existing_wallet(Auth::BasicAuth { auth_scheme: AuthScheme::Falcon512Eidos })
        .unwrap();
    builder.build().unwrap().get_transaction_inputs(&account, &[], &[]).unwrap()
}

async fn test_database() -> (tempfile::TempDir, ValidatorDbWriter, ValidatorDbReader) {
    let directory = tempfile::tempdir().unwrap();
    let writer = crate::db::setup(directory.path().join("validator.sqlite3")).await.unwrap();
    let reader = writer.reader();
    (directory, writer, reader)
}

fn share_request(record: &StoredPrivateRecord) -> IssueDecryptionShareRequest {
    IssueDecryptionShareRequest {
        ciphertext: hex::encode(record.encrypted_record_key()),
        decryption_context: hex::encode(record.context().to_bytes()),
    }
}

async fn issue(
    service: &ValidatorAdminService,
    request: IssueDecryptionShareRequest,
) -> Result<IssueDecryptionShareResponse, ApiError> {
    issue_decryption_share(State(service.clone()), Json(request))
        .await
        .map(|Json(response)| response)
}

async fn list(
    service: &ValidatorAdminService,
    query: ListTransactionsQuery,
) -> Result<ListValidatedPrivateTransactionsResponse, ApiError> {
    list_validated_private_transactions(State(service.clone()), Query(query))
        .await
        .map(|Json(response)| response)
}

/// Commits `transactions`, in that order, in a signed block at `block_num`. Only committed
/// transactions are listed, so listing tests have to place their records in a block.
async fn commit(writer: &ValidatorDbWriter, block_num: u32, transactions: &[TransactionId]) {
    writer
        .insert_legacy_signed_block(
            block_with_header(BlockHeader::mock(block_num, None, None, &[])),
            ProtocolConfig::mock(),
            transactions.to_vec(),
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn listed_record_drives_threshold_recovery() {
    let mut keys = operator_keys();
    let record_owner = keys.pop().unwrap();
    let second = keys.pop().unwrap();
    let first = keys.pop().unwrap();
    let public_key_set = record_owner.public_key_set().clone();
    let setup_context = record_owner.setup_context().clone();
    let (_directory, writer, reader) = test_database().await;
    let first_service = ValidatorAdminService::new(first, reader.clone());
    let second_service = ValidatorAdminService::new(second, reader);
    let inputs = transaction_inputs();
    let transaction_id = TransactionId::from_raw(Word::from([8u32, 7, 6, 5]));
    let record =
        target_record(&record_owner, transaction_id, 10, &miden_node_persistence::encode(&inputs));
    writer.insert_validated_private_transaction(record.clone()).await.unwrap();
    commit(&writer, 4, &[transaction_id]).await;

    let response = list(
        &first_service,
        ListTransactionsQuery {
            include_records: true,
            ..ListTransactionsQuery::default()
        },
    )
    .await
    .unwrap();
    let [listed] = response.transactions.as_slice() else {
        panic!("expected one listed transaction");
    };
    assert_eq!(listed.transaction_id, hex::encode(transaction_id.as_word().to_bytes()));
    assert_eq!((listed.block_num, listed.block_tx_index), (4, 0));
    assert_eq!(listed.key_epoch, hex::encode(record.context().key_epoch().as_bytes()));
    assert_eq!(listed.setup_context_id, hex::encode(record.setup_context_id()));
    let payload = listed.record.as_ref().expect("include_records must attach the record");
    assert_eq!(payload.final_ciphertext, hex::encode(record.encrypted_record()));
    assert_eq!(payload.cipher_nonce, hex::encode(record.nonce()));
    assert_eq!(payload.encrypted_record_key, hex::encode(record.encrypted_record_key()));
    assert_eq!(payload.decryption_context, hex::encode(record.context().to_bytes()));

    let request = share_request(&record);
    let share_bytes = [
        issue(&first_service, request.clone()).await.unwrap().decryption_share,
        issue(&second_service, request).await.unwrap().decryption_share,
    ];
    let ciphertext: Ciphertext<Secp256k1GoldenGroup> =
        from_wire_bytes(record.encrypted_record_key()).unwrap();
    let shares = share_bytes
        .iter()
        .map(|share| {
            let bytes = hex::decode(share).unwrap();
            from_wire_bytes::<DecryptionShare<Secp256k1GoldenGroup>>(&bytes).unwrap()
        })
        .collect::<Vec<_>>();
    let context = record.context().to_bytes();
    let content_key = Combiner::new(public_key_set, setup_context)
        .unwrap()
        .combine_exact_with_associated_data(&ciphertext, &context, &context, &shares)
        .unwrap();
    let plaintext = XChaCha20Poly1305::new_from_slice(&content_key)
        .unwrap()
        .decrypt(
            &XNonce::from(*record.nonce()),
            Payload {
                msg: record.encrypted_record(),
                aad: &context,
            },
        )
        .unwrap();

    assert_eq!(miden_node_persistence::decode::<TransactionInputs>(&plaintext).unwrap(), inputs);
}

/// Metadata-only listing (the default) omits the sealed record payload entirely.
#[tokio::test]
async fn list_returns_metadata_only_by_default() {
    let mut keys = operator_keys();
    let (_directory, writer, reader) = test_database().await;
    let transaction_id = TransactionId::from_raw(Word::from([3u32, 0, 0, 0]));
    let record = target_record(&keys[0], transaction_id, 21, b"record");
    writer.insert_validated_private_transaction(record).await.unwrap();
    commit(&writer, 1, &[transaction_id]).await;

    let service = ValidatorAdminService::new(keys.remove(0), reader);
    let response = list(&service, ListTransactionsQuery::default()).await.unwrap();
    let [listed] = response.transactions.as_slice() else {
        panic!("expected one listed transaction");
    };
    assert_eq!(listed.transaction_id, hex::encode(transaction_id.as_word().to_bytes()));
    assert!(listed.record.is_none());
}

/// A validated transaction that is not in a signed block is not listed, but is still retrievable by
/// id.
#[tokio::test]
async fn list_omits_uncommitted_transactions() {
    let mut keys = operator_keys();
    let (_directory, writer, reader) = test_database().await;
    let transaction_id = TransactionId::from_raw(Word::from([4u32, 0, 0, 0]));
    let record = target_record(&keys[0], transaction_id, 23, b"record");
    writer.insert_validated_private_transaction(record).await.unwrap();
    let service = ValidatorAdminService::new(keys.remove(0), reader);

    let response = list(&service, ListTransactionsQuery::default()).await.unwrap();
    assert!(response.transactions.is_empty());
    assert_eq!(response.pagination.block_num, None);

    let Json(fetched) = get_validated_private_transaction(
        State(service),
        Path(hex::encode(transaction_id.as_word().to_bytes())),
        Query(RecordQuery::default()),
    )
    .await
    .unwrap();
    assert_eq!(fetched.transaction_id, hex::encode(transaction_id.as_word().to_bytes()));
}

/// A paged sweep returns committed rows in committed order, honoring the row limit exactly, and
/// terminates with an empty page reporting no position. A block range restricts results to the rows
/// committed in range.
#[tokio::test]
async fn list_pages_in_committed_order_and_filters_by_block_range() {
    let mut keys = operator_keys();
    let (_directory, writer, reader) = test_database().await;
    let transaction_ids = (1u64..=5)
        .map(|i| TransactionId::from_raw(Word::try_from([i, i, i, i]).unwrap()))
        .collect::<Vec<_>>();
    for (seed, transaction_id) in (31u8..=35).zip(&transaction_ids) {
        let record = target_record(&keys[0], *transaction_id, seed, b"record");
        writer.insert_validated_private_transaction(record).await.unwrap();
    }
    // Blocks 1 and 2 include two transactions each; the fifth is never committed. Block 1 includes
    // a later insertion first, to prove committed order wins over insertion order.
    commit(&writer, 1, &[transaction_ids[3], transaction_ids[0]]).await;
    commit(&writer, 2, &[transaction_ids[1], transaction_ids[2]]).await;
    let service = ValidatorAdminService::new(keys.remove(0), reader);
    let expected_sweep = [
        (transaction_ids[3], 1, 0),
        (transaction_ids[0], 1, 1),
        (transaction_ids[1], 2, 0),
        (transaction_ids[2], 2, 1),
    ]
    .map(|(id, block_num, index)| (hex::encode(id.as_word().to_bytes()), block_num, index));

    // Sweep asking for a single row per page: each page returns exactly one row, and the next page
    // is the same request resumed one position past the row just reported.
    let mut swept = Vec::new();
    let mut block_from = None;
    let mut tx_index_from = None;
    loop {
        let response = list(
            &service,
            ListTransactionsQuery {
                block_from,
                tx_index_from,
                limit: Some(1),
                ..ListTransactionsQuery::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(response.pagination.chain_tip, 2, "the tip is reported on every page");
        let (Some(last_block), Some(last_index)) =
            (response.pagination.block_num, response.pagination.block_tx_index)
        else {
            assert!(response.transactions.is_empty(), "a page with rows must report its position");
            break;
        };
        assert_eq!(response.transactions.len(), 1, "a page must honor the row limit");
        block_from = Some(last_block);
        tx_index_from = Some(last_index + 1);
        swept.extend(
            response
                .transactions
                .into_iter()
                .map(|item| (item.transaction_id, item.block_num, item.block_tx_index)),
        );
    }
    assert_eq!(swept, expected_sweep);

    // A block filter excludes block 1, and the never-committed transaction is absent regardless of
    // the filter.
    let response = list(
        &service,
        ListTransactionsQuery {
            block_from: Some(2),
            block_to: Some(9),
            ..ListTransactionsQuery::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(
        response
            .transactions
            .iter()
            .map(|item| item.transaction_id.as_str())
            .collect::<Vec<_>>(),
        vec![
            hex::encode(transaction_ids[1].as_word().to_bytes()),
            hex::encode(transaction_ids[2].as_word().to_bytes()),
        ],
    );
}

/// A replacement of the tip block gives the block's positions to its own transactions. A sweep that
/// resumes after the last position it read does not see them. A sweep that reads the tip block
/// again from its first position does.
#[tokio::test]
async fn list_serves_a_replaced_tip_block_from_its_first_position() {
    let mut keys = operator_keys();
    let (_directory, writer, reader) = test_database().await;
    let transaction_ids = (1u64..=3)
        .map(|i| TransactionId::from_raw(Word::try_from([i, i, i, i]).unwrap()))
        .collect::<Vec<_>>();
    for (seed, transaction_id) in (41u8..=43).zip(&transaction_ids) {
        let record = target_record(&keys[0], *transaction_id, seed, b"record");
        writer.insert_validated_private_transaction(record).await.unwrap();
    }
    commit(&writer, 1, &[transaction_ids[0], transaction_ids[1]]).await;
    let service = ValidatorAdminService::new(keys.remove(0), reader);

    let page = list(&service, ListTransactionsQuery::default()).await.unwrap();
    assert_eq!(page.transactions.len(), 2);
    let pagination = page.pagination;
    assert_eq!(
        (pagination.chain_tip, pagination.block_num, pagination.block_tx_index),
        (1, Some(1), Some(1))
    );

    writer
        .replace_legacy_signed_block(
            block_with_header(BlockHeader::mock(1, None, None, &[])),
            ProtocolConfig::mock(),
            vec![transaction_ids[2]],
        )
        .await
        .unwrap();

    let resumed = list(
        &service,
        ListTransactionsQuery {
            block_from: pagination.block_num,
            tx_index_from: pagination.block_tx_index.map(|index| index + 1),
            ..ListTransactionsQuery::default()
        },
    )
    .await
    .unwrap();
    assert!(resumed.transactions.is_empty());

    let reread = list(
        &service,
        ListTransactionsQuery {
            block_from: Some(pagination.chain_tip),
            ..ListTransactionsQuery::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(
        reread
            .transactions
            .iter()
            .map(|item| (item.transaction_id.as_str(), item.block_num, item.block_tx_index))
            .collect::<Vec<_>>(),
        vec![(hex::encode(transaction_ids[2].as_word().to_bytes()).as_str(), 1, 0)],
    );
}

#[tokio::test]
async fn list_rejects_invalid_parameters() {
    let mut keys = operator_keys();
    let (_directory, _writer, reader) = test_database().await;
    let service = ValidatorAdminService::new(keys.remove(0), reader);

    for query in [
        ListTransactionsQuery {
            limit: Some(0),
            ..ListTransactionsQuery::default()
        },
        ListTransactionsQuery {
            limit: Some(MAX_PAGE_LIMIT + 1),
            ..ListTransactionsQuery::default()
        },
        ListTransactionsQuery {
            limit: Some(MAX_RECORD_PAGE_LIMIT + 1),
            include_records: true,
            ..ListTransactionsQuery::default()
        },
        ListTransactionsQuery {
            block_from: Some(3),
            block_to: Some(2),
            ..ListTransactionsQuery::default()
        },
        ListTransactionsQuery {
            tx_index_from: Some(1),
            ..ListTransactionsQuery::default()
        },
    ] {
        let error = list(&service, query).await.unwrap_err();
        assert_eq!(error.status, StatusCode::BAD_REQUEST);
    }
}

#[tokio::test]
async fn get_transaction_returns_the_full_record() {
    let mut keys = operator_keys();
    let (_directory, writer, reader) = test_database().await;
    let transaction_id = TransactionId::from_raw(Word::from([6u32, 6, 6, 6]));
    let record = target_record(&keys[0], transaction_id, 22, b"record");
    writer.insert_validated_private_transaction(record.clone()).await.unwrap();
    let service = ValidatorAdminService::new(keys.remove(0), reader);

    let Json(fetched) = get_validated_private_transaction(
        State(service.clone()),
        Path(hex::encode(transaction_id.as_word().to_bytes())),
        Query(RecordQuery::default()),
    )
    .await
    .unwrap();
    assert_eq!(fetched.transaction_id, hex::encode(transaction_id.as_word().to_bytes()));
    assert_eq!(fetched.final_ciphertext, hex::encode(record.encrypted_record()));
    assert_eq!(fetched.cipher_nonce, hex::encode(record.nonce()));
    assert_eq!(fetched.encrypted_record_key, hex::encode(record.encrypted_record_key()));
    assert_eq!(fetched.decryption_context, hex::encode(record.context().to_bytes()));

    let unknown_id = TransactionId::from_raw(Word::from([9u32, 9, 9, 9]));
    let error = get_validated_private_transaction(
        State(service.clone()),
        Path(hex::encode(unknown_id.as_word().to_bytes())),
        Query(RecordQuery::default()),
    )
    .await
    .unwrap_err();
    assert_eq!(error.status, StatusCode::NOT_FOUND);

    let error = get_validated_private_transaction(
        State(service.clone()),
        Path("not hex".to_owned()),
        Query(RecordQuery::default()),
    )
    .await
    .unwrap_err();
    assert_eq!(error.status, StatusCode::BAD_REQUEST);

    // An id with bytes after the 32-byte transaction id does not name the stored transaction.
    let error = get_validated_private_transaction(
        State(service),
        Path(format!("{}00", hex::encode(transaction_id.as_word().to_bytes()))),
        Query(RecordQuery::default()),
    )
    .await
    .unwrap_err();
    assert_eq!(error.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn recovery_after_two_rotations_uses_the_latest_shares() -> anyhow::Result<()> {
    use miden_node_private_record::reshare_to_one;

    use crate::EncodedGoldenOperatorKey;

    let old = operator_keys();
    let middle = reshare_to_one(&old, 10)?;
    let latest = reshare_to_one(std::slice::from_ref(&middle), 11)?;
    let bytes = latest.encode().into_parts().unwrap_err().to_bytes();
    let current = EncodedGoldenOperatorKey::from_bytes(&bytes)?.decode()?;
    let combiner = PrivateRecordCombiner::from_operator_key(&current)?;
    let (_directory, _writer, reader) = test_database().await;
    let service = ValidatorAdminService::new(latest, reader);
    let tx = TransactionId::from_raw(Word::from([1u32, 2, 3, 4]));
    for key in [&old[0], &middle, &current] {
        let record = target_record(key, tx, 6, b"retained inputs");
        let request = PrivateRecordShareRequest::for_record(&record);
        let online = issue(&service, share_request(&record)).await.unwrap();
        let offline =
            current.issue_private_record_share(&mut rand_core_06::OsRng, &request, &record)?;
        for share in [hex::decode(online.decryption_share)?, offline] {
            assert_eq!(combiner.open(&request, &record, &[share])?.as_slice(), b"retained inputs");
        }
    }
    Ok(())
}

/// The share endpoint rejects epochs outside the storage key's history.
#[tokio::test]
async fn share_refused_for_another_key_epoch() {
    let mut keys = operator_keys();
    let transaction_id = TransactionId::from_raw(Word::from([1u32, 2, 3, 4]));
    let record = target_record(&keys[0], transaction_id, 6, b"record");
    let (_directory, _writer, reader) = test_database().await;

    // Bind the ciphertext to the other epoch so the epoch check is the only reason for rejection.
    let other_epoch = StorageKeyEpoch::new([0xaa; 32]);
    assert_ne!(other_epoch, keys[0].key_epoch());
    let context =
        PrivateRecordContext::new(record.context().chain_id(), other_epoch, transaction_id)
            .to_bytes();
    let ciphertext = keys[0]
        .sealing_key()
        .seal_bytes_with_associated_data(&mut ChaCha20Rng::from_seed([7; 32]), &[0; 32], &context)
        .unwrap();
    let request = IssueDecryptionShareRequest {
        ciphertext: hex::encode(to_wire_bytes(&ciphertext)),
        decryption_context: hex::encode(context),
    };

    let error = issue(&ValidatorAdminService::new(keys.remove(0), reader), request)
        .await
        .unwrap_err();

    assert_eq!(error.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn shares_for_different_ciphertexts_are_not_reusable() {
    let mut keys = operator_keys();
    let record_owner = keys.pop().unwrap();
    let transaction_id = TransactionId::from_raw(Word::from([1u32, 2, 3, 4]));
    let first_record = target_record(&record_owner, transaction_id, 2, b"same plaintext");
    let second_record = target_record(&record_owner, transaction_id, 3, b"same plaintext");
    assert_eq!(first_record.context(), second_record.context());
    assert_ne!(first_record.encrypted_record_key(), second_record.encrypted_record_key());
    // Each validator has validated (and stored its own record for) the transaction.
    let (_first_dir, first_writer, first_reader) = test_database().await;
    first_writer
        .insert_validated_private_transaction(first_record.clone())
        .await
        .unwrap();
    let (_second_dir, second_writer, second_reader) = test_database().await;
    second_writer
        .insert_validated_private_transaction(second_record.clone())
        .await
        .unwrap();
    let second = ValidatorAdminService::new(keys.pop().unwrap(), second_reader);
    let first = ValidatorAdminService::new(keys.pop().unwrap(), first_reader);

    let shares = [
        issue(&first, share_request(&first_record)).await.unwrap().decryption_share,
        issue(&second, share_request(&second_record)).await.unwrap().decryption_share,
    ]
    .map(|share| hex::decode(share).unwrap());
    let request = PrivateRecordShareRequest::for_record(&first_record);
    let result = PrivateRecordCombiner::from_operator_key(&record_owner).unwrap().open(
        &request,
        &first_record,
        &shares,
    );

    assert!(matches!(result, Err(PrivateRecordError::ShareCombination(_))));
}

#[tokio::test]
async fn invalid_share_requests_return_bad_request() {
    let mut keys = operator_keys();
    let transaction_id = TransactionId::from_raw(Word::from([1u32, 2, 3, 4]));
    let record = target_record(&keys[0], transaction_id, 4, b"record");
    let context = record.context().to_bytes();
    let (_directory, _writer, reader) = test_database().await;

    let service = ValidatorAdminService::new(keys.remove(0), reader);

    let invalid_hex = IssueDecryptionShareRequest {
        ciphertext: "not hex".to_owned(),
        decryption_context: hex::encode(&context),
    };
    let error = issue(&service, invalid_hex).await.unwrap_err();
    assert_eq!(error.status, StatusCode::BAD_REQUEST);

    let mut short_rng = ChaCha20Rng::from_seed([5; 32]);
    let short_ciphertext = keys[0]
        .sealing_key()
        .seal_bytes_with_associated_data(&mut short_rng, &[0; 31], &context)
        .unwrap();
    let wrong_size = IssueDecryptionShareRequest {
        ciphertext: hex::encode(to_wire_bytes(&short_ciphertext)),
        decryption_context: hex::encode(context),
    };
    let error = issue(&service, wrong_size).await.unwrap_err();
    assert_eq!(error.status, StatusCode::BAD_REQUEST);

    let wrong_context = IssueDecryptionShareRequest {
        ciphertext: hex::encode(record.encrypted_record_key()),
        decryption_context: hex::encode(b"wrong context"),
    };
    let error = issue(&service, wrong_context).await.unwrap_err();
    assert_eq!(error.status, StatusCode::BAD_REQUEST);

    let other_tx = TransactionId::from_raw(Word::from([5u32, 6, 7, 8]));
    let other_context = PrivateRecordContext::new(
        record.context().chain_id(),
        record.context().key_epoch(),
        other_tx,
    );
    let mismatched_context = IssueDecryptionShareRequest {
        ciphertext: hex::encode(record.encrypted_record_key()),
        decryption_context: hex::encode(other_context.to_bytes()),
    };
    let error = issue(&service, mismatched_context).await.unwrap_err();
    assert_eq!(error.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn tracing_targets_are_exposed_on_the_admin_router() {
    let (_directory, _writer, reader) = test_database().await;
    let response = router(operator_keys().remove(0), reader)
        .oneshot(Request::get("/admin/tracing/targets").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["cache-control"], "no-store");
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(body, serde_json::json!({"targets": miden_node_tracing::declared_targets()}));
}

#[tokio::test]
async fn router_exposes_only_the_json_admin_routes() {
    let (_directory, _writer, reader) = test_database().await;
    let app = router(operator_keys().remove(0), reader);

    let response = app
        .clone()
        .oneshot(Request::get(LIST_TRANSACTIONS_PATH).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers().get("content-type").unwrap(), "application/json",);
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    assert_eq!(
        body.as_ref(),
        br#"{"transactions":[],"pagination":{"chain_tip":0,"block_num":null,"block_tx_index":null}}"#
    );

    let response = app
        .clone()
        .oneshot(
            Request::get(format!("{LIST_TRANSACTIONS_PATH}/{}", hex::encode([1u8; 32])))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_eq!(response.headers().get("content-type").unwrap(), "application/json",);

    let response = app
        .clone()
        .oneshot(
            Request::post(ISSUE_SHARE_PATH)
                .header("content-type", "application/json")
                .body(Body::from(r#"{"ciphertext":"not hex","decryption_context":""}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    let response = app.oneshot(Request::get("/").body(Body::empty()).unwrap()).await.unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

/// Request parsing errors use plain text, while handler validation errors use the JSON envelope.
#[tokio::test]
async fn router_distinguishes_extractor_and_handler_errors() {
    let (_directory, _writer, reader) = test_database().await;
    let app = router(operator_keys().remove(0), reader);
    let cases = [
        (
            Request::get(format!("{LIST_TRANSACTIONS_PATH}?limit=abc"))
                .body(Body::empty())
                .unwrap(),
            StatusCode::BAD_REQUEST,
            "text/plain; charset=utf-8",
        ),
        (
            Request::post(ISSUE_SHARE_PATH)
                .header("content-type", "application/json")
                .body(Body::from("{"))
                .unwrap(),
            StatusCode::BAD_REQUEST,
            "text/plain; charset=utf-8",
        ),
        (
            Request::post(ISSUE_SHARE_PATH)
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .unwrap(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "text/plain; charset=utf-8",
        ),
        (
            Request::post(ISSUE_SHARE_PATH).body(Body::from("{}")).unwrap(),
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "text/plain; charset=utf-8",
        ),
        (
            Request::get(format!("{LIST_TRANSACTIONS_PATH}?limit=0"))
                .body(Body::empty())
                .unwrap(),
            StatusCode::BAD_REQUEST,
            "application/json",
        ),
    ];
    for (request, status, content_type) in cases {
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), status);
        assert_eq!(response.headers().get("content-type").unwrap(), content_type);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        assert!(!body.is_empty());
        if content_type == "application/json" {
            assert_eq!(body.as_ref(), br#"{"error":"limit must be between 1 and 1000"}"#);
        }
    }
}

#[tokio::test]
async fn stored_shares_select_one_ciphertext_across_replays() {
    let mut keys = operator_keys();
    let (_dir, writer, reader) = test_database().await;
    let tx = TransactionId::from_raw(Word::from([8u32, 7, 6, 5]));
    let path = format!("/admin/v1/transactions/{}", hex::encode(tx.as_word().to_bytes()));
    let app = router(keys.pop().unwrap(), reader.clone());
    let mut hashes = Vec::new();
    let mut ciphertexts = Vec::new();
    for seed in [10, 11] {
        let record = target_record(&keys[0], tx, seed, b"effects");
        hashes.push(hex::encode(
            miden_protocol::Hasher::hash(&miden_node_persistence::encode(&record)).as_bytes(),
        ));
        ciphertexts.push(hex::encode(record.encrypted_record()));
        writer.insert_validated_private_transaction(record).await.unwrap();
    }
    for (hash, ciphertext) in hashes.iter().zip(ciphertexts) {
        let response = app
            .clone()
            .oneshot(
                Request::get(format!("{path}?record_hash={hash}")).body(Body::empty()).unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["record_hash"], *hash);
        assert_eq!(json["final_ciphertext"], ciphertext);
    }
    hashes.sort();
    let (status, body) =
        decrypt_http(app.clone(), &hex::encode(tx.as_word().to_bytes()), &[]).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["record_hashes"], serde_json::json!(hashes));
    for (query, status) in [
        (String::new(), StatusCode::CONFLICT),
        ("?record_hash=bad".into(), StatusCode::BAD_REQUEST),
        (format!("?record_hash={}", "00".repeat(32)), StatusCode::NOT_FOUND),
    ] {
        for request in [
            Request::get(format!("{path}{query}")),
            Request::post(format!("{path}/share{query}")),
        ] {
            let response = app.clone().oneshot(request.body(Body::empty()).unwrap()).await.unwrap();
            assert_eq!(response.status(), status);
            if status == StatusCode::NOT_FOUND {
                let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
                let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                assert_eq!(
                    body["error"],
                    format!("private record {} not found for transaction {tx}", "00".repeat(32))
                );
            }
        }
    }
    let hash = &hashes[1];
    let mut shares = Vec::new();
    for key in keys.into_iter().take(2) {
        let response = router(key, reader.clone())
            .oneshot(
                Request::post(format!("{path}/share?record_hash={hash}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let share: IssueDecryptionShareResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(share.record_hash.as_ref(), Some(hash));
        shares.push(share.decryption_share);
    }
    for (selected, expected) in [(hash, StatusCode::OK), (&hashes[0], StatusCode::BAD_REQUEST)] {
        let body = serde_json::json!({"record_hash": selected, "decryption_shares": shares});
        let response = app
            .clone()
            .oneshot(
                Request::post(format!("{path}/decrypt"))
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), expected);
        if expected == StatusCode::OK {
            let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
            let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(json["plaintext"], hex::encode(b"effects"));
            assert_eq!(json["record_hash"], *hash);
        }
    }
}

/// Two validators that missed a transaction can supply the shares to decrypt its stored record.
#[tokio::test]
async fn http_private_record_recovery() {
    let mut keys = operator_keys();
    let owner = keys.pop().unwrap();
    let second = keys.pop().unwrap();
    let first = keys.pop().unwrap();
    let (_dir, writer, reader) = test_database().await;
    let tx = TransactionId::from_raw(Word::from([8u32, 7, 6, 5]));
    let inputs = transaction_inputs();
    let record = target_record(&owner, tx, 10, &miden_node_persistence::encode(&inputs));
    writer.insert_validated_private_transaction(record.clone()).await.unwrap();
    let request = share_request(&record);
    let issue_body = format!(
        r#"{{"ciphertext":"{}","decryption_context":"{}"}}"#,
        request.ciphertext, request.decryption_context,
    );
    let mut shares = Vec::new();
    for key in [first, second] {
        let (_peer_dir, _peer_writer, peer_reader) = test_database().await;
        let response = router(key, peer_reader)
            .oneshot(
                Request::post(ISSUE_SHARE_PATH)
                    .header("content-type", "application/json")
                    .body(Body::from(issue_body.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let response: IssueDecryptionShareResponse = serde_json::from_slice(&body).unwrap();
        shares.push(response.decryption_share);
    }
    let app = router(owner, reader.clone());
    let id = hex::encode(tx.as_word().to_bytes());
    let hash = hex::encode(
        miden_protocol::Hasher::hash(&miden_node_persistence::encode(&record)).as_bytes(),
    );
    assert_selector_locations(&app, &id, &hash, &shares).await;
    let (status, response) = decrypt_http(app, &id, &shares).await;
    assert_eq!(status, StatusCode::OK);
    let plaintext = hex::decode(response["plaintext"].as_str().unwrap()).unwrap();
    assert_eq!(plaintext, miden_node_persistence::encode(&inputs));
    assert_eq!(reader.load_private_record(tx).await.unwrap().unwrap(), record);
}

async fn assert_selector_locations(app: &axum::Router, id: &str, hash: &str, shares: &[String]) {
    let wrong = "00".repeat(32);
    let path = format!("/admin/v1/transactions/{id}");
    for query in [String::new(), format!("?record_hash={hash}")] {
        let body = serde_json::json!({"record_hash": wrong});
        assert_bad_selector(
            app,
            &format!("{path}/share{query}"),
            body,
            "share requests require an empty body",
        )
        .await;
    }
    for selected in [None, Some(hash)] {
        let body = serde_json::json!({"decryption_shares": shares, "record_hash": selected});
        assert_bad_selector(
            app,
            &format!("{path}/decrypt?record_hash={wrong}"),
            body,
            "decrypt requests accept no query parameters",
        )
        .await;
    }

    // A misspelled selector must not fall back to the only stored record. Put the unknown field
    // first so its reported column is independent of the share lengths.
    let body = format!(
        r#"{{"recordHash":"{}","decryption_shares":{}}}"#,
        "00".repeat(32),
        serde_json::to_string(&shares).unwrap(),
    );
    let response = app
        .clone()
        .oneshot(
            Request::post(format!("/admin/v1/transactions/{id}/decrypt"))
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    assert_eq!(
        std::str::from_utf8(&body).unwrap(),
        "Failed to deserialize the JSON body into the target type: recordHash: unknown field \
         `recordHash`, expected `record_hash` or `decryption_shares` at line 1 column 13"
    );
}

async fn assert_bad_selector(
    app: &axum::Router,
    path: &str,
    body: serde_json::Value,
    message: &str,
) {
    let request = Request::post(path)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
        serde_json::json!({"error": message})
    );
}

/// Posts real share bytes through the decryption route and decodes its public JSON response.
async fn decrypt_http(
    app: axum::Router,
    transaction_id: &str,
    shares: &[String],
) -> (StatusCode, serde_json::Value) {
    let response = app
        .oneshot(
            Request::post(format!("/admin/v1/transactions/{transaction_id}/decrypt"))
                .header("content-type", "application/json")
                .body(Body::from(serde_json::json!({"decryption_shares": shares}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, serde_json::from_slice(&body).unwrap())
}

/// Invalid shares cannot recover plaintext or alter the stored record.
#[tokio::test]
async fn decrypt_rejects_invalid_share_sets() {
    let keys = operator_keys();
    let (_dir, writer, reader) = test_database().await;
    let tx = TransactionId::from_raw(Word::from([8u32, 7, 6, 5]));
    let record = target_record(&keys[2], tx, 10, b"private record");
    writer.insert_validated_private_transaction(record.clone()).await.unwrap();
    let shares = keys
        .iter()
        .map(|key| {
            hex::encode(
                key.issue_private_record_share(
                    &mut rand_core_06::OsRng,
                    &PrivateRecordShareRequest::for_record(&record),
                    &record,
                )
                .unwrap(),
            )
        })
        .collect::<Vec<_>>();
    let other = target_record(&keys[2], tx, 11, b"private record");
    let other_share = hex::encode(
        keys[0]
            .issue_private_record_share(
                &mut rand_core_06::OsRng,
                &PrivateRecordShareRequest::for_record(&other),
                &other,
            )
            .unwrap(),
    );
    let app = router(operator_keys().remove(2), reader.clone());
    for (name, shares) in [
        ("empty", vec![]),
        ("insufficient", vec![shares[0].clone()]),
        ("duplicate", vec![shares[0].clone(), shares[0].clone()]),
        ("excess", shares.clone()),
        ("invalid hex", vec!["zz".into(), shares[1].clone()]),
        ("invalid encoding", vec!["00".into(), shares[1].clone()]),
        ("wrong ciphertext", vec![other_share, shares[1].clone()]),
    ] {
        let (status, body) =
            decrypt_http(app.clone(), &hex::encode(tx.as_word().to_bytes()), &shares).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{name}: {body}");
        assert!(body.get("plaintext").is_none(), "{name}");
        assert!(body["error"].is_string(), "{name}");
    }
    assert_eq!(reader.load_private_record(tx).await.unwrap().unwrap(), record);
}

/// Transaction selection rejects malformed identifiers and distinguishes absent records.
#[tokio::test]
async fn decrypt_validates_transaction_selection() {
    let (_dir, _writer, reader) = test_database().await;
    let app = router(operator_keys().remove(0), reader);
    let tx = hex::encode(TransactionId::from_raw(Word::from([8u32, 7, 6, 5])).as_word().to_bytes());
    for (id, expected) in [
        ("zz".to_owned(), StatusCode::BAD_REQUEST),
        (format!("{tx}00"), StatusCode::BAD_REQUEST),
        (tx, StatusCode::NOT_FOUND),
    ] {
        let (status, body) = decrypt_http(app.clone(), &id, &[]).await;
        assert_eq!(status, expected);
        assert!(body.get("plaintext").is_none());
    }
}

/// Incompatible setup metadata is actionable; authenticated payload corruption is internal.
#[rstest::rstest]
#[case::epoch("epoch", StatusCode::BAD_REQUEST)]
#[case::setup("setup", StatusCode::BAD_REQUEST)]
#[case::corrupt_payload("payload", StatusCode::INTERNAL_SERVER_ERROR)]
#[tokio::test]
async fn decrypt_classifies_record_failures(#[case] defect: &str, #[case] expected: StatusCode) {
    let keys = operator_keys();
    let (_dir, writer, reader) = test_database().await;
    let tx = TransactionId::from_raw(Word::from([8u32, 7, 6, 5]));
    let record = target_record(&keys[2], tx, 10, b"secret plaintext");
    let shares = keys[..2]
        .iter()
        .map(|key| {
            hex::encode(
                key.issue_private_record_share(
                    &mut rand_core_06::OsRng,
                    &PrivateRecordShareRequest::for_record(&record),
                    &record,
                )
                .unwrap(),
            )
        })
        .collect::<Vec<_>>();
    let mut fields = record.into_storage_fields();
    let message = match defect {
        "epoch" => {
            // Seal a valid record under a different epoch, so decoding succeeds before
            // compatibility with the active operator key is checked.
            let rotated = miden_node_private_record::reshare_to_one(&keys, 99).unwrap();
            fields = target_record(&rotated, tx, 10, b"secret plaintext").into_storage_fields();
            "private record key epoch does not match"
        },
        "setup" => {
            fields.setup_context_id = [99; 32];
            "private record Golden setup does not match the operator"
        },
        "payload" => {
            fields.encrypted_record[0] ^= 1;
            "failed to decrypt private record"
        },
        _ => unreachable!(),
    };
    let record = StoredPrivateRecord::from_storage_fields(fields).unwrap();
    writer.insert_validated_private_transaction(record.clone()).await.unwrap();
    let (status, body) = decrypt_http(
        router(operator_keys().remove(2), reader.clone()),
        &hex::encode(tx.as_word().to_bytes()),
        &shares,
    )
    .await;
    assert_eq!(status, expected);
    assert!(body.get("plaintext").is_none());
    assert!(!body.to_string().contains("secret plaintext"));
    for share in shares {
        assert!(!body.to_string().contains(&share));
    }
    assert_eq!(body["error"], message);
    assert_eq!(reader.load_private_record(tx).await.unwrap().unwrap(), record);
}
