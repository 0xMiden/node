use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use miden_node_utils::fee::test_protocol_config;
use miden_protocol::Word;
use miden_protocol::account::{
    AccountId,
    AccountIdVersion,
    AccountType,
    AccountUpdateDetails,
    AssetCallbackFlag,
};
use miden_protocol::block::code_tree::PartialCodeTree;
use miden_protocol::block::{BlockHeader, BlockInputs, ProposedBlock};
use miden_protocol::transaction::{
    InputNoteCommitment,
    OutputNote,
    PartialBlockchain,
    ProvenTransaction,
    TxAccountUpdate,
};

use super::{ValidatorClient, ValidatorClientError};
use crate::SignBlockRequest;

#[tokio::test]
async fn validator_retries_stop_at_the_overall_deadline() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap()).parse().unwrap();
    let requests = Arc::new(AtomicUsize::new(0));
    let server = tokio::spawn({
        let requests = Arc::clone(&requests);
        async move {
            while let Ok((socket, _)) = listener.accept().await {
                let requests = Arc::clone(&requests);
                tokio::spawn(async move {
                    let mut connection = h2::server::handshake(socket).await.unwrap();
                    let mut pending = Vec::new();
                    while let Some(Ok(stream)) = connection.accept().await {
                        requests.fetch_add(1, Ordering::SeqCst);
                        pending.push(stream);
                    }
                });
            }
        }
    });
    let client = ValidatorClient::new(
        url,
        Duration::from_millis(1200),
        miden_node_utils::grpc::DEFAULT_MAX_DECODING_MESSAGE_SIZE,
    )
    .unwrap();

    let error = tokio::time::timeout(
        Duration::from_secs(2),
        client.store_private_record(
            &crate::generated::miden::validator::v1::StoreValidatedPrivateRecordRequest {
                transaction: Some((&transaction()).into()),
                result: None,
            },
            Duration::from_millis(500),
        ),
    )
    .await
    .unwrap()
    .unwrap_err();

    assert_eq!(error.code(), tonic::Code::DeadlineExceeded);
    assert!(requests.load(Ordering::SeqCst) >= 2);
    server.abort();
}

#[tokio::test]
async fn signature_retries_stop_at_each_validator_deadline() {
    let mut urls = Vec::new();
    let mut servers = Vec::new();
    let mut counters = Vec::new();
    for status in [Some("14"), None, Some("3")] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        urls.push(format!("http://{}/", listener.local_addr().unwrap()).parse().unwrap());
        let requests = Arc::new(AtomicUsize::new(0));
        let server = tokio::spawn({
            let requests = Arc::clone(&requests);
            async move {
                while let Ok((socket, _)) = listener.accept().await {
                    let requests = Arc::clone(&requests);
                    tokio::spawn(async move {
                        let mut connection = h2::server::handshake(socket).await.unwrap();
                        let mut pending = Vec::new();
                        while let Some(Ok((request, mut response))) = connection.accept().await {
                            requests.fetch_add(1, Ordering::SeqCst);
                            if let Some(status) = status {
                                let headers = tonic::codegen::http::Response::builder()
                                    .header("content-type", "application/grpc")
                                    .header("grpc-status", status)
                                    .body(())
                                    .unwrap();
                                response.send_response(headers, true).unwrap();
                            } else {
                                pending.push((request, response));
                            }
                        }
                    });
                }
            }
        });
        servers.push(server);
        counters.push(requests);
    }
    let clients: Vec<_> = urls
        .into_iter()
        .map(|url| {
            ValidatorClient::new(
                url,
                Duration::from_millis(1200),
                miden_node_utils::grpc::DEFAULT_MAX_DECODING_MESSAGE_SIZE,
            )
            .unwrap()
        })
        .collect();
    let partial_blockchain = PartialBlockchain::default();
    let inputs = BlockInputs::new(
        BlockHeader::mock(0, Some(partial_blockchain.peaks().hash_peaks()), None, &[]),
        partial_blockchain,
        BTreeMap::new(),
        BTreeMap::new(),
        BTreeMap::new(),
        PartialCodeTree::default(),
    );
    let proposal = ProposedBlock::new(inputs.clone(), Vec::new()).unwrap();

    let request = SignBlockRequest {
        tx_batches: proposal.batches().clone(),
        block_header: proposal.into_header_and_body().unwrap().0,
        block_inputs: inputs,
        protocol_config: Some(test_protocol_config()),
    };
    let responses = tokio::time::timeout(
        Duration::from_secs(2),
        futures::future::join_all(clients.iter().map(async |client| {
            (
                client.endpoint(),
                client.request_block_signature(&request, Duration::from_millis(500)).await,
            )
        })),
    )
    .await
    .expect("the gRPC request timeout must bound signing");

    assert_eq!(responses.len(), 3);
    assert_ne!(responses[0].0, responses[1].0);
    for ((_, response), expected) in responses.into_iter().zip([
        tonic::Code::DeadlineExceeded,
        tonic::Code::DeadlineExceeded,
        tonic::Code::InvalidArgument,
    ]) {
        assert!(
            matches!(response, Err(ValidatorClientError::Transport(error)) if error.code() == expected)
        );
    }
    assert!(counters[0].load(Ordering::SeqCst) >= 2);
    assert!(counters[1].load(Ordering::SeqCst) >= 2);
    assert_eq!(counters[2].load(Ordering::SeqCst), 1);
    for server in servers {
        server.abort();
    }
}

fn transaction() -> ProvenTransaction {
    let account = AccountId::dummy(
        [1; 15],
        AccountIdVersion::Version1,
        AccountType::Private,
        AssetCallbackFlag::Disabled,
    );
    let update = TxAccountUpdate::new(
        account,
        Word::from([1_u32, 2, 3, 4]),
        Word::from([5_u32, 6, 7, 8]),
        Word::empty(),
        AccountUpdateDetails::Private,
    )
    .unwrap();
    ProvenTransaction::new(
        update,
        Vec::<InputNoteCommitment>::new(),
        Vec::<OutputNote>::new(),
        0.into(),
        Word::empty(),
        10.into(),
        miden_protocol::testing::dummy_execution_proof(),
        miden_protocol::transaction::TransactionLogDetails::Private(Word::empty()),
        miden_protocol::transaction::TransactionCodePatch::default(),
    )
    .unwrap()
}
