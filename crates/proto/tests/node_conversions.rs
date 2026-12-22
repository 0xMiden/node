use std::collections::BTreeMap;
use std::error::Error as _;

use miden_node_proto::domain::proof_request::BlockProofRequest;
use miden_node_proto::generated::block_proving::BlockProofRequest as ProtoBlockProofRequest;
use miden_node_proto::generated::miden::remote_prover::v1::{ProveRequest, ProveResponse};
use miden_node_proto::server::miden_remote_prover_v1_prover_service::{Prove, service};
use miden_node_proto::{BuildUnchecked, DecodeMessage, DecodeMessageExt, Verify, generated};
use miden_node_utils::grpc::tcp_incoming;
use miden_objects::proto;
use miden_protocol::Word;
use miden_protocol::account::{
    AccountId,
    AccountIdVersion,
    AccountType,
    AccountUpdateDetails,
    AssetCallbackFlag,
};
use miden_protocol::batch::{
    BatchAccountUpdate,
    BatchCodePatch,
    BatchId,
    OrderedBatches,
    ProvenBatch,
};
use miden_protocol::block::account_tree::{AccountTree, AccountWitness};
use miden_protocol::block::code_tree::{CodeTree, PartialCodeTree};
use miden_protocol::block::nullifier_tree::NullifierTree;
use miden_protocol::block::{
    BlockHeader,
    BlockInputs,
    BlockNoteIndex,
    BlockNoteTree,
    BlockNumber,
    FeeParameters,
    ProposedBlock,
    ValidatorConfig,
};
use miden_protocol::crypto::merkle::SparseMerklePath;
use miden_protocol::note::{Note, NoteInclusionProof, Nullifier};
use miden_protocol::protocol_config::NextProtocolConfig;
use miden_protocol::testing::dummy_execution_proof;
use miden_protocol::transaction::{
    InputNoteCommitment,
    InputNotes,
    OrderedTransactionHeaders,
    PartialBlockchain,
    TransactionCodePatch,
    TransactionHeader,
    TransactionLogsCollection,
};
use prost::Message;
use tokio::net::TcpListener;
use tokio::spawn;
use tonic::codegen::http::Extensions;
use tonic::metadata::MetadataMap;
use tonic::transport::Server;
use tonic::{Code, Result as TonicResult, Status};

fn private_account_id(seed: u8) -> AccountId {
    AccountId::dummy(
        [seed; 15],
        AccountIdVersion::Version1,
        AccountType::Private,
        AssetCallbackFlag::Disabled,
    )
}

fn empty_block_inputs() -> BlockInputs {
    let partial_blockchain = PartialBlockchain::default();
    BlockInputs::new(
        BlockHeader::mock(0, Some(partial_blockchain.peaks().hash_peaks()), None, &[]),
        partial_blockchain,
        BTreeMap::new(),
        BTreeMap::new(),
        BTreeMap::new(),
        PartialCodeTree::default(),
    )
}

fn block_request_message() -> generated::block_proving::BlockProofRequest {
    let block_inputs = empty_block_inputs();
    let timestamp = block_inputs.prev_block_header().timestamp() + 1;
    let request = BlockProofRequest {
        tx_batches: OrderedBatches::new(Vec::new()),
        block_header: BlockHeader::mock(1, None, None, &[]),
        block_inputs,
    };

    let mut message: generated::block_proving::BlockProofRequest = request.into();
    message.timestamp = timestamp;
    message
}

fn empty_batch(reference_block_num: u32) -> ProvenBatch {
    ProvenBatch::new_unchecked(
        BatchId::from_ids([]),
        Word::from([reference_block_num, 1, 0, 0]),
        BlockNumber::from(reference_block_num),
        BTreeMap::new(),
        InputNotes::<InputNoteCommitment>::default(),
        Vec::new(),
        BlockNumber::from(reference_block_num + 1),
        OrderedTransactionHeaders::new_unchecked(Vec::new()),
        TransactionLogsCollection::default(),
        BatchCodePatch::default(),
        miden_protocol::testing::dummy_execution_proof(),
    )
    .unwrap()
}

#[expect(
    clippy::too_many_lines,
    reason = "the fixture includes every block witness and configuration change"
)]
fn nonempty_block_request() -> BlockProofRequest {
    let account_tree: AccountTree = AccountTree::default();
    let nullifier_tree: NullifierTree = NullifierTree::default();
    let partial_blockchain = PartialBlockchain::default();
    let account_ids = [private_account_id(7), private_account_id(3)];
    let notes = [
        Note::mock_noop(Word::from([7_u32, 0, 0, 0])),
        Note::mock_noop(Word::from([3_u32, 0, 0, 0])),
    ];
    let note_tree = BlockNoteTree::with_entries(
        notes
            .iter()
            .enumerate()
            .map(|(index, note)| (BlockNoteIndex::new(0, index).unwrap(), note.header())),
    )
    .unwrap();
    let (_, validator_config) = ValidatorConfig::random_with_signers(1);
    let previous_upgrade =
        NextProtocolConfig::new(BlockNumber::from(20), Word::from([1_u32, 2, 3, 4])).unwrap();
    let patch = TransactionCodePatch::mock();
    let code_tree = CodeTree::with_entries(patch.dependencies()).unwrap();
    let partial_code_tree = PartialCodeTree::with_witnesses(
        patch.created_procedures().iter().map(|root| code_tree.open(root)),
    )
    .unwrap();
    let prev_block_header = BlockHeader::new(
        Word::empty(),
        BlockNumber::GENESIS,
        partial_blockchain.peaks().hash_peaks(),
        account_tree.root(),
        nullifier_tree.root(),
        code_tree.root(),
        note_tree.root(),
        Word::empty(),
        validator_config,
        FeeParameters::new(0),
        Word::from([5_u32, 6, 7, 8]),
        Some(previous_upgrade),
        100,
    );
    let account_witnesses = account_ids
        .iter()
        .map(|account_id| (*account_id, account_tree.open(*account_id)))
        .collect();
    let nullifier_witnesses = notes
        .iter()
        .map(|note| (note.nullifier(), nullifier_tree.open(&note.nullifier())))
        .collect();
    let note_proofs = notes
        .iter()
        .enumerate()
        .map(|(index, note)| {
            let index = BlockNoteIndex::new(0, index).unwrap();
            let proof = NoteInclusionProof::new(
                BlockNumber::GENESIS,
                index.leaf_index_value(),
                note_tree.open(index),
            )
            .unwrap();
            (note.id(), proof)
        })
        .collect();
    let batches = account_ids
        .into_iter()
        .zip(notes)
        .map(|(account_id, note)| {
            let final_state = note.id().as_word();
            let input_notes = InputNotes::new(vec![InputNoteCommitment::from_parts_unchecked(
                note.nullifier(),
                Some(*note.header()),
            )])
            .unwrap();
            let transaction = TransactionHeader::new(
                account_id,
                Word::empty(),
                final_state,
                input_notes.clone(),
                Vec::new(),
                miden_protocol::transaction::TransactionLogs::default().commitment(),
                patch.commitment(),
            )
            .unwrap();
            let update = BatchAccountUpdate::new(
                account_id,
                Word::empty(),
                final_state,
                AccountUpdateDetails::Private,
            )
            .unwrap();
            ProvenBatch::new(
                prev_block_header.commitment(),
                BlockNumber::GENESIS,
                [update],
                input_notes,
                Vec::new(),
                BlockNumber::from(10),
                OrderedTransactionHeaders::new_unchecked(vec![transaction]),
                TransactionLogsCollection::new(vec![
                    miden_protocol::transaction::TransactionLogs::default(),
                ])
                .unwrap(),
                BatchCodePatch::merge([&patch]).unwrap(),
                miden_protocol::testing::dummy_execution_proof(),
            )
            .unwrap()
        })
        .collect::<Vec<_>>();
    let block_inputs = BlockInputs::new(
        prev_block_header,
        partial_blockchain,
        account_witnesses,
        nullifier_witnesses,
        note_proofs,
        partial_code_tree,
    );
    let (_, rotated_validators) = ValidatorConfig::random_with_signers(2);
    let next_protocol_config =
        NextProtocolConfig::new(BlockNumber::from(30), Word::from([9_u32, 10, 11, 12])).unwrap();
    let proposed = ProposedBlock::new_at(block_inputs.clone(), batches.clone(), 123)
        .unwrap()
        .with_next_validator_config(rotated_validators)
        .with_next_protocol_config(Some(next_protocol_config));
    let (block_header, _) = proposed.into_header_and_body().unwrap();

    BlockProofRequest {
        tx_batches: OrderedBatches::new(batches),
        block_header,
        block_inputs,
    }
}

/// Builds an unsigned block from a proving request for reconstruction checks.
fn block_from_request(request: &BlockProofRequest) -> miden_protocol::block::SignedBlock {
    let (header, body) = ProposedBlock::new_at(
        request.block_inputs.clone(),
        request.tx_batches.as_slice().to_vec(),
        request.block_header.timestamp(),
    )
    .unwrap()
    .with_next_validator_config(request.block_header.validator_config().clone())
    .with_next_protocol_config(request.block_header.next_protocol_config().cloned())
    .into_header_and_body()
    .unwrap();
    miden_protocol::block::SignedBlock::new_unchecked(
        header,
        body,
        miden_protocol::block::BlockSignatures::new(vec![]).unwrap(),
    )
}

#[test]
fn recovered_proving_inputs_match_the_signed_block() {
    // Persistence preserves nonempty batches, state witnesses, and both configuration transitions.
    let original = nonempty_block_request();
    let expected = block_from_request(&original);
    let recovered: BlockProofRequest =
        miden_node_persistence::decode(&miden_node_persistence::encode(&original)).unwrap();
    recovered.validate_against(&expected).unwrap();
    assert_eq!(recovered.tx_batches, original.tx_batches);
    assert_eq!(
        generated::block_proving::BlockInputs::from(&recovered.block_inputs),
        generated::block_proving::BlockInputs::from(&original.block_inputs),
    );
}

#[test]
fn recovered_proving_inputs_reject_changed_contents() {
    // Changes to proposal contents prevent reconstruction of the expected block.
    for mutation in
        ["timestamp", "protocol configuration", "validator configuration", "batch order"]
    {
        let original = nonempty_block_request();
        let expected = block_from_request(&original);
        let mut wire = generated::block_proving::BlockProofRequest::from(&original);
        match mutation {
            "timestamp" => wire.timestamp += 1,
            "protocol configuration" => wire.next_protocol_config = None,
            "validator configuration" => {
                wire.next_validator_config =
                    Some(original.block_inputs.prev_block_header().validator_config().into());
            },
            "batch order" => wire.batches.reverse(),
            _ => unreachable!(),
        }
        if let Ok(different) = wire.decode_and_build_unchecked() {
            assert!(different.validate_against(&expected).is_err(), "mutation {mutation}");
        }
    }
}

#[test]
fn recovered_proving_inputs_reject_a_different_body() {
    // Reconstruction checks the block body even when the header matches.
    let original = nonempty_block_request();
    let expected = block_from_request(&original);
    let (_, empty_body) = ProposedBlock::new_at(
        BlockInputs::new(
            original.block_inputs.prev_block_header().clone(),
            original.block_inputs.partial_blockchain().clone(),
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new(),
            PartialCodeTree::default(),
        ),
        Vec::new(),
        original.block_header.timestamp(),
    )
    .unwrap()
    .into_header_and_body()
    .unwrap();
    let different = miden_protocol::block::SignedBlock::new_unchecked(
        expected.header().clone(),
        empty_body,
        miden_protocol::block::BlockSignatures::new(vec![]).unwrap(),
    );
    assert!(original.validate_against(&different).is_err());
}

#[test]
fn validator_backup_roundtrip_preserves_optional_proving_inputs() {
    // Backup encoding preserves complete proving requests and the absence of unretained inputs.
    let original = nonempty_block_request();
    let expected = block_from_request(&original);
    for proving_inputs in [Some((&original).into()), None] {
        let response = generated::miden::validator::v1::BlockSubscriptionResponse {
            block: Some((&expected).into()),
            committed_chain_tip: expected.header().block_num().as_u32(),
            protocol_config: None,
            proving_inputs,
        };
        let decoded = generated::miden::validator::v1::BlockSubscriptionResponse::decode(
            response.encode_to_vec().as_slice(),
        )
        .unwrap();
        assert_eq!(decoded.proving_inputs.is_some(), response.proving_inputs.is_some());
        if let Some(inputs) = decoded.proving_inputs {
            inputs
                .decode_and_build_unchecked()
                .unwrap()
                .validate_against(&expected)
                .unwrap();
        }
    }
}

#[test]
fn nonempty_block_proof_roundtrip_preserves_header_order_and_witnesses() {
    let request = nonempty_block_request();
    let mut wire = miden_node_persistence::encode(&request);
    wire.extend_from_slice(&[0xa0, 0x06, 0x01]);
    let decoded: BlockProofRequest = miden_node_persistence::decode(&wire).unwrap();

    assert_eq!(decoded.block_header, request.block_header);
    assert_eq!(decoded.block_header.commitment(), request.block_header.commitment());
    assert_eq!(decoded.block_header.timestamp(), 123);
    assert_ne!(
        decoded.block_header.validator_config(),
        request.block_inputs.prev_block_header().validator_config(),
    );
    assert_ne!(
        decoded.block_header.next_protocol_config(),
        request.block_inputs.prev_block_header().next_protocol_config(),
    );
    assert_eq!(
        decoded.tx_batches.as_slice().iter().map(ProvenBatch::id).collect::<Vec<_>>(),
        request.tx_batches.as_slice().iter().map(ProvenBatch::id).collect::<Vec<_>>(),
    );
    assert_eq!(
        generated::block_proving::BlockInputs::from(&decoded.block_inputs),
        generated::block_proving::BlockInputs::from(&request.block_inputs),
    );
    assert_ne!(
        decoded.block_header.code_tree_root(),
        decoded.block_inputs.prev_block_header().code_tree_root()
    );
    assert_eq!(decoded.block_inputs.account_witnesses().len(), 2);
    assert_eq!(decoded.block_inputs.nullifier_witnesses().len(), 2);
    assert_eq!(decoded.block_inputs.unauthenticated_note_proofs().len(), 2);
}

#[test]
fn block_proof_request_can_clear_the_parent_protocol_upgrade() {
    let request = nonempty_block_request();
    let expected = ProposedBlock::new_at(
        request.block_inputs.clone(),
        request.tx_batches.as_slice().to_vec(),
        request.block_header.timestamp(),
    )
    .unwrap()
    .with_next_validator_config(request.block_header.validator_config().clone())
    .with_next_protocol_config(None)
    .into_header_and_body()
    .unwrap()
    .0;
    let mut message = generated::block_proving::BlockProofRequest::from(&request);
    message.next_protocol_config = None;

    let decoded = message.decode_fields().and_then(BuildUnchecked::build_unchecked).unwrap();

    assert!(decoded.block_inputs.prev_block_header().next_protocol_config().is_some());
    assert!(decoded.block_header.next_protocol_config().is_none());
    assert_eq!(decoded.block_header, expected);
}

#[test]
fn block_proof_request_rejects_duplicate_nullifier_witnesses() {
    let mut message = generated::block_proving::BlockProofRequest::from(&nonempty_block_request());
    let witnesses = &mut message.block_inputs.as_mut().unwrap().nullifier_witnesses;
    witnesses.push(witnesses[0].clone());

    let error = message.decode_and_build_unchecked().unwrap_err();

    assert!(error.to_string().contains("failed to build unchecked"), "{error}");
    assert!(error.to_string().contains("duplicate nullifier"));
}

#[test]
fn block_proof_request_rejects_duplicate_note_proofs() {
    let mut message = generated::block_proving::BlockProofRequest::from(&nonempty_block_request());
    let proofs = &mut message.block_inputs.as_mut().unwrap().unauthenticated_note_proofs;
    proofs.push(proofs[0].clone());

    let error = message.decode_fields().and_then(BuildUnchecked::build_unchecked).unwrap_err();

    assert!(error.to_string().contains("duplicate note ID"));
}

#[test]
fn malformed_block_batch_preserves_the_canonical_error_source() {
    let mut message = generated::block_proving::BlockProofRequest::from(&nonempty_block_request());
    message.batches[0].reference_block_commitment =
        Some(proto::primitives::Word { encoded: vec![0xff; 32] });

    let error = message.decode_fields().unwrap_err();

    assert!(
        error.to_string().starts_with("batches[0].reference_block_commitment.encoded:"),
        "{error}"
    );
    assert!(
        error
            .source()
            .unwrap()
            .is::<miden_protocol::utils::serde::DeserializationError>()
    );
}

#[test]
fn block_proof_request_rejects_missing_block_inputs() {
    let error =
        generated::block_proving::BlockProofRequest { block_inputs: None, ..Default::default() }
            .decode_fields()
            .and_then(BuildUnchecked::build_unchecked)
            .unwrap_err();

    assert!(error.to_string().contains("block_inputs"));
}

#[test]
fn block_proof_request_rejects_duplicate_requested_account_ids() {
    let requested_id = private_account_id(7);
    let witness = AccountWitness::new(
        private_account_id(8),
        Word::empty(),
        SparseMerklePath::from_parts(u64::MAX, Vec::new()).unwrap(),
    )
    .unwrap();
    let duplicate = generated::block_proving::AccountWitnessRecord {
        account_id: Some(requested_id.into()),
        witness: Some(witness.into()),
    };
    let mut message = block_request_message();
    message.block_inputs.as_mut().unwrap().account_witnesses = vec![duplicate.clone(), duplicate];

    let error = message.decode_fields().and_then(BuildUnchecked::build_unchecked).unwrap_err();

    assert!(error.to_string().contains("duplicate requested account ID"));
}

#[test]
fn block_proof_request_preserves_requested_account_id_separately_from_witness_id() {
    let requested_id = private_account_id(7);
    let witness_id = private_account_id(8);
    let witness = AccountWitness::new(
        witness_id,
        Word::empty(),
        SparseMerklePath::from_parts(u64::MAX, Vec::new()).unwrap(),
    )
    .unwrap();
    let mut message = block_request_message();
    message.block_inputs.as_mut().unwrap().account_witnesses =
        vec![generated::block_proving::AccountWitnessRecord {
            account_id: Some(requested_id.into()),
            witness: Some(witness.into()),
        }];

    let decoded = message.decode_fields().and_then(BuildUnchecked::build_unchecked).unwrap();

    let decoded_witness = &decoded.block_inputs.account_witnesses()[&requested_id];
    assert_eq!(decoded_witness.id(), witness_id);
}

#[test]
fn block_proof_request_preserves_batch_order() {
    let block_inputs = empty_block_inputs();
    let request = BlockProofRequest {
        tx_batches: OrderedBatches::new(vec![empty_batch(3), empty_batch(7)]),
        block_header: BlockHeader::mock(1, None, None, &[]),
        block_inputs,
    };

    let message: generated::block_proving::BlockProofRequest = request.into();
    let reference_block_nums = message
        .batches
        .into_iter()
        .map(|batch| batch.reference_block_num.unwrap().block_num)
        .collect::<Vec<_>>();

    assert_eq!(reference_block_nums, [3, 7]);
}

#[test]
fn submission_rejects_missing_transaction() {
    let message = generated::submission::ProvenTransactionSubmission {
        transaction: None,
        sealed_transaction_inputs: Some(generated::submission::SealedTransactionInputs {
            key_id: vec![1],
            ciphertext: vec![2],
        }),
    };

    let error = message.decode_fields().and_then(BuildUnchecked::build_unchecked).unwrap_err();

    assert!(error.to_string().contains("transaction"));
}

#[test]
fn batch_submission_rejects_proof_that_does_not_match_proposal() {
    let partial_blockchain = PartialBlockchain::default();
    let reference_header =
        BlockHeader::mock(0, Some(partial_blockchain.peaks().hash_peaks()), None, &[]);
    let message = generated::submission::TransactionBatch {
        batch: Some(empty_batch(1).into()),
        proposed_batch: Some(proto::transaction::ProposedBatch {
            reference_block_header: Some(reference_header.into()),
            partial_blockchain: Some((&partial_blockchain).into()),
            ..Default::default()
        }),
        sealed_transaction_inputs: Vec::new(),
    };

    let error = message.decode_fields().and_then(Verify::verify).unwrap_err();

    assert!(error.to_string().contains("does not match proposal"));
}

#[test]
fn batch_proof_response_preserves_batch_and_rejects_other_requested_kinds() {
    let batch = nonempty_block_request().tx_batches.as_slice()[0].clone();
    let response = generated::miden::remote_prover::v1::ProveResponse {
        proof: Some(generated::miden::remote_prover::v1::prove_response::Proof::Batch(
            (&batch).into(),
        )),
    };
    assert!(response.clone().decode_fields().unwrap().into_transaction().is_err());
    assert!(response.clone().decode_fields().unwrap().into_block().is_err());
    let decoded = response
        .decode_fields()
        .unwrap()
        .into_batch()
        .unwrap()
        .build_unchecked()
        .unwrap();
    assert_eq!(decoded, batch);
}

#[test]
fn canonical_conversion_errors_map_to_invalid_argument() {
    let error = proto::account::AccountId::default().decode_fields().unwrap_err();
    let status = error.into_status();

    assert_eq!(status.code(), tonic::Code::InvalidArgument);
}

fn signing_request() -> miden_node_proto::SignBlockRequest {
    let proof = nonempty_block_request();
    miden_node_proto::SignBlockRequest {
        tx_batches: proof.tx_batches,
        block_header: proof.block_header,
        block_inputs: proof.block_inputs,
        protocol_config: None,
    }
}

#[test]
fn signing_roundtrip_preserves_proposal_and_matches_proving() {
    let request = signing_request();
    let message = generated::miden::validator::v1::SignBlockRequest::from(&request);
    let decoded = generated::miden::validator::v1::SignBlockRequest::decode(
        message.encode_to_vec().as_slice(),
    )
    .unwrap()
    .decode_fields()
    .and_then(BuildUnchecked::build_unchecked)
    .unwrap();
    assert_eq!(decoded.block_header, request.block_header);
    assert_eq!(decoded.tx_batches.as_slice(), request.tx_batches.as_slice());
    assert_eq!(
        generated::block_proving::BlockInputs::from(&decoded.block_inputs),
        generated::block_proving::BlockInputs::from(&request.block_inputs)
    );
    assert!(decoded.protocol_config.is_none());
    let proof_message = generated::block_proving::BlockProofRequest {
        batches: message.batches,
        block_inputs: message.block_inputs,
        timestamp: message.timestamp,
        next_validator_config: message.next_validator_config,
        next_protocol_config: message.next_protocol_config,
    };
    let proof = proof_message.decode_fields().and_then(BuildUnchecked::build_unchecked).unwrap();
    assert_eq!(decoded.block_header, proof.block_header);
}

#[test]
fn signing_rejects_missing_fields_and_malformed_batches() {
    let message = generated::miden::validator::v1::SignBlockRequest::from(&signing_request());
    for field in ["block_inputs", "next_validator_config"] {
        let mut invalid = message.clone();
        if field == "block_inputs" {
            invalid.block_inputs = None;
        } else {
            invalid.next_validator_config = None;
        }
        let error = invalid.decode_fields().and_then(BuildUnchecked::build_unchecked).unwrap_err();
        assert!(error.to_string().contains(field));
    }
    let mut invalid = message;
    invalid.batches[0].reference_block_commitment =
        Some(proto::primitives::Word { encoded: vec![0xff; 32] });
    let error = invalid.decode_fields().and_then(BuildUnchecked::build_unchecked).unwrap_err();
    assert!(error.to_string().starts_with("batches[0].reference_block_commitment.encoded:"));
    assert!(
        error
            .source()
            .unwrap()
            .is::<miden_protocol::utils::serde::DeserializationError>()
    );
}

#[test]
fn signing_rejects_duplicate_witnesses_and_preserves_absent_next_config() {
    let mut message = generated::miden::validator::v1::SignBlockRequest::from(&signing_request());
    message.next_protocol_config = None;
    let decoded = message
        .clone()
        .decode_fields()
        .and_then(BuildUnchecked::build_unchecked)
        .unwrap();
    assert!(decoded.block_header.next_protocol_config().is_none());
    let witnesses = &mut message.block_inputs.as_mut().unwrap().nullifier_witnesses;
    witnesses.push(witnesses[0].clone());
    let error = message.decode_fields().and_then(BuildUnchecked::build_unchecked).unwrap_err();
    assert!(error.to_string().contains("duplicate nullifier"));
}

#[test]
fn signing_roundtrip_validates_supplied_active_configuration() {
    use miden_protocol::asset::AssetId;
    use miden_protocol::protocol_config::ProtocolConfig;
    use miden_protocol::testing::account_id::ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET_1;

    let config = ProtocolConfig::current(AssetId::new_fungible(
        ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET_1.try_into().unwrap(),
    ))
    .unwrap();
    let proof = block_request_message();
    let mut message = generated::miden::validator::v1::SignBlockRequest {
        batches: proof.batches,
        block_inputs: proof.block_inputs,
        timestamp: proof.timestamp,
        next_validator_config: proof.next_validator_config,
        next_protocol_config: proof.next_protocol_config,
        protocol_config: Some((&config).into()),
    };
    assert!(
        message
            .clone()
            .decode_fields()
            .and_then(BuildUnchecked::build_unchecked)
            .is_err()
    );
    message
        .block_inputs
        .as_mut()
        .unwrap()
        .prev_block_header
        .as_mut()
        .unwrap()
        .protocol_config_commitment = Some(config.to_commitment().into());
    let decoded = message
        .clone()
        .decode_fields()
        .and_then(BuildUnchecked::build_unchecked)
        .unwrap();
    assert_eq!(decoded.protocol_config, Some(config));
    let encoded = generated::miden::validator::v1::SignBlockRequest::from(decoded);
    assert_eq!(encoded, message);
}

#[test]
fn authentication_inputs_reject_duplicate_nullifiers_in_any_spent_state() {
    for block_numbers in [[0, 0], [10, 0], [0, 10], [10, 10]] {
        let message = generated::miden::sequencer::v1::AuthInputs {
            account_id: Some(private_account_id(7).into()),
            nullifiers: block_numbers
                .into_iter()
                .map(|block_num| generated::miden::sequencer::v1::NullifierRecord {
                    nullifier: Some(Word::from([1u32, 2, 3, 4]).into()),
                    block_num,
                })
                .collect(),
            current_block_height: 10,
            ..Default::default()
        };

        let error = message.decode_fields().and_then(Verify::verify).unwrap_err();
        assert!(error.to_string().starts_with("nullifiers[1]:"), "{error}");
        assert!(error.to_string().contains("duplicate nullifier"), "{error}");
    }
}

#[test]
fn authentication_inputs_preserve_distinct_spent_and_unspent_nullifiers() {
    let unspent = Nullifier::from_raw(Word::from([1u32, 2, 3, 4]));
    let spent = Nullifier::from_raw(Word::from([5u32, 6, 7, 8]));
    let message = generated::miden::sequencer::v1::AuthInputs {
        account_id: Some(private_account_id(7).into()),
        nullifiers: vec![
            generated::miden::sequencer::v1::NullifierRecord {
                nullifier: Some(unspent.as_word().into()),
                block_num: 0,
            },
            generated::miden::sequencer::v1::NullifierRecord {
                nullifier: Some(spent.as_word().into()),
                block_num: 10,
            },
        ],
        current_block_height: 10,
        ..Default::default()
    };

    let inputs = message.decode_fields().and_then(Verify::verify).unwrap();
    assert_eq!(inputs.nullifiers.len(), 2);
    assert_eq!(inputs.nullifiers[&unspent], None);
    assert_eq!(inputs.nullifiers[&spent].unwrap().get(), 10);
}

fn public_log_batch() -> ProvenBatch {
    use miden_protocol::account::{
        AccountCodePatch,
        AccountPatch,
        AccountStoragePatch,
        AccountVaultPatch,
    };
    use miden_protocol::testing::account_id::ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET_1;
    use miden_protocol::transaction::{
        LogTopic,
        TransactionCodePatch,
        TransactionLog,
        TransactionLogs,
        TransactionLogsCollection,
    };
    let id = ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET_1.try_into().unwrap();
    let patch = AccountPatch::new(
        id,
        AccountStoragePatch::default(),
        AccountVaultPatch::default(),
        AccountCodePatch::default(),
        Some(2_u32.into()),
    )
    .unwrap();
    let logs = TransactionLogs::new(vec![
        TransactionLog::new(
            id,
            LogTopic::new(1_u32.into(), 2_u32.into()),
            vec![Word::from([7_u32; 4]); 64],
        )
        .unwrap(),
    ])
    .unwrap();
    let header = TransactionHeader::new(
        id,
        Word::from([1_u32; 4]),
        Word::from([2_u32; 4]),
        InputNotes::default(),
        vec![],
        logs.commitment(),
        TransactionCodePatch::default().commitment(),
    )
    .unwrap();
    let public = TransactionLogsCollection::new(vec![logs]).unwrap();
    let update = BatchAccountUpdate::new(
        id,
        Word::from([1_u32; 4]),
        Word::from([2_u32; 4]),
        AccountUpdateDetails::Public(patch),
    )
    .unwrap();
    ProvenBatch::new(
        Word::empty(),
        BlockNumber::GENESIS,
        [update],
        InputNotes::default(),
        vec![],
        BlockNumber::MAX,
        OrderedTransactionHeaders::new_unchecked(vec![header]),
        public,
        BatchCodePatch::default(),
        dummy_execution_proof(),
    )
    .unwrap()
}

struct BatchTransport;

#[tonic::async_trait]
impl Prove for BatchTransport {
    type Input = ProveRequest;
    type Output = ProveResponse;

    fn decode(request: Self::Input) -> TonicResult<Self::Input> {
        Ok(request)
    }
    fn encode(response: Self::Output) -> TonicResult<Self::Output> {
        Ok(response)
    }

    async fn handle(
        &self,
        request: Self::Input,
        _: &MetadataMap,
        _: &Extensions,
    ) -> TonicResult<Self::Output> {
        use generated::miden::remote_prover::v1::{prove_request, prove_response};
        let Some(prove_request::Request::Block(block)) = request.request else {
            return Err(Status::invalid_argument("expected block request"));
        };
        Ok(Self::Output {
            proof: block.batches.into_iter().next().map(prove_response::Proof::Batch),
        })
    }
}

#[tokio::test]
async fn public_logs_survive_complete_prover_envelopes_and_size_limits() {
    use generated::miden::remote_prover::v1::{
        ProveRequest,
        ProveResponse,
        prove_request,
        prove_response,
    };
    use miden_node_proto::clients::{Builder, RemoteProverClient};
    use miden_node_utils::shutdown::CancellationToken;
    let batch = public_log_batch();
    let mut block = ProtoBlockProofRequest::from(nonempty_block_request());
    block.batches = vec![(&batch).into()];
    let request = ProveRequest {
        request: Some(prove_request::Request::Block(block)),
    };
    let expected = ProveResponse {
        proof: Some(prove_response::Proof::Batch((&batch).into())),
    };
    for (request_limit, response_limit, succeeds) in [
        (request.encoded_len(), expected.encoded_len(), true),
        (request.encoded_len() - 1, expected.encoded_len(), false),
        (request.encoded_len(), expected.encoded_len() - 1, false),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap()).parse().unwrap();
        let shutdown = CancellationToken::new();
        let stop = shutdown.clone();
        let server = spawn(async move {
            Server::builder()
                .add_service(service(BatchTransport).max_decoding_message_size(request_limit))
                .serve_with_incoming_shutdown(tcp_incoming(listener), stop.cancelled_owned())
                .await
                .unwrap();
        });
        let mut client = Builder::new(url)
            .max_decoding_message_size(response_limit)
            .without_tls()
            .without_metadata_version()
            .without_metadata_genesis()
            .without_auth_header()
            .without_otel_context_injection()
            .connect_lazy::<RemoteProverClient>();
        let result = client.prove(request.clone()).await;
        if succeeds {
            let actual = result.unwrap().into_inner();
            assert_eq!(actual, expected);
            let Some(prove_response::Proof::Batch(wire)) = actual.proof else {
                panic!("batch response expected")
            };
            assert_eq!(wire.decode_and_build_unchecked().unwrap(), batch);
        } else {
            assert_eq!(result.unwrap_err().code(), Code::OutOfRange);
        }
        shutdown.cancel();
        server.await.unwrap();
    }
}
