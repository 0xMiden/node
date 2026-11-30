use std::time::Duration;

use miden_node_proto::generated::miden::node::v1::BlockSubscriptionResponse;
use miden_node_utils::shutdown::CancellationToken;
use miden_protocol::crypto::dsa::ecdsa_k256_keccak::SigningKey;

use super::{
    BlockSignatures,
    PartialBlockchain,
    SignedBlock,
    ValidatorConfig,
    empty_block_at,
    random_secret_key,
    setup_db_with_validators,
};
use crate::server::validator_service::recovery::apply_stream;

#[tokio::test]
async fn catch_up_keeps_verified_prefix_and_resumes_across_quorum_change() {
    let keys: [SigningKey; 3] = [random_secret_key(), random_secret_key(), random_secret_key()];
    let config =
        |k| ValidatorConfig::new(keys.iter().map(SigningKey::public_key).collect(), k).unwrap();
    let (_dir, db, genesis, _) = setup_db_with_validators(config(2)).await;
    db.write("register a different quorum", |tx| tx.insert_pending_validator_quorum(1))
        .await
        .unwrap();
    let mut chain = PartialBlockchain::default();
    let (first, body) = empty_block_at(&genesis, &chain, genesis.timestamp() + 1)
        .with_next_validator_config(config(3))
        .into_header_and_body()
        .unwrap();
    let signatures = |commitment, k| {
        BlockSignatures::new(keys[..k].iter().map(|key| key.sign(commitment)).collect()).unwrap()
    };
    let block = SignedBlock::new_unchecked(first.clone(), body, signatures(first.commitment(), 2));
    chain.add_block(&genesis, false);
    let (second, body) = empty_block_at(&first, &chain, first.timestamp() + 1)
        .into_header_and_body()
        .unwrap();
    let child = |k| {
        SignedBlock::new_unchecked(second.clone(), body.clone(), signatures(second.commitment(), k))
    };
    let event = |block: SignedBlock, tip| {
        Ok(BlockSubscriptionResponse {
            block: Some(block.into()),
            committed_chain_tip: tip,
            protocol_config: None,
        })
    };
    let stop = CancellationToken::new();
    let wait = Duration::from_secs(1);
    let transition = block;
    let stream = tokio_stream::iter([event(transition.clone(), 2), event(child(2), 3)]);
    assert!(apply_stream(stream, &db, genesis.clone(), &stop, wait).await.is_err());
    assert_eq!(db.load_chain_tip().await.unwrap(), Some(first.clone()));

    let pending_quorum = || db.read("pending quorum", |tx| tx.select_pending_validator_quorum());
    assert_eq!(pending_quorum().await.unwrap(), Some(1));

    // A growing remote tip cannot extend the target once a session starts.
    chain.add_block(&first, false);
    let (third, body) = empty_block_at(&second, &chain, second.timestamp() + 1)
        .into_header_and_body()
        .unwrap();
    let block = SignedBlock::new_unchecked(third.clone(), body, signatures(third.commitment(), 3));
    let stream = tokio_stream::iter([event(transition, 3), event(child(3), 3), event(block, 4)]);
    apply_stream(stream, &db, genesis, &stop, wait).await.unwrap();
    let state = db.read("chain state", |tx| tx.select_chain_state()).await.unwrap().unwrap();
    assert_eq!(state.tip, second);
    assert_eq!(state.pending, Some(third));
    assert_eq!(pending_quorum().await.unwrap(), None);
    assert_eq!(db.read("progress", |tx| tx.signing_progress()).await.unwrap(), Some((3, 1)));
}

#[tokio::test]
async fn signing_can_replace_a_recovered_tip_until_its_child_is_accepted() {
    let mut validator = super::TestValidator::new().await;
    let parent = validator.chain_tip.clone();
    let proposal = empty_block_at(&parent, &validator.chain, parent.timestamp() + 1);
    let (header, body) = proposal.into_header_and_body().unwrap();
    let signature = validator.server.signer.sign_commitment(header.commitment()).await.unwrap();
    let block =
        SignedBlock::new_unchecked(header, body, BlockSignatures::new(vec![signature]).unwrap());
    validator.server.db.store_recovered_block(block, None).await.unwrap();
    assert_eq!(validator.call_status().await.signed_blocks_count, 1);

    let replacement = empty_block_at(&parent, &validator.chain, parent.timestamp() + 2);
    validator.apply_block(replacement.clone()).await;
    assert_eq!(validator.call_status().await.signed_blocks_count, 2);
    let replacement_backup =
        validator.server.db.load_block_backup(1.into()).await.unwrap().unwrap();
    assert!(replacement_backup.proving_inputs.is_some());
    validator
        .server
        .db
        .store_recovered_block(replacement_backup.block, None)
        .await
        .unwrap();
    assert!(
        validator
            .server
            .db
            .load_block_backup(1.into())
            .await
            .unwrap()
            .unwrap()
            .proving_inputs
            .is_some()
    );
    assert_eq!(validator.call_status().await.signed_blocks_count, 2);

    let child = validator.propose_empty_block();
    validator.apply_block(child).await;
    assert_eq!(
        validator.call_sign_block(&replacement).await.unwrap_err().code(),
        tonic::Code::InvalidArgument
    );
    assert_eq!(validator.call_status().await.signed_blocks_count, 3);
}

#[tokio::test]
async fn signing_a_confirming_child_requires_a_fresh_registration_for_the_next_transition() {
    let key = random_secret_key();
    let keys = vec![
        key.public_key(),
        random_secret_key().public_key(),
        random_secret_key().public_key(),
    ];
    let config = |quorum| ValidatorConfig::new(keys.clone(), quorum).unwrap();
    let mut tv = super::TestValidator::with_validators(key.clone(), config(1)).await;
    tv.register_pending_quorum(3).await;

    let (header, body) = tv
        .propose_empty_block()
        .with_next_validator_config(config(2))
        .into_header_and_body()
        .unwrap();
    let signatures = BlockSignatures::new(vec![key.sign(header.commitment())]).unwrap();
    tv.server
        .db
        .store_recovered_block(SignedBlock::new_unchecked(header.clone(), body, signatures), None)
        .await
        .unwrap();
    tv.chain.add_block(&tv.chain_tip, false);
    tv.chain_tip = header;

    let child = tv.propose_empty_block();
    let stale = child.clone().with_next_validator_config(config(3));
    assert_eq!(
        tv.call_sign_block(&stale).await.unwrap_err().code(),
        tonic::Code::InvalidArgument
    );
    assert_eq!(
        tv.server
            .db
            .read("pending quorum", |tx| tx.select_pending_validator_quorum())
            .await
            .unwrap(),
        Some(3)
    );

    tv.apply_block(child).await;
    assert_eq!(
        tv.server
            .db
            .read("pending quorum", |tx| tx.select_pending_validator_quorum())
            .await
            .unwrap(),
        None
    );
    let next = tv.propose_empty_block().with_next_validator_config(config(3));
    assert_eq!(
        tv.call_sign_block(&next).await.unwrap_err().code(),
        tonic::Code::InvalidArgument
    );
    tv.register_pending_quorum(3).await;
    tv.call_sign_block(&next).await.unwrap();
}
