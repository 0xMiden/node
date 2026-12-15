use std::time::Duration;

use miden_node_proto::generated::miden::node::v1::BlockSubscriptionResponse;
use miden_node_utils::shutdown::CancellationToken;
use miden_protocol::block::BlockHeader;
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
use crate::db::ValidatorDbWriter;
use crate::server::validator_service::recovery::apply_stream;

async fn import_one(
    db: &ValidatorDbWriter,
    index: &super::super::index::ValidatorIndex,
    parent: &BlockHeader,
    block: SignedBlock,
) -> anyhow::Result<()> {
    let event = BlockSubscriptionResponse {
        committed_chain_tip: block.header().block_num().as_u32(),
        block: Some(block.into()),
        protocol_config: None,
    };
    apply_stream(
        tokio_stream::iter([Ok(event)]),
        db,
        index,
        parent.clone(),
        &CancellationToken::new(),
        Duration::from_secs(1),
    )
    .await
}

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
        BlockSignatures::new(
            keys[..k]
                .iter()
                .map(|key| {
                    miden_protocol::block::ValidatorSignature::new(
                        key.public_key(),
                        key.sign(commitment),
                    )
                })
                .collect(),
        )
        .unwrap()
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
    let index = super::super::index::ValidatorIndex::load(&db).await.unwrap().unwrap();
    let stream = tokio_stream::iter([event(transition.clone(), 2), event(child(2), 3)]);
    assert!(apply_stream(stream, &db, &index, genesis.clone(), &stop, wait).await.is_err());
    assert_eq!(db.load_chain_tip().await.unwrap(), Some(first.clone()));
    assert_eq!(index.chain_state().pending, Some(first.clone()));

    let pending_quorum = || db.read("pending quorum", |tx| tx.select_pending_validator_quorum());
    assert_eq!(pending_quorum().await.unwrap(), Some(1));

    chain.add_block(&first, false);
    let (third, body) = empty_block_at(&second, &chain, second.timestamp() + 1)
        .into_header_and_body()
        .unwrap();
    let block = SignedBlock::new_unchecked(third.clone(), body, signatures(third.commitment(), 3));
    // At height two the full node advertises a third block to import before resuming signing.
    let stream = tokio_stream::iter([event(transition, 2), event(child(3), 3), event(block, 3)]);
    apply_stream(stream, &db, &index, genesis, &stop, wait).await.unwrap();
    let state = db.read("chain state", |tx| tx.select_chain_state()).await.unwrap().unwrap();
    assert_eq!(state.tip, second);
    assert_eq!(state.pending, Some(third));
    let indexed = index.chain_state();
    assert_eq!(indexed.tip, state.tip);
    assert_eq!(indexed.pending, state.pending);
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
    let block = SignedBlock::new_unchecked(
        header,
        body,
        BlockSignatures::new(vec![miden_protocol::block::ValidatorSignature::new(
            validator.server.signer.public_key(),
            signature,
        )])
        .unwrap(),
    );
    import_one(&validator.server.db, &validator.server.index, &parent, block)
        .await
        .unwrap();
    assert_eq!(validator.call_status().await.signed_blocks_count, 1);

    let replacement = empty_block_at(&parent, &validator.chain, parent.timestamp() + 2);
    validator.apply_block(replacement.clone()).await;
    assert_eq!(validator.call_status().await.signed_blocks_count, 2);
    let replacement_backup =
        validator.server.db.load_block_backup(1.into()).await.unwrap().unwrap();
    assert!(replacement_backup.proving_inputs.is_some());
    import_one(&validator.server.db, &validator.server.index, &parent, replacement_backup.block)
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
    let signatures = BlockSignatures::new(vec![miden_protocol::block::ValidatorSignature::new(
        key.public_key(),
        key.sign(header.commitment()),
    )])
    .unwrap();
    import_one(
        &tv.server.db,
        &tv.server.index,
        &tv.chain_tip,
        SignedBlock::new_unchecked(header.clone(), body, signatures),
    )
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

#[tokio::test]
async fn catch_up_rejects_a_verified_child_of_a_superseded_parent() {
    let key = random_secret_key();
    let (_dir, db, genesis, _) = super::setup_db_with_genesis(&key).await;
    let signed = |parent: &BlockHeader, chain: &PartialBlockchain, timestamp| {
        let (header, body) =
            empty_block_at(parent, chain, timestamp).into_header_and_body().unwrap();
        let signature = key.sign(header.commitment());
        SignedBlock::new_unchecked(
            header,
            body,
            BlockSignatures::new(vec![miden_protocol::block::ValidatorSignature::new(
                key.public_key(),
                signature,
            )])
            .unwrap(),
        )
    };
    let mut chain = PartialBlockchain::default();
    let original = signed(&genesis, &chain, genesis.timestamp() + 1);
    let replacement = signed(&genesis, &chain, genesis.timestamp() + 2);
    let index = super::super::index::ValidatorIndex::load(&db).await.unwrap().unwrap();
    for block in [&original, &replacement] {
        import_one(&db, &index, &genesis, block.clone()).await.unwrap();
    }
    chain.add_block(&genesis, false);
    let stale_child = signed(original.header(), &chain, genesis.timestamp() + 3);
    let error = import_one(&db, &index, original.header(), stale_child).await.unwrap_err();
    assert!(format!("{error:#}").contains("verified parent does not match"), "{error:#}");
    assert_eq!(db.load_chain_tip().await.unwrap().as_ref(), Some(replacement.header()));
}
