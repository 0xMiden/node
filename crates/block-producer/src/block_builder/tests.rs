use miden_node_store::GenesisState;
use miden_node_utils::clap::StorageOptions;
use miden_node_utils::fee::{test_fee_params, test_protocol_config};
use miden_protocol::crypto::dsa::ecdsa_k256_keccak::SigningKey;
use miden_protocol::testing::random_secret_key::random_secret_key;

use super::*;

async fn start_store() -> (
    tempfile::TempDir,
    Arc<State>,
    BlockWriter,
    miden_node_store::WriterTask,
    ValidatorConfig,
) {
    let directory = tempfile::tempdir().unwrap();
    let config =
        ValidatorConfig::new((0..3).map(|_| random_secret_key().public_key()).collect(), 3)
            .unwrap();
    let genesis =
        GenesisState::new(Vec::new(), test_fee_params(), 0, config.clone(), test_protocol_config())
            .into_block()
            .unwrap();
    State::bootstrap(genesis, directory.path()).await.unwrap();
    let (state, writer, _proof_writer, task) =
        State::load(directory.path(), StorageOptions::default())
            .await
            .unwrap()
            .start(CancellationToken::new());

    (directory, state, writer, task, config)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quorum_proposals_preserve_the_parent_validator_keys() {
    let (_directory, state, writer, task, config) = start_store().await;
    for quorum in [
        None,
        Some(PendingValidatorQuorum { quorum: 3, activation_height: 2.into() }),
        Some(PendingValidatorQuorum { quorum: 2, activation_height: 3.into() }),
    ] {
        let inputs = BlockBuilder::get_block_inputs(
            &state,
            SelectedBlock {
                block_number: BlockNumber::from(1),
                batches: Vec::new(),
            },
        )
        .await
        .unwrap();
        let proposal = BlockBuilder::propose_block(inputs, quorum).await.unwrap();
        let (header, _) = proposal.proposed_block.into_header_and_body().unwrap();
        assert_eq!(header.validator_config(), &config);
    }
    let inputs = BlockBuilder::get_block_inputs(
        &state,
        SelectedBlock {
            block_number: BlockNumber::from(1),
            batches: Vec::new(),
        },
    )
    .await
    .unwrap();
    let proposal = BlockBuilder::propose_block(
        inputs,
        Some(PendingValidatorQuorum { quorum: 2, activation_height: 2.into() }),
    )
    .await
    .unwrap();
    let (header, _) = proposal.proposed_block.into_header_and_body().unwrap();
    assert_eq!(header.validator_config().keys(), config.keys());
    assert_eq!(header.validator_config().quorum(), 2);
    writer.stop(task).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signing_a_transition_requires_the_parent_quorum() {
    let (_directory, state, writer, task, config) = start_store().await;
    let inputs = BlockBuilder::get_block_inputs(
        &state,
        SelectedBlock {
            block_number: BlockNumber::from(1),
            batches: Vec::new(),
        },
    )
    .await
    .unwrap();
    let proposed = ProposedBlock::new(inputs.inputs.clone(), Vec::new())
        .unwrap()
        .with_next_validator_config(ValidatorConfig::new(config.keys().to_vec(), 2).unwrap());

    let error = BlockBuilder::build_and_validate_block(
        &state,
        &crate::Processor::new(
            "http://127.0.0.1:1".parse().unwrap(),
            crate::DEFAULT_VALIDATOR_TIMEOUT,
            1024,
        )
        .unwrap(),
        &[],
        ProposedBlockAndInputs {
            proposed_block: proposed,
            block_inputs: inputs.inputs,
        },
        crate::DEFAULT_SIGNATURE_COLLECTION_WINDOW,
        crate::DEFAULT_VALIDATOR_BLOCK_REQUEST_TIMEOUT,
    )
    .await
    .err()
    .expect("the parent quorum must sign the transition");

    assert!(matches!(
        error,
        BuildBlockError::InvalidSignature(
            miden_protocol::block::SignatureVerificationError::QuorumNotMet { quorum, actual: 0 }
        ) if quorum == config.quorum()
    ));
    writer.stop(task).await;
}

#[rstest::rstest]
#[case::all_signatures_arrive_early(500, &[(40, 0), (100, 1), (200, 2)], 200, 3)]
#[case::extra_signer_misses_window(350, &[(40, 0), (100, 1), (900, 2)], 350, 2)]
#[case::late_quorum(500, &[(40, 0), (150, 0), (700, 1), (900, 2)], 700, 2)]
#[case::extra_signature_ready_at_deadline(350, &[(40, 0), (100, 1), (350, 2)], 350, 3)]
#[case::zero_window(0, &[(40, 0), (100, 1), (200, 2)], 100, 2)]
#[tokio::test(start_paused = true)]
async fn block_signature_collection(
    #[case] window_ms: u64,
    #[case] replies: &[(u64, usize)],
    #[case] elapsed_ms: u64,
    #[case] expected_signatures: usize,
) {
    let signers = [random_secret_key(), random_secret_key(), random_secret_key()];
    let config =
        ValidatorConfig::new(signers.iter().map(SigningKey::public_key).collect(), 2).unwrap();
    let commitment = miden_protocol::Word::default();
    let start = tokio::time::Instant::now();
    let responses: FuturesUnordered<_> = replies
        .iter()
        .map(|&(delay_ms, signer)| {
            let key = &signers[signer];
            let public_key = key.public_key();
            let signer_index = config.keys().iter().position(|key| key == &public_key).unwrap();
            let signature = key.sign(commitment);
            async move {
                tokio::time::sleep_until(start + Duration::from_millis(delay_ms)).await;
                Some((signer_index, signature))
            }
        })
        .collect();

    let signatures = collect_signatures(responses, &config, Duration::from_millis(window_ms)).await;
    assert_eq!(start.elapsed(), Duration::from_millis(elapsed_ms));
    let signatures = BlockSignatures::new(signatures).unwrap();
    signatures.verify_against(commitment, &config).unwrap();
    assert_eq!(signatures.len(), expected_signatures);
}
