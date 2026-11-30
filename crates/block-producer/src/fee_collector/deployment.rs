use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use miden_node_proto::clients::ValidatorClient;
use miden_node_proto::domain::encryption::{
    TransactionInputsSealer,
    TrustedTransactionEncryptionState,
};
use miden_node_store::state::{BlockWriter, ProofWriter, State};
use miden_node_tracing::spawn::spawn_blocking_in_current_span;
use miden_node_tracing::{info, instrument, miden_span_record};
use miden_objects::account_file::AccountFile;
use miden_protocol::batch::{ProposedBatch, ProvenBatch};
use miden_protocol::block::{BlockHeader, BlockNumber};
use miden_protocol::transaction::{PartialBlockchain, ProvenTransaction, TransactionInputs};
use miden_protocol::utils::serde::Serializable;
use miden_protocol::{MIN_PROOF_SECURITY_LEVEL, ONE, Word};
use url::Url;

use super::{FeeCollectorTransactionBuilder, collector_is_deployed};
use crate::batch_builder::BatchProver;
use crate::block_builder::{BlockBuilder, SelectedBlock};
use crate::block_prover::BlockProver;

/// Deploys a new collector in one block and proves the transaction, batch, and block locally.
///
/// The deployment requires no funds and pays no fee. The sequencer must be stopped.
/// Returns without creating a block if the matching collector is already deployed.
#[instrument(name = "deploy_fee_collector", err)]
pub async fn deploy_fee_collector(
    state: &State,
    block_writer: &mut BlockWriter,
    proof_writer: &mut ProofWriter,
    account_file: AccountFile,
    validator_urls: Vec<Url>,
    validator_timeout: Duration,
    max_decoding_message_size: usize,
) -> anyhow::Result<()> {
    miden_span_record!(account.id = account_file.account().id());
    anyhow::ensure!(
        account_file.account().is_new(),
        "fee collector deployment requires a new account",
    );
    anyhow::ensure!(
        state.proven_tip() == state.committed_tip(),
        "sync all committed block proofs before deploying a fee collector",
    );
    let mut deployed_account = account_file.account().clone();
    deployed_account.set_nonce(ONE)?;
    if collector_is_deployed(state, &deployed_account).await? {
        info!("Fee collector is already deployed");
        return Ok(());
    }
    let validators = validator_urls
        .into_iter()
        .map(|url| ValidatorClient::new(url, validator_timeout, max_decoding_message_size))
        .collect::<anyhow::Result<Vec<_>>>()?;

    let deployment = DeploymentTransaction::create(state, account_file).await?;
    miden_span_record!(transaction.id = deployment.transaction.id());
    deployment.validate(&validators).await?;
    let batch = deployment.prove_batch().await?;
    let block_number =
        commit_deployment(state, &validators, batch, block_writer, proof_writer).await?;
    info!("Deployed batch builder collection account", block.number = block_number);
    Ok(())
}

/// The proven deployment transaction and chain data needed to validate it and build its batch.
struct DeploymentTransaction {
    transaction: ProvenTransaction,
    inputs: TransactionInputs,
    header: BlockHeader,
    blockchain: PartialBlockchain,
    genesis: Word,
}

impl DeploymentTransaction {
    /// Executes and proves the account deployment against one store snapshot.
    async fn create(state: &State, account_file: AccountFile) -> anyhow::Result<Self> {
        // Deployment creates no output note, so the recipient is not used.
        let builder = FeeCollectorTransactionBuilder::new(
            account_file.account().id(),
            account_file,
            &state.view(),
        )
        .await?;
        let (executed, header, blockchain, genesis) = state
            .with_view(async |view| {
                let tip = *view.tip();
                let (_, header, _) = view.sync_chain_mmr(tip..=tip).await?;
                let config = view
                    .get_protocol_config(header.protocol_config_commitment())
                    .await?
                    .context("protocol configuration is missing")?;
                let blockchain = view.get_block_inclusion_proofs(tip, BTreeSet::new()).await?;
                let genesis = view
                    .get_block_header(Some(BlockNumber::GENESIS), false)
                    .await?
                    .0
                    .context("genesis block header is missing")?
                    .commitment();
                let executed = builder
                    .execute(Vec::new(), header.clone(), config, blockchain.clone(), view)
                    .await?;
                anyhow::Ok((executed, header, blockchain, genesis))
            })
            .await?;
        let inputs = executed.tx_inputs().clone();
        let transaction =
            spawn_blocking_in_current_span(move || FeeCollectorTransactionBuilder::prove(executed))
                .await??;
        Ok(Self {
            transaction,
            inputs,
            header,
            blockchain,
            genesis,
        })
    }

    /// Seals the execution inputs and requires a validator quorum to accept the deployment.
    async fn validate(&self, validators: &[ValidatorClient]) -> anyhow::Result<()> {
        anyhow::ensure!(!validators.is_empty(), "transaction validation requires a validator");
        let trusted = TrustedTransactionEncryptionState::new(
            self.genesis,
            self.header.validator_config().keys(),
        );
        let (key, _) = futures::future::select_ok(
            validators
                .iter()
                .map(|validator| Box::pin(validator.transaction_encryption_key(trusted))),
        )
        .await
        .context("failed to fetch the transaction encryption key")?;
        let sealed = TransactionInputsSealer::new(key)
            .seal(self.transaction.id(), &self.inputs.to_bytes())?;
        let responses = futures::future::join_all(
            validators
                .iter()
                .map(|validator| validator.submit_transaction(&self.transaction, &sealed)),
        )
        .await;
        let quorum = self.header.validator_config().quorum();
        let accepted = responses.iter().filter(|response| response.is_ok()).count();
        anyhow::ensure!(
            accepted >= usize::from(quorum),
            "transaction validation requires {quorum} validator acknowledgements, received {accepted}"
        );
        Ok(())
    }

    /// Builds and proves a batch containing only the deployment transaction.
    async fn prove_batch(self) -> anyhow::Result<ProvenBatch> {
        let batch = ProposedBatch::new(
            vec![Arc::new(self.transaction)],
            self.header,
            self.blockchain,
            BTreeMap::new(),
            MIN_PROOF_SECURITY_LEVEL,
        )?;
        Ok(BatchProver::new().prove(batch).await?)
    }
}

/// Builds, signs, and proves the deployment block, then persists the block and its proof.
async fn commit_deployment(
    state: &State,
    validators: &[ValidatorClient],
    batch: ProvenBatch,
    block_writer: &mut BlockWriter,
    proof_writer: &mut ProofWriter,
) -> anyhow::Result<BlockNumber> {
    let block_number = batch.reference_block_num().child();
    let block = BlockBuilder::prepare_block(
        state,
        validators,
        SelectedBlock {
            block_number,
            batches: vec![Arc::new(batch)],
        },
        None,
    )
    .await?;
    let proof = BlockProver::local()
        .prove(
            block.ordered_batches.clone(),
            block.block_inputs.clone(),
            block.signed_block.header(),
        )
        .await?;
    block_writer
        .apply_block_with_proving_inputs(
            block.ordered_batches,
            block.block_inputs,
            block.signed_block,
        )
        .await?;
    proof_writer.apply_proof(block_number, proof.to_bytes()).await?;
    Ok(block_number)
}
