use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use miden_node_proto::clients::ValidatorClient;
use miden_node_proto::domain::encryption::TrustedTransactionEncryptionState;
use miden_node_store::state::{BlockWriter, ProofWriter, State};
use miden_node_tracing::spawn::spawn_blocking_in_current_span;
use miden_node_tracing::{info, instrument, miden_span_record};
use miden_objects::account_file::AccountFile;
use miden_protocol::batch::{ProposedBatch, ProvenBatch};
use miden_protocol::block::{BlockHeader, BlockNumber};
use miden_protocol::transaction::{PartialBlockchain, ProvenTransaction, TransactionInputs};
use miden_protocol::{MIN_PROOF_SECURITY_LEVEL, ONE, Word};
use url::Url;

use super::{FeeCollectorTransactionBuilder, collector_is_deployed};
use crate::batch_builder::BatchProver;
use crate::block_builder::{BlockBuilder, SelectedBlock};
use crate::block_prover::BlockProver;
use crate::server::ValidatorTimeouts;
use crate::store::{ChainInputs, read_chain_inputs, read_fee_collection_inputs};

/// Deploys a new collector in one block and proves the transaction, batch, and block locally.
///
/// The deployment requires no funds and pays no fee. The sequencer must be stopped.
/// Returns without creating a block if the matching collector is already deployed.
#[expect(
    clippy::too_many_arguments,
    reason = "Deployment needs both store writers and the internal service endpoints."
)]
#[instrument(name = "deploy_fee_collector", err)]
pub async fn deploy_fee_collector(
    state: &State,
    block_writer: &mut BlockWriter,
    proof_writer: &mut ProofWriter,
    account_file: AccountFile,
    processor_url: Url,
    validator_urls: Vec<Url>,
    validator_timeouts: ValidatorTimeouts,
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
        .map(|url| ValidatorClient::new(url, validator_timeouts.total, max_decoding_message_size))
        .collect::<anyhow::Result<Vec<_>>>()?;

    crate::check_validator_endpoints(&validators)?;
    let deployment = Box::pin(DeploymentTransaction::create(state, account_file)).await?;
    miden_span_record!(transaction.id = deployment.transaction.id());
    let processor =
        crate::Processor::new(processor_url, validator_timeouts.total, max_decoding_message_size)?;
    processor.hydrate(state, None).await?;
    deployment
        .validate(state, &processor, &validators, validator_timeouts.transaction_request)
        .await?;
    let batch = deployment.prove_batch().await?;
    let block_number = commit_deployment(
        state,
        &processor,
        &validators,
        batch,
        block_writer,
        proof_writer,
        validator_timeouts,
    )
    .await?;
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
    /// Executes and proves the account deployment at the latest committed block.
    async fn create(state: &State, account_file: AccountFile) -> anyhow::Result<Self> {
        // Deployment creates no output note, so the recipient is not used.
        let builder =
            FeeCollectorTransactionBuilder::new(account_file.account().id(), account_file)?;
        let (inputs, config, genesis) = state
            .read(move |view| {
                let reference_block = view.block_num();
                let inputs =
                    read_chain_inputs(&view, reference_block, BTreeSet::new(), &BTreeSet::new())?;
                let (config, genesis) =
                    read_fee_collection_inputs(&view, &inputs.reference_block_header)?;
                anyhow::Ok((inputs, config, genesis))
            })
            .await?;
        let ChainInputs {
            reference_block_header: header,
            partial_blockchain: blockchain,
            ..
        } = inputs;
        let executed = builder
            .execute(Vec::new(), header.clone(), config, blockchain.clone(), state)
            .await?;
        let inputs = executed.executed_transaction().tx_inputs().clone();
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
    async fn validate(
        &self,
        state: &State,
        processor: &crate::Processor,
        validators: &[ValidatorClient],
        request_timeout: Duration,
    ) -> anyhow::Result<()> {
        let trusted = TrustedTransactionEncryptionState::new(
            self.genesis,
            self.header.validator_config().keys(),
        );
        crate::transaction_validation::validate_transaction(
            state,
            processor,
            validators,
            request_timeout,
            &self.transaction,
            &self.inputs,
            trusted,
        )
        .await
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
    processor: &crate::Processor,
    validators: &[ValidatorClient],
    batch: ProvenBatch,
    block_writer: &mut BlockWriter,
    proof_writer: &mut ProofWriter,
    validator_timeouts: ValidatorTimeouts,
) -> anyhow::Result<BlockNumber> {
    let block_number = batch.reference_block_num().child();
    let block = BlockBuilder::prepare_block(
        state,
        processor,
        validators,
        SelectedBlock {
            block_number,
            batches: vec![Arc::new(batch)],
        },
        None,
        validator_timeouts.total,
        validator_timeouts.block_request,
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
