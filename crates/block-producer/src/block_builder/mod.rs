use std::collections::{BTreeMap, BTreeSet};
use std::ops::Deref;
use std::sync::Arc;

use anyhow::{Context, ensure};
use futures::FutureExt;
use futures::stream::{FuturesUnordered, Stream, StreamExt};
use miden_node_proto::SignBlockRequest;
use miden_node_proto::clients::ValidatorClient;
use miden_node_store::DatabaseError;
use miden_node_store::state::{BlockWriter, State};
use miden_node_store::validator_config::ValidatorConfigGuard;
use miden_node_tracing::spawn::spawn_blocking_in_current_span;
use miden_node_tracing::{ErrorSpanExt, Span, debug, instrument, miden_span_record, warn};
use miden_node_utils::shutdown::CancellationToken;
use miden_protocol::batch::{OrderedBatches, ProvenBatch};
use miden_protocol::block::{
    BlockInputs,
    BlockNumber,
    BlockSignatures,
    ProposedBlock,
    SignedBlock,
    ValidatorConfig,
    ValidatorSignature,
};
use miden_protocol::crypto::dsa::ecdsa_k256_keccak::Signature;
use miden_protocol::transaction::TransactionHeader;
use tokio::time::Duration;

use crate::errors::{BuildBlockError, StoreError};
use crate::mempool::SharedMempool;
use crate::store::read_chain_inputs;
use crate::validator_config::{PendingValidatorQuorum, ValidatorConfigState};

#[cfg(test)]
mod tests;

// BLOCK BUILDER
// =================================================================================================

pub struct BlockBuilder {
    /// The frequency at which blocks are produced.
    pub block_interval: Duration,

    /// Time from the start of signing to collect signatures beyond quorum.
    signature_collection_window: Duration,

    /// Deadline for one block-signing request to a validator.
    signature_request_timeout: Duration,

    /// Read-only store state, used to fetch block inputs.
    pub state: Arc<State>,

    /// The store's block-write capability, used for committing blocks.
    pub block_writer: BlockWriter,

    /// The validator gRPC clients used to request block signatures.
    pub validators: Vec<ValidatorClient>,
    processor: crate::Processor,

    pub(crate) validator_config: ValidatorConfigState,
}

impl BlockBuilder {
    /// Creates a new [`BlockBuilder`] with the given block-write capability and optional block
    /// prover URL.
    ///
    /// If the block prover URL is not set, the block builder will use the local block prover.
    pub fn new(
        state: Arc<State>,
        block_writer: BlockWriter,
        processor: crate::Processor,
        validators: Vec<ValidatorClient>,
        block_interval: Duration,
        signature_collection_window: Duration,
        signature_request_timeout: Duration,
    ) -> Self {
        let validator_config = ValidatorConfigState::new(Arc::clone(&state));
        Self {
            block_interval,
            signature_collection_window,
            signature_request_timeout,
            state,
            block_writer,
            validators,
            processor,
            validator_config,
        }
    }
    /// Starts the [`BlockBuilder`], infinitely producing blocks at the configured interval.
    ///
    /// Returns only if there was a fatal, unrecoverable error.
    ///
    /// Block production is sequential and consists of
    ///
    ///   1. Pulling the next set of batches from the mempool
    ///   2. Compiling these batches into the next block
    ///   3. Proving the block (this is simulated using random sleeps)
    ///   4. Committing the block to the store
    pub async fn run(
        mut self,
        mempool: SharedMempool,
        shutdown: CancellationToken,
    ) -> anyhow::Result<()> {
        let mut interval = tokio::time::interval(self.block_interval);
        // Skip missed ticks after a stall. Producing a block for each missed tick can push block
        // timestamps ahead of the validators' clocks.
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                () = shutdown.cancelled() => return Ok(()),
                _ = interval.tick() => {},
            }

            // Exit if a fatal error occurred.
            //
            // No need for error logging since this is handled inside the function.
            match self.build_block(&mempool).await {
                Err(err @ BuildBlockError::Desync { local_chain_tip, .. }) => {
                    return Err(err).with_context(|| {
                        format!("fatal error while building block {}", local_chain_tip.child())
                    });
                },
                Err(err @ BuildBlockError::MempoolPoisoned(_)) => {
                    return Err(err).context("fatal error while accessing mempool");
                },
                Err(_) | Ok(()) => {},
            }
        }
    }

    /// Selects and builds a block from the mempool. Rolls back the selection on failure.
    #[instrument(
        parent = None,
        name = "build_block",
    )]
    async fn build_block(&mut self, mempool: &SharedMempool) -> Result<(), BuildBlockError> {
        use futures::TryFutureExt;

        let validator_config_guard = Arc::clone(&self.validator_config.pending).lock_owned().await;
        let pending = *validator_config_guard;
        let selected = Self::select_block(mempool)?;
        let block_num = selected.block_number;
        miden_span_record!(block.number = block_num);
        async {
            let block = Self::prepare_block(
                &self.state,
                &self.processor,
                &self.validators,
                selected,
                pending,
                self.signature_collection_window,
                self.signature_request_timeout,
            )
            .await?;
            self.commit_block(mempool, block, validator_config_guard).await
        }
        .inspect_err(|err| Span::current().set_error(err))
        .or_else(|err| async {
            Self::rollback_block(mempool, block_num)?;
            Err(err)
        })
        .await
    }

    /// Builds a block from the selected batches and obtains validator signatures.
    #[instrument(name = "prepare_block", err)]
    pub(crate) async fn prepare_block(
        state: &State,
        processor: &crate::Processor,
        validators: &[ValidatorClient],
        selected: SelectedBlock,
        pending_quorum: Option<PendingValidatorQuorum>,
        signature_collection_window: Duration,
        signature_request_timeout: Duration,
    ) -> Result<BlockCommit, BuildBlockError> {
        use futures::TryFutureExt;

        let telemetry = selected.telemetry();
        miden_span_record!(
            block.number = telemetry.block_number,
            block.batch.count = telemetry.batches_count,
            block.batch.ids = telemetry.batch_ids,
            block.transaction.ids = telemetry.transaction_ids,
            block.transaction.count = telemetry.transactions_count
        );
        Self::get_block_inputs(state, selected)
            .inspect_ok(|inputs| {
                let telemetry = inputs.telemetry();
                miden_span_record!(
                    block.updated_account.count = telemetry.updated_accounts_count,
                    block.erased_note_proof.count = telemetry.erased_note_proofs_count
                );
            })
            .and_then(|inputs| Self::propose_block(inputs, pending_quorum))
            .inspect_ok(|proposed_block| {
                let telemetry = proposed_block_telemetry(&proposed_block.proposed_block);
                miden_span_record!(
                    block.nullifier.count = telemetry.nullifiers_count,
                    block.output_note.count = telemetry.output_notes_count,
                    block.batch.output_note.count = telemetry.batch_output_notes_count,
                    block.erased_note.count = telemetry.erased_notes_count
                );
            })
            .and_then(|proposed_block| {
                Self::build_and_validate_block(
                    state,
                    processor,
                    validators,
                    proposed_block,
                    signature_collection_window,
                    signature_request_timeout,
                )
            })
            .await
    }

    #[instrument(name = "select_block")]
    fn select_block(mempool: &SharedMempool) -> Result<SelectedBlock, BuildBlockError> {
        Ok(mempool.lock().map_err(BuildBlockError::MempoolPoisoned)?.select_block())
    }

    /// Fetches block inputs from the store for the [`SelectedBlock`].
    ///
    /// For a given set of batches, we need to get the following block inputs from the store:
    ///
    /// - Note inclusion proofs for unauthenticated notes (not required to be complete due to the
    ///   possibility of note erasure)
    /// - A chain MMR with:
    ///   - All blocks referenced by batches
    ///   - All blocks referenced by note inclusion proofs
    /// - Account witnesses for all accounts updated in the block
    /// - Nullifier witnesses for all nullifiers created in the block
    ///   - Due to note erasure the set of nullifiers the block creates it not necessarily equal to
    ///     the union of all nullifiers created in proven batches. However, since we don't yet know
    ///     which nullifiers the block will actually create, we fetch witnesses for all nullifiers
    ///     created by batches. If we knew that a certain note will be erased, we would not have to
    ///     supply a nullifier witness for it.
    #[instrument(name = "get_block_inputs", err)]
    async fn get_block_inputs(
        state: &State,
        selected_block: SelectedBlock,
    ) -> Result<BlockBatchesAndInputs, BuildBlockError> {
        let SelectedBlock { block_number, batches } = selected_block;

        let procedures = batches
            .iter()
            .flat_map(|batch| batch.code_patch().created_procedures())
            .collect();
        let batch_iter = batches.iter();

        let unauthenticated_notes_iter = batch_iter.clone().flat_map(|batch| {
            // Note: .cloned() shouldn't be necessary but not having it produces an odd lifetime
            // error in BlockProducer::serve. Not sure if there's a better fix. Error:
            // implementation of `FnOnce` is not general enough closure with signature
            // `fn(&InputNoteCommitment) -> miden_protocol::note::NoteId` must implement
            // `FnOnce<(&InputNoteCommitment,)>` ...but it actually implements
            // `FnOnce<(&InputNoteCommitment,)>`
            batch
                .input_notes()
                .iter()
                .cloned()
                .filter_map(|note| note.header().map(miden_protocol::note::NoteHeader::id))
        });
        let block_references_iter =
            batch_iter.clone().map(Deref::deref).map(ProvenBatch::reference_block_num);
        let account_ids_iter =
            batch_iter.clone().map(Deref::deref).flat_map(ProvenBatch::updated_accounts);
        let created_nullifiers_iter =
            batch_iter.map(Deref::deref).flat_map(ProvenBatch::created_nullifiers);

        let account_ids = account_ids_iter.collect::<Vec<_>>();
        let created_nullifiers = created_nullifiers_iter.collect::<Vec<_>>();
        let block_numbers: BTreeSet<_> = block_references_iter.collect();
        let note_ids: BTreeSet<_> = unauthenticated_notes_iter.collect();

        // The reference block is the chain tip, so its account and nullifier roots match the
        // witnesses read from the same view.
        let inputs = state
            .read(move |view| {
                let reference_block = view.block_num();
                let chain = read_chain_inputs(&view, reference_block, block_numbers, &note_ids)?;
                let account_witnesses = account_ids
                    .into_iter()
                    .map(|id| (id, view.account_tree().open_latest(id)))
                    .collect();
                // Block proposal checks whether each nullifier is spent.
                let nullifier_witnesses = created_nullifiers
                    .into_iter()
                    .map(|nullifier| (nullifier, view.nullifier_tree().open(&nullifier)))
                    .collect();
                let partial_code_tree = view.code_registry().partial_tree(&procedures)?;
                Ok::<_, StoreError>(BlockInputs::new(
                    chain.reference_block_header,
                    chain.partial_blockchain,
                    account_witnesses,
                    nullifier_witnesses,
                    chain.note_inclusion_proofs,
                    partial_code_tree,
                ))
            })
            .await
            .map_err(BuildBlockError::FetchBlockInputsFailed)?;

        // Check that the latest committed block in the store matches our expectations.
        //
        // Desync can occur since the mempool and store state are updated separately. For example,
        // the store may commit a block while the block builder rolls back its local mempool view
        // after a late failure.
        let store_chain_tip = inputs.prev_block_header().block_num();
        if store_chain_tip.child() != block_number {
            return Err(BuildBlockError::Desync {
                local_chain_tip: block_number
                    .parent()
                    .expect("block being built always has a parent"),
                store_chain_tip,
            });
        }

        Ok(BlockBatchesAndInputs { batches, inputs })
    }

    #[instrument(name = "propose_block", err)]
    async fn propose_block(
        batches_inputs: BlockBatchesAndInputs,
        pending_quorum: Option<PendingValidatorQuorum>,
    ) -> Result<ProposedBlockAndInputs, BuildBlockError> {
        let BlockBatchesAndInputs { batches, inputs } = batches_inputs;
        let block_inputs = inputs.clone();
        let batches = batches.into_iter().map(Arc::unwrap_or_clone).collect();

        let mut proposed_block =
            ProposedBlock::new(inputs, batches).map_err(BuildBlockError::ProposeBlockFailed)?;
        let block_num = proposed_block.block_num();
        if let Some(pending) =
            pending_quorum.filter(|pending| pending.activation_height.parent() == Some(block_num))
        {
            let keys = block_inputs.prev_block_header().validator_config().keys().to_vec();
            let config = ValidatorConfig::new(keys, pending.quorum).map_err(|err| {
                BuildBlockError::other(format!("invalid pending validator quorum: {err}"))
            })?;
            proposed_block = proposed_block.with_next_validator_config(config);
        }

        Ok(ProposedBlockAndInputs { proposed_block, block_inputs })
    }

    #[instrument(name = "validate_block", err)]
    async fn build_and_validate_block(
        state: &State,
        processor: &crate::Processor,
        validators: &[ValidatorClient],
        proposal: ProposedBlockAndInputs,
        signature_collection_window: Duration,
        signature_request_timeout: Duration,
    ) -> Result<BlockCommit, BuildBlockError> {
        let ProposedBlockAndInputs { proposed_block, block_inputs } = proposal;

        // Resolve the active configuration against the constructed header before requesting
        // signatures.
        let build_result = spawn_blocking_in_current_span({
            let proposed_block = proposed_block.clone();
            move || proposed_block.into_header_and_body()
        });
        let (header, body) = build_result
            .await
            .map_err(|err| BuildBlockError::other(format!("task join error: {err}")))?
            .map_err(BuildBlockError::ProposeBlockFailed)?;
        let commitment = header.protocol_config_commitment();
        let protocol_config = state
            .read(move |view| view.select_protocol_config(commitment))
            .await
            .map_err(|err: DatabaseError| BuildBlockError::other(err.to_string()))?
            .ok_or_else(|| {
                BuildBlockError::other(format!("protocol config {commitment} is missing"))
            })?;
        let request = SignBlockRequest {
            tx_batches: proposed_block.batches().clone(),
            block_header: header.clone(),
            block_inputs: block_inputs.clone(),
            protocol_config: Some(protocol_config),
        };
        processor.propose(
            header.block_num(),
            header.commitment(),
            Arc::clone(body.code_patch().mast()),
        );
        let parent_header = block_inputs.prev_block_header();
        let config = parent_header.validator_config();
        let mut responded = vec![false; validators.len()];
        let responses: FuturesUnordered<_> = validators
            .iter()
            .zip(&mut responded)
            .map(|(validator, responded)| {
                request_signature(validator, &request, config, signature_request_timeout)
                    .inspect(|_| *responded = true)
            })
            .collect();
        let signatures = collect_signatures(responses, config, signature_collection_window).await;
        for (validator, responded) in validators.iter().zip(responded) {
            if !responded {
                warn!(
                    "Stopped waiting for validator block signature after reaching quorum",
                    dependency.name = "validator",
                    dependency.endpoint = validator.endpoint(),
                    block.commitment = header.commitment()
                );
            }
        }
        let signatures = BlockSignatures::new(signatures)
            .map_err(|err| BuildBlockError::other(format!("invalid signature set: {err}")))?;

        // Verify the assembled signature set against the protocol's signing requirements.
        signatures
            .verify_against(header.commitment(), parent_header.validator_config())
            .map_err(BuildBlockError::InvalidSignature)?;

        let (ordered_batches, ..) = proposed_block.into_parts();

        // SAFETY: The header, body, and signatures are known to correspond to each other because
        // the header and body are derived from the proposed block and the signatures are verified
        // against the corresponding commitment.
        let signed_block = SignedBlock::new_unchecked(header, body, signatures);
        Ok(BlockCommit {
            ordered_batches,
            block_inputs,
            signed_block,
        })
    }

    #[instrument(name = "commit_block", err)]
    async fn commit_block(
        &mut self,
        mempool: &SharedMempool,
        block_commit: BlockCommit,
        validator_config_guard: ValidatorConfigGuard,
    ) -> Result<(), BuildBlockError> {
        let BlockCommit {
            ordered_batches,
            block_inputs,
            signed_block,
        } = block_commit;
        let header = signed_block.header().clone();
        let num_transactions = signed_block
            .body()
            .transactions()
            .iter()
            .map(|batch| batch.as_slice().len())
            .sum::<usize>();

        miden_span_record!(
            block.number = header.block_num(),
            block.commitment = header.commitment(),
            block.transaction.count = num_transactions
        );

        if num_transactions > 0 {
            debug!("Included transactions", block.transaction.count = num_transactions);
        }

        self.block_writer
            .apply_sequencer_block(
                ordered_batches,
                block_inputs,
                signed_block,
                validator_config_guard,
            )
            .await
            .map_err(StoreError::ApplyBlockFailed)
            .map_err(BuildBlockError::StoreApplyBlockFailed)?;

        mempool.lock().map_err(BuildBlockError::MempoolPoisoned)?.commit_block(&header);

        Ok(())
    }

    #[instrument(name = "rollback_block")]
    fn rollback_block(mempool: &SharedMempool, block: BlockNumber) -> Result<(), BuildBlockError> {
        mempool.lock().map_err(BuildBlockError::MempoolPoisoned)?.rollback_block(block);
        Ok(())
    }
}

/// Requests one signature and identifies its signer in the parent validator configuration.
async fn request_signature(
    validator: &ValidatorClient,
    request: &SignBlockRequest,
    config: &ValidatorConfig,
    request_timeout: Duration,
) -> Option<(usize, Signature)> {
    let commitment = request.block_header.commitment();
    let response = validator
        .request_block_signature(request, request_timeout)
        .await
        .map_err(anyhow::Error::from)
        .and_then(|response| {
            ensure!(
                response.block_commitment == commitment,
                "validator signed block {} instead of {}",
                response.block_commitment,
                commitment
            );
            let signer = config
                .keys()
                .iter()
                .position(|key| key == &response.public_key)
                .context("signing key is not in the parent validator set")?;
            ensure!(
                response.signature.verify(commitment, &response.public_key),
                "invalid block signature"
            );
            Ok((signer, response))
        });
    match response {
        Ok((signer, response)) => {
            debug!(
                "Validator signed block",
                dependency.name = "validator",
                dependency.endpoint = validator.endpoint(),
                validator.signer = response.public_key.to_string(),
                block.commitment = commitment
            );
            Some((signer, response.signature))
        },
        Err(error) => {
            warn!(
                error,
                "Validator did not provide a valid block signature",
                dependency.name = "validator",
                dependency.endpoint = validator.endpoint()
            );
            None
        },
    }
}

/// Collects distinct signatures until all signers respond or the window closes with quorum.
async fn collect_signatures(
    mut responses: impl Stream<Item = Option<(usize, Signature)>> + Unpin,
    config: &ValidatorConfig,
    window: Duration,
) -> Vec<ValidatorSignature> {
    let deadline = tokio::time::sleep(window);
    tokio::pin!(deadline);
    let mut signatures = BTreeMap::new();
    while signatures.len() < config.keys().len() {
        tokio::select! {
            // Include replies already ready at the deadline. Each endpoint yields at most once.
            biased;
            response = responses.next() => match response {
                Some(Some((signer, signature))) => {
                    signatures.entry(signer).or_insert(signature);
                },
                Some(None) => {},
                None => break,
            },
            () = &mut deadline, if signatures.len() >= usize::from(config.quorum()) => break,
        }
    }
    signatures
        .into_iter()
        .map(|(index, signature)| ValidatorSignature::new(config.keys()[index].clone(), signature))
        .collect()
}

/// A wrapper around batches selected for inlucion in a block, primarily used to be able to inject
/// telemetry in-between the selection and fetching the required [`BlockInputs`].
#[derive(Clone, Debug, PartialEq)]
pub struct SelectedBlock {
    pub block_number: BlockNumber,
    pub batches: Vec<Arc<ProvenBatch>>,
}

struct SelectedBlockTelemetry {
    block_number: BlockNumber,
    batches_count: usize,
    batch_ids: Vec<miden_protocol::batch::BatchId>,
    transaction_ids: Vec<miden_protocol::transaction::TransactionId>,
    transactions_count: usize,
}

impl SelectedBlock {
    fn telemetry(&self) -> SelectedBlockTelemetry {
        // Accumulate all telemetry based on batches.
        let (batch_ids, tx_ids, tx_count) = self.batches.iter().fold(
            (Vec::new(), Vec::new(), 0),
            |(mut batch_ids, mut tx_ids, tx_count), batch| {
                let tx_count = tx_count + batch.transactions().as_slice().len();
                tx_ids.extend(batch.transactions().as_slice().iter().map(TransactionHeader::id));
                batch_ids.push(batch.id());
                (batch_ids, tx_ids, tx_count)
            },
        );
        SelectedBlockTelemetry {
            block_number: self.block_number,
            batches_count: self.batches.len(),
            batch_ids,
            transaction_ids: tx_ids,
            transactions_count: tx_count,
        }
    }
}

/// A wrapper around the inputs needed to build a [`ProposedBlock`], primarily used to be able to
/// inject telemetry in-between fetching block inputs and proposing the block.
struct BlockBatchesAndInputs {
    batches: Vec<Arc<ProvenBatch>>,
    inputs: BlockInputs,
}

/// A proposed block bundled with the exact inputs used to construct it.
struct ProposedBlockAndInputs {
    proposed_block: ProposedBlock,
    block_inputs: BlockInputs,
}

/// Data needed to commit a signed block and persist its proving inputs.
pub(crate) struct BlockCommit {
    pub(crate) ordered_batches: OrderedBatches,
    pub(crate) block_inputs: BlockInputs,
    pub(crate) signed_block: SignedBlock,
}

struct BlockInputsTelemetry {
    updated_accounts_count: usize,
    erased_note_proofs_count: usize,
}

impl BlockBatchesAndInputs {
    fn telemetry(&self) -> BlockInputsTelemetry {
        BlockInputsTelemetry {
            updated_accounts_count: self.inputs.account_witnesses().len(),
            erased_note_proofs_count: self.inputs.unauthenticated_note_proofs().len(),
        }
    }
}

#[expect(clippy::struct_field_names)]
struct ProposedBlockTelemetry {
    nullifiers_count: usize,
    output_notes_count: usize,
    batch_output_notes_count: usize,
    erased_notes_count: usize,
}

/// Extract the input and output note related telemetry. We do this here since this is the earliest
/// point we can observe it after note erasure was done.
fn proposed_block_telemetry(block: &ProposedBlock) -> ProposedBlockTelemetry {
    let num_block_created_notes: usize = block.output_note_batches().iter().map(Vec::len).sum();
    let num_batch_created_notes = block.batches().num_created_notes();

    let num_erased_notes = num_batch_created_notes
        .checked_sub(num_block_created_notes)
        .expect("all batches in the block should not create fewer notes than the block itself");

    ProposedBlockTelemetry {
        nullifiers_count: block.created_nullifiers().len(),
        output_notes_count: num_block_created_notes,
        batch_output_notes_count: num_batch_created_notes,
        erased_notes_count: num_erased_notes,
    }
}
