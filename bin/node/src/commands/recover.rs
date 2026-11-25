//! Recovers blocks and their proving inputs from validator backups.
//!
//! Recovery repairs gaps in the retained chain's proving inputs before extending its tip one block at a time.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use miden_node_proto::clients::{Builder, ValidatorClient};
use miden_node_proto::domain::protocol_config::ensure_protocol_config_is_present_and_matches_header;
use miden_node_proto::generated::miden::validator::v1::BlockSubscriptionResponse;
use miden_node_proto::{BlockProofRequest, DecodeMessageExt};
use miden_node_store::{BlockWriter, ProofWriter, State, WriterTask};
use miden_node_tracing::{info, warn};
use miden_node_utils::shutdown::CancellationToken;
use miden_protocol::Word;
use miden_protocol::block::{
    BlockHeader,
    BlockNumber,
    BlockSignatures,
    SignedBlock,
    ValidatorConfig,
    ValidatorSignature,
};
use miden_protocol::protocol_config::ProtocolConfig;
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use url::Url;

use super::ENV_DATA_DIRECTORY;
use super::store::StoreOptions;

// RECOVER
// ================================================================================================

/// Capacity of the channels connecting the recovery pipeline's stages, bounding the number of
/// blocks buffered in memory while keeping every stage busy.
const BLOCK_CHANNEL_CAPACITY: usize = 16;

/// A recovered block with any protocol configuration and proving request supplied by validators.
#[derive(Debug)]
struct RecoveredBlock {
    block: SignedBlock,
    protocol_config: Option<ProtocolConfig>,
    proving_inputs: Option<BlockProofRequest>,
}

/// A validator backup stream and the inclusive height through which recovery can read it.
struct BackupStream {
    endpoint: Url,
    last_height: u32,
    entries: mpsc::Receiver<anyhow::Result<RecoveredBlock>>,
}

/// Tracks the active protocol configuration commitment for one validator stream.
#[derive(Default)]
struct ProtocolConfigStreamState {
    commitment: Option<Word>,
}

impl ProtocolConfigStreamState {
    /// Requires a full configuration on the first block of each subscription and whenever its
    /// commitment changes. Intervening blocks may omit the repeated configuration.
    fn accept(&mut self, commitment: Word, supplied: bool) -> anyhow::Result<()> {
        match self.commitment {
            None if !supplied => anyhow::bail!("stream is missing its baseline protocol config"),
            Some(previous) if previous != commitment && !supplied => {
                anyhow::bail!("stream is missing its changed protocol config")
            },
            _ => {},
        }
        self.commitment = Some(commitment);
        Ok(())
    }
}

#[derive(clap::Args, Clone, Debug)]
pub struct RecoverCommand {
    #[command(flatten)]
    grpc: miden_node_utils::clap::GrpcMessageSizeOptions,
    /// Directory containing the node's local data storage.
    #[arg(long, env = ENV_DATA_DIRECTORY, value_name = "DIR")]
    data_directory: PathBuf,

    /// The validator service gRPC URLs to recover blocks from.
    ///
    /// Repeat for each backup source. Recovering a new block requires a quorum of signatures from the
    /// parent validator set and one matching proving request. The environment variable accepts
    /// a comma-separated list.
    #[arg(
        long = "validator.url",
        env = "MIDEN_NODE_VALIDATOR_URL",
        value_name = "URL",
        value_delimiter = ',',
        required = true
    )]
    validator_urls: Vec<Url>,

    /// Prove all committed blocks after restoring their inputs, without starting block production.
    #[arg(long)]
    prove: bool,

    #[command(flatten)]
    block_prover: super::block_producer::BlockProverOptions,

    #[command(flatten)]
    store: StoreOptions,
}

impl RecoverCommand {
    /// Restores the store and, when requested, proves the pending blocks using the recovered
    /// inputs.
    pub async fn handle(self, shutdown: CancellationToken) -> anyhow::Result<()> {
        let (state, mut block_writer, mut proof_writer, writer_task) = self.load_state().await?;
        let result = async {
            let validators = self
                .validator_urls
                .iter()
                .map(|url| {
                    Ok((
                        url.clone(),
                        Self::validator_client(url, self.grpc.max_decoding_message_size.get())?,
                    ))
                })
                .collect::<anyhow::Result<Vec<_>>>()?;
            recover_from_validators(&state, &mut block_writer, validators, shutdown.clone())
                .await?;
            if self.prove {
                miden_node_block_producer::prove_pending_blocks(
                    &state,
                    &mut proof_writer,
                    self.block_prover.url,
                    self.grpc.max_decoding_message_size.get(),
                    shutdown,
                )
                .await?;
                info!(target: "miden::proving::blocks", "Recovery proving complete",
                    block.number = state.proven_tip(), tip.number = state.committed_tip());
            } else {
                info!(
                    "Recovered inputs are ready for proving",
                    block.number = state.proven_tip(),
                    tip.number = state.committed_tip(),
                    sync.block_gap = state.committed_tip().as_u32() - state.proven_tip().as_u32()
                );
            }
            Ok(())
        }
        .await;
        // Accepted writes finish before recovery returns, including on failure or shutdown.
        drop(proof_writer);
        block_writer.stop(writer_task).await;
        result
    }

    /// Opens the existing store for recovery and starts its block and proof writers.
    async fn load_state(
        &self,
    ) -> anyhow::Result<(Arc<State>, BlockWriter, ProofWriter, WriterTask)> {
        let loaded = State::load_with_database_options(
            &self.data_directory,
            self.store.storage.clone().into(),
            self.store.sqlite.database_options(),
        )
        .await
        .context("failed to load state")?;

        // The writer uses a separate cancellation token so recovery cancellation cannot interrupt
        // accepted writes.
        let (state, block_writer, proof_writer, writer_task) =
            loaded.start(CancellationToken::new());
        Ok((state, block_writer, proof_writer, writer_task))
    }

    /// Builds a lazy client so discovery can handle each backup's connection failures
    /// independently.
    fn validator_client(
        url: &Url,
        max_decoding_message_size: usize,
    ) -> anyhow::Result<ValidatorClient> {
        Ok(Builder::new(url.clone())
            .max_decoding_message_size(max_decoding_message_size)
            .with_tls()?
            .with_timeout(Duration::from_secs(5))
            .without_metadata_version()
            .without_metadata_genesis()
            .with_otel_context_injection()
            .connect_lazy::<ValidatorClient>())
    }
}

/// Restores the unambiguous prefix verified from the configured backups.
async fn recover_from_validators(
    state: &State,
    writer: &mut BlockWriter,
    validators: Vec<(Url, ValidatorClient)>,
    shutdown: CancellationToken,
) -> anyhow::Result<()> {
    tokio::select! {
        _ = shutdown.cancelled() => anyhow::bail!("recovery cancelled"),
        result = Box::pin(restore(state, writer, validators)) => result?,
    }
    // Report the tip actually restored. A backup can advertise blocks beyond the last height with
    // both a quorum and usable proving inputs.
    let tip_num = state.committed_tip();
    let tip = state
        .read(move |view| view.tx.select_block_header(tip_num))
        .await?
        .context("missing recovered tip")?;
    info!(
        "Block and proving input recovery complete",
        tip.number = tip.block_num(),
        block.commitment = tip.commitment()
    );
    Ok(())
}

/// Determines the recovery range from the available backup tips and the local proving input gaps.
async fn restore(
    state: &State,
    writer: &mut BlockWriter,
    validators: Vec<(Url, ValidatorClient)>,
) -> anyhow::Result<()> {
    let (available, unknown) = sources::discover(validators).await?;
    let target = available.iter().map(|(_, _, tip)| *tip).max();
    let start = inputs::recovery_start(state, target.unwrap_or(0).into()).await;
    // Include unreachable sources in the recovery report even if no usable range was found.
    let first_unread =
        start.as_ref().ok().copied().flatten().map_or_else(
            || state.committed_tip().as_u32().saturating_add(1),
            |height| height.as_u32(),
        );
    for (url, error) in unknown {
        warn!(
            error,
            "Backup status unavailable",
            sync.block_source.endpoint = url.as_str(),
            block.from = first_unread
        );
    }
    let target = target.context("no usable validator backup status")?;
    let Some(start) = start? else { return Ok(()) };
    restore_range(state, writer, available, start, target).await
}

/// Repairs retained inputs and restores the unambiguous continuation in the advertised range.
async fn restore_range(
    state: &State,
    writer: &mut BlockWriter,
    available: Vec<(Url, ValidatorClient, u32)>,
    start: BlockNumber,
    target: u32,
) -> anyhow::Result<()> {
    let retained = state.committed_tip();
    let mut parent = state
        .read(move |view| view.tx.select_block_header(retained))
        .await?
        .context("missing recovery parent")?;
    let mut workers = JoinSet::new();
    let mut streams = Vec::new();
    for (url, client, tip) in available {
        let (tx, entries) = mpsc::channel(BLOCK_CHANNEL_CAPACITY);
        workers.spawn(sources::read(client, url.clone(), start.as_u32(), tip, tx));
        streams.push(BackupStream { endpoint: url, last_height: tip, entries });
    }
    let mut progressed = false;
    for height in start.as_u32()..=target {
        // Account for every backup covering this height before choosing candidates. Signatures and
        // proving inputs for the same block can come from different validators.
        let mut groups = BTreeMap::<_, Vec<_>>::new();
        for stream in &mut streams {
            if height > stream.last_height {
                continue;
            }
            match stream.entries.recv().await.context("backup worker stopped unexpectedly")? {
                Ok(entry) => groups
                    .entry(entry.block.header().commitment())
                    .or_default()
                    .push((stream.endpoint.clone(), entry)),
                Err(error) => {
                    warn!(
                        error,
                        "Backup incomplete",
                        sync.block_source.endpoint = stream.endpoint.as_str(),
                        block.from = height
                    );
                    // The reader exhausted its retries at this height. Its earlier entries remain
                    // usable.
                    stream.last_height = height - 1;
                },
            }
        }

        // The retained chain fixes the block ID at these heights. Only its proving inputs may need
        // repair.
        if height <= retained.as_u32() {
            inputs::repair_retained(state, writer, height.into(), groups).await?;
            progressed = true;
            continue;
        }

        let local_inputs = inputs::load_local_inputs(state, height.into()).await?;
        let Some(recovered) = recover_child(groups, &parent, local_inputs.as_ref(), progressed)?
        else {
            break;
        };
        parent = recovered.block.header().clone();
        inputs::apply_recovered(state, writer, recovered, local_inputs.as_ref()).await?;
        progressed = true;
    }
    Ok(())
}

/// Selects the unique quorum-signed child before reconstructing its proving inputs.
fn recover_child(
    groups: BTreeMap<Word, Vec<(Url, RecoveredBlock)>>,
    parent: &BlockHeader,
    local_inputs: Option<&BlockProofRequest>,
    progressed: bool,
) -> anyhow::Result<Option<RecoveredBlock>> {
    let height = parent.block_num().child().as_u32();
    let mut candidate: Option<(Word, _, _)> = None;
    let mut only_partial_quorums = !groups.is_empty();
    for (id, entries) in groups {
        if entries[0].1.block.header().prev_block_commitment() != parent.commitment() {
            only_partial_quorums = false;
            continue;
        }
        match verify_quorum(&entries, parent) {
            Ok(signatures) => {
                if let Some((other, ..)) = candidate {
                    anyhow::bail!(
                        "conflicting quorum-signed blocks at height {height}: {other} and {id}; recovery stopped at common parent {} ({})",
                        parent.block_num(),
                        parent.commitment()
                    );
                }
                candidate = Some((id, entries, signatures));
            },
            Err(error) => {
                // A partial quorum alone permits stopping at the initial tip only when the backups
                // have everything else needed to restore the block.
                if !progressed && only_partial_quorums {
                    only_partial_quorums = error
                        .downcast_ref::<InsufficientSignatures>()
                        .is_some_and(|e| e.actual > 0)
                        && entries.iter().any(|(_, entry)| {
                            local_inputs
                                .into_iter()
                                .chain(entry.proving_inputs.as_ref())
                                .any(|request| request.validate_against(&entry.block).is_ok())
                        });
                }
                warn!(error, "Invalid backup quorum", block.number = height, block.commitment = id);
            },
        }
    }

    let Some((_, entries, signatures)) = candidate else {
        anyhow::ensure!(
            progressed || only_partial_quorums,
            "no recoverable block at height {height}"
        );
        warn!("No recoverable continuation", block.number = height);
        return Ok(None);
    };
    let recovered = match reconstruct(entries, signatures, parent, local_inputs) {
        Ok(recovered) => recovered,
        Err(error) if progressed => {
            warn!(error, "No recoverable continuation", block.number = height);
            return Ok(None);
        },
        Err(error) => {
            return Err(error.context(format!("no recoverable block at height {height}")));
        },
    };
    Ok(Some(recovered))
}

/// Decodes a validator backup, retaining its signatures even if its proving request is malformed.
fn decode_entry(event: BlockSubscriptionResponse, source: &Url) -> anyhow::Result<RecoveredBlock> {
    // SAFETY: Backups can carry partial signatures. The recovery reader authenticates the
    // reconstructed block against its parent before forwarding it to the writer.
    let block: SignedBlock =
        event.block.context("missing backup block")?.decode_and_build_unchecked()?;
    let protocol_config = event
        .protocol_config
        .map(|c| ensure_protocol_config_is_present_and_matches_header(Some(c), block.header()))
        .transpose()?;
    let proving_inputs = match event
        .proving_inputs
        .map(DecodeMessageExt::decode_and_build_unchecked)
        .transpose()
    {
        Err(error) => {
            warn!(
                error,
                "Malformed backup proving inputs",
                sync.block_source.endpoint = source.as_str(),
                block.number = block.header().block_num()
            );
            None
        },
        Ok(request) => request,
    };
    Ok(RecoveredBlock { block, protocol_config, proving_inputs })
}

/// Authenticates a candidate header before proving-input availability can affect fork detection.
fn verify_quorum(
    entries: &[(Url, RecoveredBlock)],
    parent: &BlockHeader,
) -> anyhow::Result<BlockSignatures> {
    let header = entries[0].1.block.header();
    let contributions = entries
        .iter()
        .map(|(url, entry)| (url.clone(), entry.block.signatures().as_slice().to_vec()))
        .collect();
    coalesce_signatures(contributions, header.commitment(), parent.validator_config())
}

/// Assembles a candidate from backup copies and verifies it against its reachable parent.
///
/// Any backup can contribute signatures. One proving request that reconstructs the same header
/// and body is enough, even when the other validators learned the block through catch-up.
fn reconstruct(
    entries: Vec<(Url, RecoveredBlock)>,
    signatures: BlockSignatures,
    parent: &BlockHeader,
    local_inputs: Option<&BlockProofRequest>,
) -> anyhow::Result<RecoveredBlock> {
    let mut config = None;
    let mut payload = None;
    for (url, entry) in entries {
        let RecoveredBlock { block, protocol_config, proving_inputs } = entry;
        if let Some(supplied) = protocol_config {
            anyhow::ensure!(
                supplied.to_commitment() == block.header().protocol_config_commitment(),
                "validator {url} served a protocol config which diverges from the block header"
            );
            config = Some(supplied);
        }
        // A matching local request is already durable, even if its block was never committed.
        if local_inputs.is_some_and(|request| request.validate_against(&block).is_ok()) {
            payload = Some((block, None));
        } else if let Some(request) = proving_inputs {
            match request.validate_against(&block) {
                Ok(()) => {
                    payload.get_or_insert((block, Some(request)));
                },
                Err(error) => warn!(
                    error,
                    "Invalid backup proving inputs",
                    sync.block_source.endpoint = url.as_str(),
                    block.number = block.header().block_num()
                ),
            }
        }
    }
    let (block, proving_inputs) =
        payload.context("no valid proving inputs for backup candidate")?;
    let (header, body, _) = block.into_parts();
    let block = SignedBlock::new_unchecked(header, body, signatures);
    block.validate(Some(parent)).context("coalesced block failed validation")?;
    Ok(RecoveredBlock {
        block,
        protocol_config: config,
        proving_inputs,
    })
}

/// Collects one valid signature per authorized signer and checks the parent's quorum. Overlapping
/// backups may supply the same signer's signature more than once.
fn coalesce_signatures(
    signatures: Vec<(Url, Vec<ValidatorSignature>)>,
    block_commitment: Word,
    validator_config: &ValidatorConfig,
) -> anyhow::Result<BlockSignatures> {
    let quorum = usize::from(validator_config.quorum());
    // Index by position in the parent's validator set so copied signatures count once and the
    // resulting quorum is emitted in validator-key order.
    let mut distinct = BTreeMap::new();
    for (url, contributions) in signatures {
        for signature in contributions {
            if let Some(index) = validator_config.keys().iter().position(|key| {
                key == signature.public_key() && signature.signature().verify(block_commitment, key)
            }) {
                distinct.entry(index).or_insert(signature);
            } else {
                warn!(
                    "Invalid backup block signature",
                    sync.block_source.endpoint = url.as_str(),
                    block.commitment = block_commitment
                );
            }
        }
    }
    if distinct.len() < quorum {
        return Err(InsufficientSignatures {
            block_commitment,
            actual: distinct.len(),
            quorum,
        }
        .into());
    }
    Ok(BlockSignatures::new(distinct.into_values().take(quorum).collect())?)
}

/// Records how many authorized signers a candidate has. Recovery uses a nonzero count to
/// distinguish a partially signed child from a candidate with no valid signatures.
#[derive(Debug, thiserror::Error)]
#[error(
    "only {actual} distinct validator signatures for block {block_commitment}, quorum requires {quorum}"
)]
struct InsufficientSignatures {
    block_commitment: Word,
    actual: usize,
    quorum: usize,
}

mod inputs;
mod sources;

#[cfg(test)]
mod tests;
