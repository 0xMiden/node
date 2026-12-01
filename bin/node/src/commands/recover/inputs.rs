//! Restores proving inputs for committed, unproven blocks and blocks recovered from validators.

use anyhow::Context;
use miden_node_proto::BlockProofRequest;
use miden_node_store::{BlockWriter, State};
use miden_node_tracing::warn;
use miden_protocol::block::{BlockNumber, SignedBlock};

use super::RecoveredBlock;

/// Loads a local proving request and checks that it reconstructs the supplied block.
///
/// Missing, corrupt, or mismatched requests return `None` so recovery can replace them. Other
/// filesystem errors propagate to avoid hiding inaccessible storage.
pub(super) async fn load_valid_local_inputs(
    state: &State,
    block: &SignedBlock,
) -> anyhow::Result<Option<BlockProofRequest>> {
    let height = block.header().block_num();
    let Some(request) = load_local_inputs(state, height).await? else {
        return Ok(None);
    };
    if let Err(error) = request.validate_against(block) {
        warn!(error, "Local proving inputs require recovery", block.number = height);
        return Ok(None);
    }
    Ok(Some(request))
}

/// Reads the proving request at a height. The caller must match it to a block before use.
pub(super) async fn load_local_inputs(
    state: &State,
    height: BlockNumber,
) -> anyhow::Result<Option<BlockProofRequest>> {
    let Some(bytes) = state.load_proving_inputs(height).await? else {
        return Ok(None);
    };
    match miden_node_persistence::decode(&bytes) {
        Ok(request) => Ok(Some(request)),
        Err(error) => {
            warn!(error, "Local proving inputs require recovery", block.number = height);
            Ok(None)
        },
    }
}

/// Finds the first block that needs recovery of its proving inputs or the block itself.
///
/// Missing or invalid inputs above the validators' recovery target cause an error before recovery
/// writes begin, since validator backups cannot repair them.
pub(super) async fn recovery_start(
    state: &State,
    target: BlockNumber,
) -> anyhow::Result<Option<BlockNumber>> {
    let committed = state.committed_tip();
    let mut first_gap = None;
    // Remember the earliest repairable gap but finish the scan: a later gap may be beyond every
    // backup, in which case starting recovery here would only partially repair the store.
    for raw in u64::from(state.proven_tip().as_u32()) + 1..=u64::from(committed.as_u32()) {
        let height = BlockNumber::from(u32::try_from(raw)?);
        let bytes = state
            .load_block(height)
            .await?
            .context("committed block missing from storage")?;
        let block = miden_node_persistence::decode::<SignedBlock>(&bytes)?;
        if load_valid_local_inputs(state, &block).await?.is_none() {
            anyhow::ensure!(
                height <= target,
                "missing proving inputs for block {height} exceed validator recovery tip {target}"
            );
            first_gap.get_or_insert(height);
        }
    }
    if let Some(first) = first_gap {
        return Ok(Some(first));
    }
    Ok((committed < target).then(|| committed.child()))
}

/// Repairs an existing block's inputs or saves inputs before committing a new block.
///
/// Recovery preserves valid local input files and rejects blocks that differ from the local chain.
/// Supplied proving requests must reconstruct the recovered block even when local inputs are valid.
pub(super) async fn apply_recovered(
    state: &State,
    writer: &mut BlockWriter,
    recovered: RecoveredBlock,
    local_inputs: Option<&BlockProofRequest>,
) -> anyhow::Result<()> {
    let height = recovered.block.header().block_num();
    let is_existing = height <= state.committed_tip();
    let local = if is_existing {
        let bytes = state.load_block(height).await?.context("local committed block is missing")?;
        Some(miden_node_persistence::decode::<SignedBlock>(&bytes)?)
    } else {
        None
    };
    // Different subsets of validators can sign the same block. The header and body determine
    // whether these inputs belong to the retained chain.
    if let Some(local) = &local {
        anyhow::ensure!(
            local.header() == recovered.block.header() && local.body() == recovered.block.body(),
            "validator block {height} diverges from the local committed block"
        );
    }
    if let Some(request) = &recovered.proving_inputs {
        request.validate_against(&recovered.block)?;
    }
    let has_local_inputs = if let Some(local) = &local {
        load_valid_local_inputs(state, local).await?.is_some()
    } else {
        local_inputs.is_some_and(|request| request.validate_against(&recovered.block).is_ok())
    };
    if !has_local_inputs {
        let request = recovered.proving_inputs.context(format!(
            "no proving inputs available for block {height}; restore original sequencer inputs or sync an existing proof before promotion",
        ))?;
        // Make the request durable before advancing the committed tip so an interrupted restore
        // leaves the new block ready for proving.
        writer.save_proving_inputs(height, &request).await?;
    }
    if !is_existing {
        writer.apply_block(recovered.block, recovered.protocol_config).await?;
    }
    Ok(())
}

/// Repairs a retained block using its locally authenticated body and a matching proving request.
///
/// The committed block already fixes the branch, so a single matching backup can repair its
/// inputs even when the other backups are unavailable or contain a sibling.
pub(super) async fn repair_retained(
    state: &State,
    writer: &mut BlockWriter,
    height: BlockNumber,
    mut groups: std::collections::BTreeMap<miden_protocol::Word, Vec<(url::Url, RecoveredBlock)>>,
) -> anyhow::Result<()> {
    let bytes = state.load_block(height).await?.context("missing retained block")?;
    let local: SignedBlock = miden_node_persistence::decode(&bytes)?;
    if load_valid_local_inputs(state, &local).await?.is_some() {
        return Ok(());
    }
    for (url, candidate) in groups.remove(&local.header().commitment()).unwrap_or_default() {
        if let Some(request) = candidate.proving_inputs {
            match request.validate_against(&local) {
                Ok(()) => {
                    writer.save_proving_inputs(height, &request).await?;
                    return Ok(());
                },
                Err(error) => warn!(
                    error,
                    "Invalid backup proving inputs",
                    block.number = height,
                    sync.block_source.endpoint = url.as_str()
                ),
            }
        }
    }
    anyhow::bail!("unable to repair retained block {height}")
}
