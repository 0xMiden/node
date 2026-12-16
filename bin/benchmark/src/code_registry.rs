use std::fmt::Write;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use miden_node_code_registry::{CodePatchReader, CodeRegistry, CommittedCodePatch};
use miden_node_db::sqlite::{DbReader, WriteTx};
use miden_node_db::{Connection, DatabaseError, sqlite};
use miden_protocol::Word;
use miden_protocol::block::code_tree::{CodeTree, CodeTreeRoot};
use miden_protocol::block::{BlockCodePatch, BlockHeader, BlockNumber};
use miden_protocol::crypto::merkle::smt::Smt;
use miden_protocol::testing::assembler::assemble_test_package;

struct PatchReader(DbReader);

impl CodePatchReader for PatchReader {
    type Error = DatabaseError;

    async fn find_code_patch_height(
        &self,
        root: CodeTreeRoot,
    ) -> Result<Option<BlockNumber>, Self::Error> {
        self.0
            .read("find code patch height", move |tx| {
                Ok(tx
                    .query(
                        "SELECT block_num FROM block_code_patches WHERE code_tree_root = ?1
                         ORDER BY block_num DESC LIMIT 1",
                        &[&root.as_word()],
                        |row| row.get(0),
                    )?
                    .into_iter()
                    .next())
            })
            .await
    }

    async fn next_patch_chunk(
        &self,
        next_block: u64,
        limit: u32,
    ) -> Result<Vec<CommittedCodePatch>, Self::Error> {
        let next_block = i64::try_from(next_block).unwrap_or(i64::MAX);
        self.0
            .read("read code patches", move |tx| {
                tx.query(
                    "SELECT block_num, code_tree_root, patch FROM block_code_patches
                     WHERE block_num >= ?1 ORDER BY block_num LIMIT ?2",
                    &[&next_block, &limit],
                    |row| {
                        Ok(CommittedCodePatch {
                            block_num: row.get(0)?,
                            root: CodeTreeRoot::from_raw(row.get::<Word>(1)?),
                            patch: row.get(2)?,
                        })
                    },
                )
            })
            .await
    }
}

pub async fn run(patches: u32, procedures_per_patch: u32, procedure_size: u32) -> Result<()> {
    let dir = tempfile::tempdir()?;
    let db_path = dir.path().join("patches.sqlite3");
    Connection::open(&db_path)?.execute_batch(
        "CREATE TABLE block_code_patches (
            block_num INTEGER PRIMARY KEY,
            code_tree_root BLOB NOT NULL,
            patch BLOB NOT NULL
        ) STRICT;
        CREATE INDEX block_code_patches_by_root
            ON block_code_patches (code_tree_root, block_num DESC);",
    )?;
    let (writer, reader) = sqlite::open(&db_path)?;
    let checkpoint_path = dir.path().join("registry.checkpoint");
    let stale_path = dir.path().join("stale.checkpoint");
    let checkpoint_height = patches - patches / 10;
    let (root, updates) = writer
        .write("populate registry benchmark", {
            let checkpoint_path = checkpoint_path.clone();
            let stale_path = stale_path.clone();
            move |tx| {
                populate(
                    tx,
                    patches,
                    procedures_per_patch,
                    procedure_size,
                    checkpoint_height,
                    &checkpoint_path,
                    &stale_path,
                )
            }
        })
        .await?;
    let forest_bytes = fs_err::metadata(&checkpoint_path)?.len();
    let tip = tip_header(patches, root);
    let reader = PatchReader(reader);

    println!(
        "{patches} patches, {procedures_per_patch} procedures per patch, {forest_bytes} checkpoint bytes"
    );
    let mut sorted = updates.clone();
    sorted.sort_unstable();
    println!(
        "Live update with a pinned snapshot in ms | first {:.3} | last {:.3} | p50 {:.3} | p95 {:.3}",
        milliseconds(updates[0]),
        milliseconds(updates[updates.len() - 1]),
        milliseconds(sorted[(sorted.len() - 1) / 2]),
        milliseconds(sorted[(sorted.len() - 1) * 95 / 100]),
    );

    for (path, after) in [
        (dir.path().join("missing.checkpoint"), 0),
        (stale_path, checkpoint_height),
        (checkpoint_path, patches),
    ] {
        let start = Instant::now();
        let restored = CodeRegistry::restore(&path, &reader, &tip).await?;
        anyhow::ensure!(restored.root() == root, "restored the wrong code root");
        println!(
            "Startup with {} non-empty patches to replay | {:.3} ms",
            patches - after,
            milliseconds(start.elapsed()),
        );
    }
    Ok(())
}

fn populate(
    tx: &WriteTx<'_>,
    patches: u32,
    procedures_per_patch: u32,
    procedure_size: u32,
    checkpoint_height: u32,
    checkpoint_path: &Path,
    stale_path: &Path,
) -> Result<(CodeTreeRoot, Vec<Duration>)> {
    let mut tree = CodeTree::<Smt>::default();
    let mut registry = Arc::new(CodeRegistry::default());
    let mut updates = Vec::with_capacity(patches as usize);
    insert(tx, BlockNumber::GENESIS, tree.root(), &BlockCodePatch::default())?;
    for height in 1..=patches {
        let mut source = String::new();
        for index in 0..procedures_per_patch {
            let tag = u64::from(height) * u64::from(procedures_per_patch) + u64::from(index);
            write!(source, "pub proc p{index} push.{tag} drop")?;
            for value in 1..procedure_size {
                write!(source, " push.{value} drop")?;
            }
            writeln!(source, " end")?;
        }
        let package = assemble_test_package("registry-benchmark", "bench::registry", &source);
        let patch = BlockCodePatch::new(package.mast_forest().clone())
            .with_context(|| format!("invalid fixture patch at block {height}"))?;
        let mutations = tree.compute_mutations(patch.created_procedures())?;
        tree.apply_mutations(mutations)?;

        // A published chain snapshot keeps the previous registry alive during a live update.
        let previous_snapshot = Arc::clone(&registry);
        let start = Instant::now();
        registry.apply_patch(height.into(), &patch, tree.root())?;
        updates.push(start.elapsed());
        drop(previous_snapshot);
        insert(tx, height.into(), tree.root(), &patch)?;
        if height == checkpoint_height {
            registry.checkpoint().save(stale_path)?;
        }
    }
    registry.checkpoint().save(checkpoint_path)?;
    Ok((tree.root(), updates))
}

fn insert(
    tx: &WriteTx<'_>,
    block: BlockNumber,
    root: CodeTreeRoot,
    patch: &BlockCodePatch,
) -> Result<()> {
    tx.execute(
        "INSERT INTO block_code_patches VALUES (?1, ?2, ?3)",
        &[&block, &root.as_word(), patch],
    )?;
    Ok(())
}

fn tip_header(height: u32, root: CodeTreeRoot) -> BlockHeader {
    let header = BlockHeader::mock(height, None, None, &[]);
    BlockHeader::new(
        header.prev_block_commitment(),
        header.block_num(),
        header.chain_commitment(),
        header.account_root(),
        header.nullifier_root(),
        root,
        header.note_root(),
        header.transactions_commitment(),
        header.validator_config().clone(),
        header.fee_parameters().clone(),
        header.protocol_config_commitment(),
        None,
        header.timestamp(),
    )
}

fn milliseconds(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1_000.0
}
