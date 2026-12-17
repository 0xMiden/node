//! The first signed ciphertext must survive cancellation between quorum and admission.

#[cfg(test)]
mod tests;

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Context;
use miden_node_private_record::{PrivateRecordChainId, SignedPrivateRecord};
use miden_node_proto::DecodeMessageExt;
use miden_node_proto::generated::miden::processor::v1 as wire;
use miden_node_proto::generated::miden::validator::v1::StoreValidatedPrivateRecordRequest;
use miden_node_proto::generated::transaction::ProvenTransaction;
use miden_node_proto::prost::Message;
use miden_node_store::State;
use miden_node_tracing::spawn::spawn_blocking_in_current_span;
use miden_protocol::Hasher;
use miden_protocol::block::BlockNumber;
use miden_protocol::transaction::TransactionId;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

#[derive(Debug, thiserror::Error)]
#[error("restore the signed processor result for transaction {0} from backup")]
pub(super) struct InvalidJournalEntry(TransactionId);

impl super::Processor {
    pub(super) async fn journal(&self, state: &State) -> anyhow::Result<&Arc<Journal>> {
        let journal = self
            .journal
            .get_or_try_init(|| async {
                let path = state.processor_results_path();
                spawn_blocking_in_current_span(move || Journal::open(path).map(Arc::new)).await?
            })
            .await?;
        let path = state.processor_results_path();
        anyhow::ensure!(
            journal.path == path,
            "processor journal already open at {}, requested {}",
            journal.path.display(),
            path.display()
        );
        Ok(journal)
    }

    pub(super) async fn retain(
        &self,
        state: &State,
        transaction: ProvenTransaction,
        result: wire::SignedPrivateRecord,
    ) -> anyhow::Result<StoreValidatedPrivateRecordRequest> {
        let journal = Arc::clone(self.journal(state).await?);
        let tip = state.committed_tip();
        let genesis = state
            .read(|view| view.select_block_header(BlockNumber::GENESIS))
            .await?
            .context("missing genesis header")?
            .commitment();
        let genesis = PrivateRecordChainId::new(genesis.as_bytes());
        spawn_blocking_in_current_span(move || {
            journal.retain_in_journal(tip, genesis, transaction, result)
        })
        .await?
    }
}

/// All processor clones share a single writer. SQLite still arbitrates writes across processes.
#[derive(Debug)]
pub(super) struct Journal {
    path: PathBuf,
    db: Mutex<Connection>,
}

impl Journal {
    fn open(path: PathBuf) -> anyhow::Result<Self> {
        let db = Connection::open(&path)?;
        db.busy_timeout(Duration::from_secs(5))?;
        let mode: String = db
            .pragma_update_and_check(None, "journal_mode", "WAL", |row| row.get(0))
            .with_context(|| format!("enabling WAL for {}", path.display()))?;
        anyhow::ensure!(
            mode.eq_ignore_ascii_case("wal"),
            "expected WAL for {}, SQLite returned {mode}",
            path.display()
        );
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS results (
                digest BLOB NOT NULL, writer BLOB NOT NULL, epoch BLOB NOT NULL,
                setup BLOB NOT NULL, expires INTEGER NOT NULL, signed_record BLOB NOT NULL,
                PRIMARY KEY (digest, writer, epoch, setup)
            ) STRICT, WITHOUT ROWID;
            CREATE INDEX IF NOT EXISTS by_expiration ON results(expires);",
        )?;
        Ok(Self { path, db: Mutex::new(db) })
    }

    fn retain_in_journal(
        &self,
        tip: BlockNumber,
        genesis: PrivateRecordChainId,
        transaction: ProvenTransaction,
        result: wire::SignedPrivateRecord,
    ) -> anyhow::Result<StoreValidatedPrivateRecordRequest> {
        // SAFETY: replay checked the proof. The signature binds the entire canonical transaction.
        let proven = transaction.clone().decode_and_build_unchecked()?;
        let fresh = SignedPrivateRecord::try_from(result)?;
        let record = fresh.verify_integrity(&proven, genesis)?;
        // The transaction ID alone would conflate renewals, whose signed commitments differ.
        let digest = Hasher::hash(&miden_node_persistence::encode(&proven)).as_bytes();
        let writer = *record.record_id().validator_id();
        let epoch = record.context().key_epoch();
        let setup = *record.setup_context_id();
        let processor_public_key = fresh.processor_public_key.clone();
        let fresh = wire::SignedPrivateRecord::from(fresh);
        let mut db =
            self.db.lock().map_err(|_| anyhow::anyhow!("processor journal lock poisoned"))?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute("DELETE FROM results WHERE expires <= ?1", [tip.as_u32()])?;
        let cached: Option<Vec<u8>> = tx
            .query_row(
                "SELECT signed_record FROM results
                   WHERE digest = ?1 AND writer = ?2 AND epoch = ?3 AND setup = ?4",
                params![digest, writer.as_slice(), epoch.as_bytes(), setup],
                |row| row.get(0),
            )
            .optional()?;
        if cached.is_none() {
            tx.execute(
                "INSERT INTO results VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    digest,
                    writer.as_slice(),
                    epoch.as_bytes(),
                    setup,
                    proven.expiration_block_num().as_u32(),
                    fresh.encode_to_vec()
                ],
            )?;
        }
        tx.commit()?;
        drop(db);

        let verify = |bytes: Vec<u8>| -> anyhow::Result<_> {
            let signed = SignedPrivateRecord::try_from(wire::SignedPrivateRecord::decode(
                bytes.as_slice(),
            )?)?;
            signed.verify(
                &proven,
                std::slice::from_ref(&processor_public_key),
                genesis,
                epoch,
                setup,
            )?;
            Ok(wire::SignedPrivateRecord::from(signed))
        };
        let result = if let Some(bytes) = cached {
            // Validators may have already committed these exact bytes. A fresh ciphertext would
            // conflict and overwrite the only evidence available for recovery.
            let verified = verify(bytes)
                .inspect_err(|error| {
                    miden_node_tracing::warn!(
                        error,
                        "Invalid signed processor journal entry",
                        transaction.id = proven.id(),
                        journal.digest = hex::encode(digest),
                        journal.writer = hex::encode(writer),
                        journal.epoch = hex::encode(epoch.as_bytes()),
                        journal.setup = hex::encode(setup)
                    );
                })
                .context(InvalidJournalEntry(proven.id()))?;
            miden_node_tracing::info!(
                "Verified signed processor journal entry",
                transaction.id = proven.id(),
                journal.digest = hex::encode(digest),
                journal.writer = hex::encode(writer),
                journal.epoch = hex::encode(epoch.as_bytes()),
                journal.setup = hex::encode(setup)
            );
            verified
        } else {
            fresh
        };
        Ok(StoreValidatedPrivateRecordRequest {
            transaction: Some(transaction),
            result: Some(result),
        })
    }
}
