//! The first signed ciphertext must survive cancellation between quorum and admission.

use miden_node_proto::generated::miden::processor::v1::SignedPrivateRecord;
use miden_node_proto::generated::miden::validator::v1::StoreValidatedPrivateRecordRequest;
use miden_node_proto::generated::transaction::ProvenTransaction;
use miden_node_proto::prost::Message;
use miden_node_store::State;
use miden_node_tracing::spawn::spawn_blocking_in_current_span;
use miden_protocol::Hasher;
use rusqlite::{Connection, TransactionBehavior, params};

/// Replay has already validated this submission. Concurrent retries and reopened connections
/// converge on one signed result before any validator sees it. Never journal sealed inputs.
pub(super) async fn retain(
    state: &State,
    transaction: ProvenTransaction,
    result: SignedPrivateRecord,
) -> anyhow::Result<StoreValidatedPrivateRecordRequest> {
    let path = state.processor_results_path();
    let tip = state.committed_tip().as_u32();
    spawn_blocking_in_current_span(move || {
        let expires = transaction
            .expiration_block_num
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("missing expiration block"))?
            .block_num;
        // The transaction ID alone would conflate renewals, whose signed commitments differ.
        let digest = Hasher::hash(&transaction.encode_to_vec()).as_bytes();
        let writer = result
            .processor_public_key
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("missing processor public key"))?
            .encode_to_vec();
        let mut db = Connection::open(path)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS results (
                digest BLOB NOT NULL, writer BLOB NOT NULL, expires INTEGER NOT NULL,
                signed_record BLOB NOT NULL, PRIMARY KEY (digest, writer)
            ) STRICT, WITHOUT ROWID;
            CREATE INDEX IF NOT EXISTS by_expiration ON results(expires);",
        )?;
        tx.execute("DELETE FROM results WHERE expires <= ?1", [tip])?;
        tx.execute(
            "INSERT INTO results VALUES (?1, ?2, ?3, ?4) ON CONFLICT DO NOTHING",
            params![digest, writer, expires, result.encode_to_vec()],
        )?;
        let bytes: Vec<u8> = tx.query_row(
            "SELECT signed_record FROM results WHERE digest = ?1 AND writer = ?2",
            params![digest, writer],
            |row| row.get(0),
        )?;
        tx.commit()?;
        Ok(StoreValidatedPrivateRecordRequest {
            transaction: Some(transaction),
            result: Some(SignedPrivateRecord::decode(bytes.as_slice())?),
        })
    })
    .await?
}
