use anyhow::Context;
use miden_protocol::Word;
use miden_protocol::crypto::dsa::ecdsa_k256_keccak::PublicKey;
use miden_protocol::transaction::TransactionId;
use miden_protocol::utils::serde::Deserializable;
use miden_validator::db::PrivateRecordSelection;
use miden_validator::{DataDirectory, PrivateRecordId};

use super::PrivateRecordExportOptions;

/// Exports one processor-qualified private-record bundle.
pub(super) async fn export(options: PrivateRecordExportOptions) -> anyhow::Result<()> {
    let PrivateRecordExportOptions {
        data_directory,
        transaction_id,
        processor_id,
        record_hash,
        output,
    } = options;
    let record_id = parse_record_id(&transaction_id, &processor_id)?;
    let data_directory =
        DataDirectory::load(data_directory).context("failed to load validator data directory")?;
    let db = miden_validator::db::load(data_directory.database_path())
        .await
        .context("failed to load validator database")?;
    let transaction_id = record_id.transaction_id();
    let hash = record_hash
        .as_deref()
        .map(|value| {
            let bytes = hex::decode(value).context("record hash is not valid hex")?;
            anyhow::ensure!(bytes.len() == 32, "record hash must be 32 bytes");
            Word::read_from_bytes(&bytes).context("record hash is not canonical")
        })
        .transpose()?;
    let record = match db
        .select_private_record(transaction_id, hash, Some(*record_id.validator_id()))
        .await
        .context("failed to load private record")?
    {
        PrivateRecordSelection::Found { record, .. } => {
            miden_node_persistence::encode(record.as_ref())
        },
        PrivateRecordSelection::Ambiguous(hashes) => {
            let hashes = hashes.iter().map(|hash| hex::encode(hash.as_bytes())).collect::<Vec<_>>();
            anyhow::bail!("select --record-hash from {}", hashes.join(", "));
        },
        PrivateRecordSelection::Missing => {
            anyhow::bail!("private record ({transaction_id}, {processor_id}) was not found")
        },
    };

    super::privacy::persist_bundle(&output, &record)
        .with_context(|| format!("failed to write private record bundle to {}", output.display()))
}

/// Parses one processor-qualified private-record identity.
fn parse_record_id(
    encoded_transaction_id: &str,
    encoded_processor_id: &str,
) -> anyhow::Result<PrivateRecordId> {
    let transaction_id = parse_transaction_id(encoded_transaction_id)?;
    let processor_public_key = PublicKey::from_hex(encoded_processor_id)
        .context("processor id is not a valid signing public key")?;
    Ok(PrivateRecordId::new(transaction_id, &processor_public_key))
}

/// Parses one canonical transaction identifier.
fn parse_transaction_id(encoded: &str) -> anyhow::Result<TransactionId> {
    let bytes = hex::decode(encoded).context("transaction id is not valid hex")?;
    let actual = bytes.len();
    anyhow::ensure!(actual == 32, "transaction id has {actual} bytes, expected 32");
    Word::read_from_bytes(&bytes)
        .map(TransactionId::from_raw)
        .context("transaction id is not canonical")
}
