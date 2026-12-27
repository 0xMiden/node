use std::collections::{BTreeSet, HashMap};
use std::io;
use std::num::{NonZeroU32, NonZeroUsize};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use miden_node_db::DatabaseError;
use miden_node_db::sqlite::{DbReader, DbWriter};
use miden_node_proto::BlockProofRequest;
use miden_node_tracing::{info, instrument};
use miden_protocol::Word;
use miden_protocol::account::AccountId;
use miden_protocol::block::{BlockHeader, BlockNumber, SignedBlock};
use miden_protocol::note::NoteId;
use miden_protocol::protocol_config::ProtocolConfig;
use miden_protocol::transaction::{ProvenTransaction, TransactionId};

use crate::db::migrations::{bootstrap_database, migrate_database, verify_latest_schema};
use crate::metrics::InitialMetrics;
use crate::{StorageKeyEpoch, StoredPrivateRecord};

mod migrations;
mod queries;
mod transaction;
pub(crate) use queries::{
    InsertValidatedTransactionResult,
    ListTransactionsParams,
    ListedTransaction,
};
#[cfg(test)]
pub(crate) use tests::block_with_header;
pub(crate) use transaction::{ReadTransaction, WriteTransaction};

/// Number of recent signed blocks whose proving inputs are retained by default.
pub const DEFAULT_PROVING_INPUT_RETENTION_BLOCKS: NonZeroU32 = NonZeroU32::new(10_000).unwrap();

// VALIDATOR DATABASE
// ================================================================================================

/// Read-only handle to the validator database.
///
/// Wraps the framework [`DbReader`] and exposes every read query as a method. Cloneable, and handed
/// to read-only components (the administration API); it has no write methods, so those components
/// cannot mutate the database.
#[derive(Clone)]
pub struct ValidatorDbReader {
    reader: DbReader,
}

/// A signed block and its proving request, if retained.
pub struct BlockBackup {
    pub block: SignedBlock,
    pub proving_inputs: Option<BlockProofRequest>,
}

/// A locally signed block can carry proving inputs. A recovered block carries the source's
/// signatures.
#[derive(Clone, Copy)]
pub(crate) enum BlockSource<'a> {
    Signed(Option<&'a BlockProofRequest>),
    Recovered,
}

/// The confirmed tip and its replaceable child.
///
/// Genesis is confirmed at bootstrap. Persisting a signed or recovered child confirms its parent and
/// makes the child pending.
#[derive(Clone, Debug)]
pub(crate) struct ChainState {
    pub tip: BlockHeader,
    pub pending: Option<BlockHeader>,
}

/// Metadata persisted alongside a validated transaction so block validation can recheck it against
/// the validator's current chain view.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ValidatedTransactionMetadata {
    pub account_id: AccountId,
    pub ref_block_num: BlockNumber,
    pub ref_block_commitment: Word,
    pub expiration_block_num: BlockNumber,
}

impl From<&ProvenTransaction> for ValidatedTransactionMetadata {
    fn from(tx: &ProvenTransaction) -> Self {
        Self {
            account_id: tx.account_id(),
            ref_block_num: tx.ref_block_num(),
            ref_block_commitment: tx.ref_block_commitment(),
            expiration_block_num: tx.expiration_block_num(),
        }
    }
}

/// Transaction metadata and canonical reference commitments from the same SQLite snapshot.
pub(crate) struct BlockTransactionData {
    pub transactions: HashMap<TransactionId, Vec<ValidatedTransactionMetadata>>,
    pub commitments: HashMap<BlockNumber, Word>,
}

/// Result of looking up one ciphertext in a single validator database snapshot.
#[derive(Debug)]
pub enum PrivateRecordSelection {
    Missing,
    Found {
        hash: Word,
        record: Box<StoredPrivateRecord>,
    },
    Ambiguous(Vec<Word>),
}

fn missing_record(id: TransactionId, hash: Word) -> DatabaseError {
    DatabaseError::deserialization(
        "StoredPrivateRecord",
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("missing record {hash} for transaction {id}"),
        ),
    )
}

impl ValidatorDbReader {
    /// Runs the caller's queries against one read-only snapshot.
    pub(crate) async fn read<R, E>(
        &self,
        operation: &'static str,
        query: impl FnOnce(ReadTransaction<'_>) -> Result<R, E> + Send + 'static,
    ) -> Result<R, E>
    where
        R: Send + 'static,
        E: From<DatabaseError> + Send + 'static,
    {
        self.reader.read(operation, move |tx| query(ReadTransaction::new(tx))).await
    }

    /// Loads a signed block and any retained proving request from one database snapshot.
    ///
    /// The request must reconstruct the stored block; corrupt or mismatched inputs cause an error.
    pub async fn load_block_backup(
        &self,
        block_num: BlockNumber,
    ) -> Result<Option<BlockBackup>, DatabaseError> {
        self.reader
            .read("load_block_backup", move |tx| queries::load_block_backup(tx, block_num))
            .await
    }

    /// Returns whether a transaction with the given id has already been validated.
    #[cfg(test)]
    pub(crate) async fn transaction_exists(
        &self,
        tx_id: TransactionId,
    ) -> Result<bool, DatabaseError> {
        self.reader
            .read("transaction_exists", move |tx| queries::transaction_exists(tx, tx_id))
            .await
    }

    /// Loads all validated submissions for the requested transaction IDs.
    #[cfg(test)]
    #[instrument]
    pub(crate) async fn load_validated_transactions(
        &self,
        tx_ids: Vec<TransactionId>,
    ) -> Result<HashMap<TransactionId, Vec<ValidatedTransactionMetadata>>, DatabaseError> {
        self.reader
            .read("load_validated_transactions", move |tx| {
                queries::load_validated_transactions(tx, &tx_ids)
            })
            .await
    }

    /// Loads all proposed transactions and each distinct reference block once.
    #[instrument(fields(block.transaction.count = tx_ids.len()))]
    pub(crate) async fn load_block_transaction_data(
        &self,
        tx_ids: Vec<TransactionId>,
    ) -> Result<BlockTransactionData, DatabaseError> {
        self.reader
            .read("load_block_transaction_data", move |tx| {
                let transactions = queries::load_validated_transactions(tx, &tx_ids)?;
                let heights = transactions
                    .values()
                    .flatten()
                    .map(|metadata| metadata.ref_block_num)
                    .collect::<BTreeSet<_>>();
                let commitments = queries::load_block_commitments(tx, &heights)?;
                Ok(BlockTransactionData { transactions, commitments })
            })
            .await
    }

    /// Loads the earliest creation block height at or before `max_block_num` for each note id.
    #[instrument(fields(note.count = note_ids.len()))]
    pub(crate) async fn load_note_creation_blocks(
        &self,
        note_ids: Vec<NoteId>,
        max_block_num: BlockNumber,
    ) -> Result<HashMap<NoteId, BlockNumber>, DatabaseError> {
        self.reader
            .read("load_note_creation_blocks", move |tx| {
                queries::load_note_creation_blocks(tx, &note_ids, max_block_num)
            })
            .await
    }

    /// Loads the chain tip, or `None` if no block header has been persisted yet (i.e. bootstrap has
    /// not been run).
    #[instrument()]
    pub(crate) async fn load_chain_tip(&self) -> Result<Option<BlockHeader>, DatabaseError> {
        self.read("load_chain_tip", |tx| tx.select_chain_tip()).await
    }

    /// Returns the highest stored block number, or `None` before bootstrap.
    pub(crate) async fn load_chain_tip_height(&self) -> Result<Option<u32>, DatabaseError> {
        self.read("load_chain_tip_height", |tx| tx.select_chain_tip_height()).await
    }

    /// Loads the block header at the given height, or `None` if no block header is stored there.
    pub(crate) async fn load_block_header(
        &self,
        block_num: BlockNumber,
    ) -> Result<Option<BlockHeader>, DatabaseError> {
        self.reader
            .read("load_block_header", move |tx| queries::load_block_header(tx, block_num))
            .await
    }

    /// Loads the persisted block at a height, including this validator's signature.
    pub async fn load_block(
        &self,
        block_num: BlockNumber,
    ) -> Result<Option<SignedBlock>, DatabaseError> {
        self.reader
            .read("load_block", move |tx| queries::load_block(tx, block_num))
            .await
    }

    /// Loads the protocol configuration with the given commitment.
    pub async fn load_protocol_config(
        &self,
        commitment: miden_protocol::Word,
    ) -> Result<Option<ProtocolConfig>, DatabaseError> {
        self.reader
            .read("load_protocol_config", move |tx| queries::load_protocol_config(tx, commitment))
            .await
    }

    /// Reads the values the server's in-memory counters start from, all within a single read
    /// transaction so that they describe one consistent database state.
    pub(crate) async fn load_initial_metrics(&self) -> Result<InitialMetrics, DatabaseError> {
        self.reader
            .read("load_initial_metrics", |tx| {
                Ok(InitialMetrics {
                    chain_tip: ReadTransaction::new(tx).select_chain_tip_height()?.unwrap_or(0),
                    validated_transactions: u64::try_from(queries::count_validated_transactions(
                        tx,
                    )?)
                    .unwrap_or(0),
                })
            })
            .await
    }

    /// Returns the total number of validated transactions.
    ///
    /// Production code seeds its counter from [`Self::load_initial_metrics`] and tracks it in
    /// memory from there, so this standalone count only backs test assertions about what was
    /// actually persisted.
    #[cfg(test)]
    pub(crate) async fn count_validated_transactions(&self) -> Result<i64, DatabaseError> {
        self.reader
            .read("count_validated_transactions", queries::count_validated_transactions)
            .await
    }

    /// A duplicate submission can skip validation only if all matching records are intact.
    pub(crate) async fn has_verified_record(
        &self,
        id: TransactionId,
        metadata: ValidatedTransactionMetadata,
    ) -> Result<bool, DatabaseError> {
        self.reader
            .read("has_verified_record", move |tx| {
                let hashes = tx.query(
                    "SELECT record_hash FROM validated_transaction_metadata
                     WHERE transaction_id = ?1 AND ref_block_num = ?2 AND ref_block_commitment = ?3
                       AND account_id = ?4 AND expiration_block_num = ?5
                     ORDER BY record_hash",
                    &[
                        &id,
                        &metadata.ref_block_num,
                        &metadata.ref_block_commitment,
                        &metadata.account_id,
                        &metadata.expiration_block_num,
                    ],
                    |row| row.get::<Word>(0),
                )?;
                for &hash in &hashes {
                    queries::load_private_record(tx, id, hash)?
                        .ok_or_else(|| missing_record(id, hash))?;
                }
                Ok(!hashes.is_empty())
            })
            .await
    }

    /// Select a stored ciphertext. Only an unambiguous transaction can omit the hash.
    pub async fn select_private_record(
        &self,
        transaction_id: TransactionId,
        hash: Option<Word>,
        processor: Option<&miden_protocol::crypto::dsa::ecdsa_k256_keccak::PublicKey>,
    ) -> Result<PrivateRecordSelection, DatabaseError> {
        let processor =
            processor.map(|key| *crate::PrivateRecordId::new(transaction_id, key).validator_id());
        self.reader.read("select_private_record", move |tx| {
            let hash = if let Some(hash) = hash {
                hash
            } else {
                let hashes = tx.query(
                    "SELECT record_hash FROM validated_transactions WHERE id = ?1 AND (?2 IS NULL OR validator_id = ?2) ORDER BY record_hash",
                    &[&transaction_id, &processor.map(|id| id.to_vec())], |row| row.get::<Word>(0),
                )?;
                match hashes.as_slice() {
                    [] => return Ok(PrivateRecordSelection::Missing),
                    [hash] => *hash,
                    _ => return Ok(PrivateRecordSelection::Ambiguous(hashes)),
                }
            };
            Ok(match queries::load_private_record(tx, transaction_id, hash)? {
                Some(record) if processor.is_some_and(|key| record.record_id().validator_id() != &key) => PrivateRecordSelection::Missing,
                Some(record) => PrivateRecordSelection::Found { hash, record: Box::new(record) },
                None => PrivateRecordSelection::Missing,
            })
        }).await
    }

    /// Inspect the first ciphertext to check that a retry never overwrites it.
    #[cfg(test)]
    pub(crate) async fn load_private_record(
        &self,
        transaction_id: TransactionId,
    ) -> Result<Option<StoredPrivateRecord>, DatabaseError> {
        self.reader.read("load_private_record", move |tx| {
            let hashes = tx.query(
                "SELECT record_hash FROM validated_transactions WHERE id = ?1 ORDER BY insertion_sequence LIMIT 1",
                &[&transaction_id], |row| row.get::<Word>(0),
            )?;
            match hashes.first() {
                Some(hash) => queries::load_private_record(tx, transaction_id, *hash),
                None => Ok(None),
            }
        }).await
    }

    /// Loads the encrypted private records sealed under one storage key epoch.
    pub async fn load_private_records_by_key_epoch(
        &self,
        key_epoch: StorageKeyEpoch,
    ) -> Result<Vec<StoredPrivateRecord>, DatabaseError> {
        self.reader
            .read("load_private_records_by_key_epoch", move |tx| {
                queries::load_private_records_by_key_epoch(tx, key_epoch)
            })
            .await
    }

    /// Loads the encrypted private records belonging to one Golden setup context.
    pub async fn load_private_records_by_setup_context(
        &self,
        setup_context_id: [u8; 32],
    ) -> Result<Vec<StoredPrivateRecord>, DatabaseError> {
        self.reader
            .read("load_private_records_by_setup_context", move |tx| {
                queries::load_private_records_by_setup_context(tx, setup_context_id)
            })
            .await
    }

    /// Loads one page of committed transactions in chronological order i.e. `(block_num,
    /// block_tx_index)`, with the chain tip and optional records from the same snapshot.
    pub(crate) async fn list_validated_transactions(
        &self,
        params: queries::ListTransactionsParams,
    ) -> Result<queries::ListedTransactionsPage, DatabaseError> {
        self.reader
            .read("list_validated_transactions", move |tx| {
                queries::list_validated_transactions(tx, &params)
            })
            .await
    }
}

/// Write handle to the validator database.
///
/// Shares the SQLite writer connection with the configuration administration handle. Signed blocks
/// and private transaction records are written through this handle.
#[derive(Clone)]
pub struct ValidatorDbWriter {
    writer: Arc<DbWriter>,
    proving_input_retention_blocks: NonZeroU32,
    reader: ValidatorDbReader,
}

impl std::ops::Deref for ValidatorDbWriter {
    type Target = ValidatorDbReader;

    fn deref(&self) -> &Self::Target {
        &self.reader
    }
}

impl ValidatorDbWriter {
    /// Persists a verified stream block if the parent used for verification still matches local
    /// history.
    pub(crate) async fn store_verified_block(
        &self,
        expected_parent: Word,
        block: SignedBlock,
        config: Option<ProtocolConfig>,
    ) -> anyhow::Result<()> {
        self.write("import_block", move |tx| tx.import_block(expected_parent, &block, config))
            .await
    }

    /// Commits the caller's writes together when the closure succeeds.
    pub(crate) async fn write<R, E>(
        &self,
        operation: &'static str,
        query: impl FnOnce(WriteTransaction<'_>) -> Result<R, E> + Send + 'static,
    ) -> Result<R, E>
    where
        R: Send + 'static,
        E: From<DatabaseError> + Send + 'static,
    {
        let retention = self.proving_input_retention_blocks;
        self.writer
            .write(operation, move |tx| query(WriteTransaction::new(tx, retention)))
            .await
    }

    /// Returns a read-only handle onto the same connection pool, for handing to components that
    /// must not be able to write.
    pub fn reader(&self) -> ValidatorDbReader {
        self.reader.clone()
    }

    /// Removes expired inputs using the persisted chain tip in one write transaction.
    async fn prune_expired_proving_inputs(&self) -> Result<(), DatabaseError> {
        let retention = self.proving_input_retention_blocks;
        self.writer
            .write("prune_expired_proving_inputs", move |tx| {
                prune_expired_proving_inputs(tx, retention)
            })
            .await
    }

    /// Executes a raw SQL statement in tests (for example, to install a temporary trigger).
    #[cfg(test)]
    pub(crate) async fn execute_raw_sql(&self, sql: &'static str) -> Result<usize, DatabaseError> {
        self.writer.write("execute_raw_sql", move |tx| tx.execute(sql, &[])).await
    }

    /// Stores an encrypted private record without validating a transaction.
    #[cfg(test)]
    #[instrument()]
    pub async fn insert_validated_private_transaction(
        &self,
        record: StoredPrivateRecord,
    ) -> Result<usize, DatabaseError> {
        self.writer
            .write("insert_validated_private_transaction", move |tx| {
                queries::insert_validated_private_transaction(
                    tx,
                    &record,
                    miden_protocol::Hasher::hash(&miden_node_persistence::encode(&record)),
                )
            })
            .await
    }

    /// Persists a validated transaction's encrypted private record and records its exact
    /// block-validation metadata variant against the writer's current chain snapshot.
    #[instrument()]
    pub(crate) async fn insert_validated_transaction(
        &self,
        record: StoredPrivateRecord,
        metadata: ValidatedTransactionMetadata,
    ) -> Result<InsertValidatedTransactionResult, DatabaseError> {
        self.writer
            .write("insert_validated_transaction", move |tx| {
                queries::insert_validated_transaction(tx, &record, metadata)
            })
            .await
    }

    /// Persists a block header and its configuration activation in one transaction.
    ///
    /// See [`record_protocol_config_activation`] for how the activation is recorded.
    /// Callers must validate block order before this method runs.
    ///
    /// The write replaces the header row. If the height holds a block, the `ON DELETE CASCADE` on
    /// `block_transactions` deletes the links of that block, and this method does not link the
    /// transactions of the new block. Only tests use this method. Server code uses
    /// [`WriteTransaction::upsert_signed_block`].
    #[cfg(test)]
    #[instrument()]
    pub(crate) async fn upsert_block_header_with_protocol_config(
        &self,
        header: BlockHeader,
        protocol_config: Option<ProtocolConfig>,
    ) -> Result<(), DatabaseError> {
        self.writer
            .write("upsert_block_header_with_protocol_config", move |tx| {
                record_protocol_config_activation(tx, &header, protocol_config)?;
                queries::delete_block(tx, header.block_num())?;
                queries::insert_block(tx, &block_with_header(header), None)
            })
            .await
    }

    /// Inserts a signed block without proving inputs to model a legacy backup.
    #[cfg(test)]
    pub(crate) async fn insert_legacy_signed_block(
        &self,
        block: SignedBlock,
        protocol_config: ProtocolConfig,
        transactions: Vec<TransactionId>,
    ) -> Result<(), DatabaseError> {
        self.writer
            .write("insert_legacy_signed_block", move |tx| {
                record_protocol_config_activation(tx, block.header(), Some(protocol_config))?;
                persist_block(tx, &block, transactions, BlockSource::Signed(None))
            })
            .await
    }

    /// Replaces a signed block without proving inputs to model a legacy backup.
    #[cfg(test)]
    pub(crate) async fn replace_legacy_signed_block(
        &self,
        block: SignedBlock,
        protocol_config: ProtocolConfig,
        transactions: Vec<TransactionId>,
    ) -> Result<(), DatabaseError> {
        self.writer
            .write("replace_legacy_signed_block", move |tx| {
                queries::delete_block(tx, block.header().block_num())?;
                record_protocol_config_activation(tx, block.header(), Some(protocol_config))?;
                persist_block(tx, &block, transactions, BlockSource::Signed(None))
            })
            .await
    }
}

/// Inserts a block and its ordered transaction links, recording local signing progress when
/// applicable.
fn persist_block(
    tx: &miden_node_db::sqlite::WriteTx<'_>,
    block: &SignedBlock,
    transactions: impl IntoIterator<Item = TransactionId>,
    source: BlockSource<'_>,
) -> Result<(), DatabaseError> {
    let height = block.header().block_num();
    let inputs = match source {
        BlockSource::Signed(inputs) => {
            queries::record_signed_height(tx, height)?;
            inputs
        },
        BlockSource::Recovered => None,
    };
    queries::insert_block(tx, block, inputs)?;
    queries::insert_block_notes(
        tx,
        height,
        block.body().output_notes().map(|(_, note)| note.id()),
    )?;
    queries::link_block_transactions(tx, height, transactions)
}

/// Clears inputs that have reached the retention age relative to the stored signed tip.
fn prune_expired_proving_inputs(
    tx: &miden_node_db::sqlite::WriteTx<'_>,
    retention: NonZeroU32,
) -> Result<(), DatabaseError> {
    if let Some(tip) = ReadTransaction::new(tx).select_chain_tip()?
        && let Some(cutoff) = tip.block_num().as_u32().checked_sub(retention.get())
    {
        queries::prune_proving_inputs(tx, cutoff.into())?;
    }
    Ok(())
}

/// Records the configuration activation for a block, within the caller's database transaction.
///
/// The caller supplies the configuration at genesis and whenever its commitment changes.
fn record_protocol_config_activation(
    tx: &miden_node_db::sqlite::WriteTx<'_>,
    header: &BlockHeader,
    protocol_config: Option<ProtocolConfig>,
) -> Result<(), DatabaseError> {
    let commitment = header.protocol_config_commitment();
    if let Some(config) = &protocol_config {
        let calculated = config.to_commitment();
        if calculated != commitment {
            return Err(invalid_protocol_config(format!(
                "protocol config commitment mismatch: expected {commitment}, got {calculated}"
            )));
        }
    }
    let height = header.block_num();
    if queries::load_protocol_config_commitment_before(tx, height)? != Some(commitment) {
        let config = protocol_config.ok_or_else(|| {
            invalid_protocol_config(format!(
                "protocol config {commitment} must be supplied at activation"
            ))
        })?;
        queries::insert_protocol_config(tx, &config, height)?;
    }

    Ok(())
}

fn invalid_protocol_config(message: String) -> DatabaseError {
    DatabaseError::deserialization(
        "ProtocolConfig",
        io::Error::new(io::ErrorKind::InvalidData, message),
    )
}

// ================================================================================================

/// Opens a connection pool after verifying that the database is at the latest schema version.
#[instrument()]
pub async fn load(database_filepath: PathBuf) -> Result<ValidatorDbWriter, DatabaseError> {
    load_with_pool_size(database_filepath, miden_node_db::default_connection_pool_size()).await
}

/// Opens a connection pool with a specific pool size after verifying that the database is at the
/// latest schema version.
#[instrument()]
pub async fn load_with_pool_size(
    database_filepath: PathBuf,
    connection_pool_size: NonZeroUsize,
) -> Result<ValidatorDbWriter, DatabaseError> {
    verify_latest_schema(&database_filepath)?;
    open_with_pool_size(&database_filepath, connection_pool_size)
}

/// Opens the database with a block-age retention window and clears already expired proving inputs.
///
/// The database must already use the latest schema. Cleanup completes before the writer is returned,
/// so reducing the window takes effect even when no new blocks are signed.
pub async fn load_with_retention(
    database_filepath: PathBuf,
    connection_pool_size: NonZeroUsize,
    proving_input_retention_blocks: NonZeroU32,
) -> Result<ValidatorDbWriter, DatabaseError> {
    let mut db = load_with_pool_size(database_filepath, connection_pool_size).await?;
    db.proving_input_retention_blocks = proving_input_retention_blocks;
    db.prune_expired_proving_inputs().await?;
    Ok(db)
}

/// Creates a new database, applies all migrations, and opens a connection pool.
#[instrument()]
pub async fn setup(database_filepath: PathBuf) -> Result<ValidatorDbWriter, DatabaseError> {
    setup_with_pool_size(database_filepath, miden_node_db::default_connection_pool_size()).await
}

/// Creates a new database with a specific pool size and applies all migrations.
#[instrument()]
async fn setup_with_pool_size(
    database_filepath: PathBuf,
    connection_pool_size: NonZeroUsize,
) -> Result<ValidatorDbWriter, DatabaseError> {
    bootstrap_database(&database_filepath)?;

    open_with_pool_size(&database_filepath, connection_pool_size)
}

/// Creates and initializes the database, then stores the genesis block as the chain tip.
///
/// Returns an error if the database has already been bootstrapped or the supplied block is not genesis.
#[instrument(
    fields(path = database_filepath),
    err,
)]
pub async fn bootstrap(
    database_filepath: PathBuf,
    connection_pool_size: NonZeroUsize,
    genesis_block: SignedBlock,
    protocol_config: ProtocolConfig,
) -> Result<(), DatabaseError> {
    if genesis_block.header().block_num() != BlockNumber::GENESIS {
        return Err(DatabaseError::deserialization(
            "genesis block",
            io::Error::other("bootstrap block must be genesis"),
        ));
    }
    let db = setup_with_pool_size(database_filepath, connection_pool_size).await?;
    db.writer
        .write("bootstrap", move |tx| {
            record_protocol_config_activation(tx, genesis_block.header(), Some(protocol_config))?;
            persist_block(tx, &genesis_block, [], BlockSource::Signed(None))
        })
        .await
}

/// Applies all pending migrations to an existing DB.
#[instrument()]
pub fn migrate(database_filepath: impl AsRef<Path>) -> Result<(), DatabaseError> {
    migrate_database(database_filepath.as_ref())?;
    Ok(())
}

fn open_with_pool_size(
    database_filepath: &Path,
    connection_pool_size: NonZeroUsize,
) -> Result<ValidatorDbWriter, DatabaseError> {
    let (writer, reader) =
        miden_node_db::sqlite::open_with_pool_size(database_filepath, connection_pool_size)?;
    info!(
        "Connected to the database",
        path = database_filepath,
        db.sqlite.connection_pool_size = connection_pool_size.get()
    );
    Ok(ValidatorDbWriter {
        writer: Arc::new(writer),
        proving_input_retention_blocks: DEFAULT_PROVING_INPUT_RETENTION_BLOCKS,
        reader: ValidatorDbReader { reader },
    })
}

/// Rejects block inserts that contain proving inputs so tests can verify transaction rollback.
#[cfg(test)]
pub(crate) async fn reject_proving_input_writes_for_test(
    db: &ValidatorDbWriter,
) -> Result<(), DatabaseError> {
    db.writer.write("reject proving inputs", |tx| {
        tx.execute("CREATE TRIGGER reject_proving_inputs BEFORE INSERT ON blocks WHEN NEW.proving_inputs IS NOT NULL BEGIN SELECT RAISE(ABORT, 'proving inputs rejected'); END", &[])?;
        Ok(())
    }).await
}

#[cfg(test)]
mod tests {
    mod block_data;
    mod migrations;
    mod protocol_config_history;
    mod proving_inputs;

    use miden_node_utils::fee::{test_fee_params, test_protocol_config};
    use miden_protocol::Word;
    use miden_protocol::asset::AssetId;
    use miden_protocol::block::{BlockHeader, ValidatorConfig};
    use miden_protocol::crypto::dsa::ecdsa_k256_keccak::SigningKey;
    use miden_protocol::protocol_config::ProtocolConfig;
    use miden_protocol::testing::account_id::ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET_1;
    use miden_protocol::utils::serde::Deserializable;
    use rand_chacha_03::ChaCha20Rng;
    use rand_chacha_03::rand_core::SeedableRng;

    use super::*;
    use crate::{
        PrivateRecordChainId,
        PrivateRecordCombiner,
        PrivateRecordContext,
        PrivateRecordError,
        PrivateRecordId,
        PrivateRecordSealer,
        PrivateRecordShareRequest,
        operator_keys,
    };

    const CHAIN_ID: PrivateRecordChainId = PrivateRecordChainId::new([1; 32]);

    fn record_id(transaction_id: TransactionId) -> PrivateRecordId {
        let signer = SigningKey::read_from_bytes(&[7; 32]).unwrap();
        PrivateRecordId::new(transaction_id, &signer.public_key())
    }

    fn private_record(transaction_id: TransactionId, seed: u8) -> StoredPrivateRecord {
        let sealer = PrivateRecordSealer::from_operator_key(&operator_keys()[0]);
        let context = PrivateRecordContext::new(CHAIN_ID, sealer.key_epoch(), transaction_id);
        let mut rng = ChaCha20Rng::from_seed([seed; 32]);
        sealer
            .seal(&mut rng, record_id(transaction_id), context, b"private transaction inputs")
            .unwrap()
    }

    fn genesis_header(config: &ProtocolConfig) -> BlockHeader {
        genesis_block(config).header().clone()
    }

    fn genesis_block(config: &ProtocolConfig) -> SignedBlock {
        miden_node_store::GenesisState::new(
            vec![],
            test_fee_params(),
            0,
            ValidatorConfig::new(vec![SigningKey::new().public_key()], 1).unwrap(),
            config.clone(),
        )
        .into_block_with_empty_registry()
        .unwrap()
        .inner()
        .clone()
    }

    pub(crate) fn block_with_header(header: BlockHeader) -> SignedBlock {
        let (_, body, signatures) = genesis_block(&test_protocol_config()).into_parts();
        SignedBlock::new_unchecked(header, body, signatures)
    }

    fn header_with_next_timestamp(header: &BlockHeader) -> BlockHeader {
        BlockHeader::new(
            header.prev_block_commitment(),
            header.block_num(),
            header.chain_commitment(),
            header.account_root(),
            header.nullifier_root(),
            header.code_tree_root(),
            header.note_root(),
            header.transactions_commitment(),
            header.validator_config().clone(),
            header.fee_parameters().clone(),
            header.protocol_config_commitment(),
            header.next_protocol_config().cloned(),
            header.timestamp() + 1,
        )
    }

    #[tokio::test]
    async fn setup_creates_database_that_load_accepts() {
        let temp_dir = tempfile::tempdir().expect("failed to create temp directory");
        let db_path = temp_dir.path().join("validator.sqlite3");

        setup(db_path.clone()).await.expect("setup should bootstrap the database");
        load(db_path).await.expect("load should accept a bootstrapped database");
    }

    #[tokio::test]
    async fn setup_creates_protocol_config_storage() {
        let temp_dir = tempfile::tempdir().expect("failed to create temp directory");
        let db = setup(temp_dir.path().join("validator.sqlite3")).await.unwrap();

        let row_count = db
            .reader
            .reader
            .read("protocol_config_storage", |tx| {
                Ok::<_, DatabaseError>(
                    tx.query("SELECT COUNT(*) FROM protocol_configs", &[], |row| {
                        row.get::<i64>(0)
                    })?
                    .into_iter()
                    .next()
                    .expect("COUNT always returns one row"),
                )
            })
            .await
            .unwrap();

        assert_eq!(row_count, 0);
    }

    #[tokio::test]
    async fn block_header_and_protocol_config_are_persisted_together() {
        let temp_dir = tempfile::tempdir().expect("failed to create temp directory");
        let db = setup(temp_dir.path().join("validator.sqlite3")).await.unwrap();
        let config = test_protocol_config();
        let header = genesis_header(&config);

        db.upsert_block_header_with_protocol_config(header.clone(), Some(config.clone()))
            .await
            .unwrap();

        assert_eq!(db.load_chain_tip().await.unwrap(), Some(header));
        assert_eq!(db.load_protocol_config(config.to_commitment()).await.unwrap(), Some(config));
    }

    #[tokio::test]
    async fn duplicate_supplied_protocol_config_is_accepted() {
        let temp_dir = tempfile::tempdir().expect("failed to create temp directory");
        let db = setup(temp_dir.path().join("validator.sqlite3")).await.unwrap();
        let config = test_protocol_config();
        let header = genesis_header(&config);
        let replacement = header_with_next_timestamp(&header);

        db.upsert_block_header_with_protocol_config(header.clone(), Some(config.clone()))
            .await
            .unwrap();
        db.upsert_block_header_with_protocol_config(replacement.clone(), Some(config.clone()))
            .await
            .expect("a duplicate supplied protocol config should be accepted");

        assert_eq!(db.load_block_header(header.block_num()).await.unwrap(), Some(replacement));
        assert_eq!(db.load_protocol_config(config.to_commitment()).await.unwrap(), Some(config));
    }

    #[tokio::test]
    async fn unchanged_protocol_config_can_be_omitted() {
        let temp_dir = tempfile::tempdir().expect("failed to create temp directory");
        let db = setup(temp_dir.path().join("validator.sqlite3")).await.unwrap();
        let config = test_protocol_config();
        let header = genesis_header(&config);
        let child = protocol_config_history::header_at(&header, 1, &config);

        db.upsert_block_header_with_protocol_config(header.clone(), Some(config.clone()))
            .await
            .unwrap();
        db.upsert_block_header_with_protocol_config(child.clone(), None)
            .await
            .expect("an unchanged protocol config may be omitted");

        assert_eq!(db.load_block_header(child.block_num()).await.unwrap(), Some(child));
        assert_eq!(db.load_protocol_config(config.to_commitment()).await.unwrap(), Some(config));
    }

    #[tokio::test]
    async fn unknown_protocol_config_rolls_back_block_header() {
        let temp_dir = tempfile::tempdir().expect("failed to create temp directory");
        let db = setup(temp_dir.path().join("validator.sqlite3")).await.unwrap();
        let config = test_protocol_config();
        let header = genesis_header(&config);

        db.upsert_block_header_with_protocol_config(header.clone(), None)
            .await
            .expect_err("an unknown protocol config must reject the header");

        assert_eq!(db.load_block_header(header.block_num()).await.unwrap(), None);
        assert_eq!(db.load_protocol_config(config.to_commitment()).await.unwrap(), None);
    }

    #[tokio::test]
    async fn mismatched_protocol_config_rolls_back_block_header() {
        let temp_dir = tempfile::tempdir().expect("failed to create temp directory");
        let db = setup(temp_dir.path().join("validator.sqlite3")).await.unwrap();
        let expected = test_protocol_config();
        let header = genesis_header(&expected);
        let mismatched = ProtocolConfig::current(AssetId::new_fungible(
            ACCOUNT_ID_PUBLIC_FUNGIBLE_FAUCET_1.try_into().unwrap(),
        ))
        .unwrap();

        db.upsert_block_header_with_protocol_config(header.clone(), Some(mismatched.clone()))
            .await
            .expect_err("a mismatched config must reject the header transaction");

        assert_eq!(db.load_block_header(header.block_num()).await.unwrap(), None);
        assert_eq!(db.load_protocol_config(expected.to_commitment()).await.unwrap(), None);
        assert_eq!(db.load_protocol_config(mismatched.to_commitment()).await.unwrap(), None);
    }

    #[tokio::test]
    async fn block_header_insertion_failure_rolls_back_new_protocol_config() {
        let temp_dir = tempfile::tempdir().expect("failed to create temp directory");
        let db = setup(temp_dir.path().join("validator.sqlite3")).await.unwrap();
        let config = test_protocol_config();
        let commitment = config.to_commitment();
        let header = genesis_header(&config);

        db.writer
            .write("reject_block_header_inserts", |tx| {
                tx.execute(
                    "CREATE TRIGGER reject_block_header_insert
                     BEFORE INSERT ON blocks
                     BEGIN
                         SELECT RAISE(ABORT, 'block header insertion rejected');
                     END;",
                    &[],
                )?;
                Ok::<_, DatabaseError>(())
            })
            .await
            .unwrap();

        db.upsert_block_header_with_protocol_config(header.clone(), Some(config))
            .await
            .expect_err("a block header insertion failure must reject the transaction");

        assert_eq!(db.load_block_header(header.block_num()).await.unwrap(), None);
        assert_eq!(db.load_protocol_config(commitment).await.unwrap(), None);
    }

    #[tokio::test]
    async fn transaction_exists_detects_validated_transactions() {
        let temp_dir = tempfile::tempdir().expect("failed to create temp directory");
        let db = setup(temp_dir.path().join("validator.sqlite3")).await.unwrap();

        let validated_id = TransactionId::from_raw(Word::try_from([1u64, 2, 3, 4]).unwrap());
        let unknown_id = TransactionId::from_raw(Word::try_from([5u64, 6, 7, 8]).unwrap());

        db.insert_validated_private_transaction(private_record(validated_id, 1))
            .await
            .unwrap();

        assert!(
            db.transaction_exists(validated_id).await.unwrap(),
            "an inserted transaction id should be reported as existing"
        );
        assert!(
            !db.transaction_exists(unknown_id).await.unwrap(),
            "an unknown transaction id should not be reported as existing"
        );
    }

    #[tokio::test]
    async fn load_validated_transactions_returns_metadata_and_handles_empty_input() {
        let temp_dir = tempfile::tempdir().expect("failed to create temp directory");
        let db = setup(temp_dir.path().join("validator.sqlite3")).await.unwrap();
        let config = test_protocol_config();
        let genesis = genesis_block(&config);
        db.upsert_block_header_with_protocol_config(genesis.header().clone(), Some(config))
            .await
            .unwrap();

        let ids = (1u64..=4)
            .map(|i| TransactionId::from_raw(Word::try_from([i, i, i, i]).unwrap()))
            .collect::<Vec<_>>();

        let meta = ValidatedTransactionMetadata {
            account_id: AccountId::try_from(
                miden_protocol::testing::account_id::ACCOUNT_ID_PRIVATE_SENDER,
            )
            .unwrap(),
            ref_block_num: BlockNumber::GENESIS,
            ref_block_commitment: genesis.header().commitment(),
            expiration_block_num: BlockNumber::from(25),
        };

        db.insert_validated_private_transaction(private_record(ids[1], 1))
            .await
            .unwrap();
        assert_eq!(
            db.insert_validated_transaction(private_record(ids[3], 2), meta).await.unwrap(),
            InsertValidatedTransactionResult::Stored { inserted_count: 1 },
        );

        let expected = HashMap::from([(ids[3], vec![meta])]);
        assert_eq!(db.load_validated_transactions(ids).await.unwrap(), expected);
        assert!(db.load_validated_transactions(vec![]).await.unwrap().is_empty());
    }

    /// Persisting a validated transaction without bootstrapped chain state returns an error rather
    /// than silently succeeding.
    #[tokio::test]
    async fn insert_validated_transaction_errors_when_chain_state_is_missing() {
        let temp_dir = tempfile::tempdir().expect("failed to create temp directory");
        let db = setup(temp_dir.path().join("validator.sqlite3")).await.unwrap();
        let target_id = TransactionId::from_raw(Word::from([42_u32, 1, 2, 3]));
        let meta = ValidatedTransactionMetadata {
            account_id: AccountId::try_from(
                miden_protocol::testing::account_id::ACCOUNT_ID_PRIVATE_SENDER,
            )
            .unwrap(),
            ref_block_num: BlockNumber::GENESIS,
            ref_block_commitment: Word::from([7_u32, 8, 9, 10]),
            expiration_block_num: BlockNumber::from(25),
        };

        let err = db
            .insert_validated_transaction(private_record(target_id, 1), meta)
            .await
            .unwrap_err();
        match err {
            DatabaseError::ConversionSqlToRust { inner: Some(inner), to } => {
                assert_eq!(to, "ChainState");
                assert_eq!(
                    inner.to_string(),
                    format!("chain state is missing while persisting transaction {target_id}"),
                );
            },
            other => panic!("expected ConversionSqlToRust for missing chain state, got {other:?}"),
        }
    }

    /// If a metadata upsert is suppressed, `insert_validated_transaction` returns a database error
    /// and rolls back the entire transaction so no metadata-free row is left behind.
    #[tokio::test]
    async fn insert_validated_transaction_rolls_back_when_metadata_upsert_is_suppressed() {
        let temp_dir = tempfile::tempdir().expect("failed to create temp directory");
        let db = setup(temp_dir.path().join("validator.sqlite3")).await.unwrap();
        let config = test_protocol_config();
        let genesis = genesis_block(&config);
        db.upsert_block_header_with_protocol_config(genesis.header().clone(), Some(config))
            .await
            .unwrap();

        db.execute_raw_sql(
            "CREATE TRIGGER suppress_meta_insert
             BEFORE INSERT ON validated_transaction_metadata
             BEGIN
                 SELECT RAISE(IGNORE);
             END;",
        )
        .await
        .unwrap();

        let target_id = TransactionId::from_raw(Word::from([43_u32, 1, 2, 3]));
        let meta = ValidatedTransactionMetadata {
            account_id: AccountId::try_from(
                miden_protocol::testing::account_id::ACCOUNT_ID_PRIVATE_SENDER,
            )
            .unwrap(),
            ref_block_num: BlockNumber::GENESIS,
            ref_block_commitment: genesis.header().commitment(),
            expiration_block_num: BlockNumber::from(25),
        };
        let err = db
            .insert_validated_transaction(private_record(target_id, 1), meta)
            .await
            .unwrap_err();
        match err {
            DatabaseError::ConversionSqlToRust { inner: Some(inner), to } => {
                assert_eq!(to, "ValidatedTransactionMetadata");
                assert_eq!(
                    inner.to_string(),
                    format!(
                        "persisted transaction {target_id} is missing its upserted metadata \
                         variant"
                    ),
                );
            },
            other => panic!("expected ConversionSqlToRust for missing metadata, got {other:?}"),
        }
        assert!(db.load_validated_transactions(vec![target_id]).await.unwrap().is_empty());
        assert_eq!(db.count_validated_transactions().await.unwrap(), 0);
    }

    /// Write-time expiration checks reject transactions at or below the confirmed tip while
    /// accepting the adjacent `tip + 1` boundary.
    #[tokio::test]
    async fn insert_validated_transaction_enforces_write_time_expiration_boundary() {
        let temp_dir = tempfile::tempdir().expect("failed to create temp directory");
        let db = setup(temp_dir.path().join("validator.sqlite3")).await.unwrap();
        let config = test_protocol_config();
        let genesis = genesis_block(&config);
        db.upsert_block_header_with_protocol_config(genesis.header().clone(), Some(config.clone()))
            .await
            .unwrap();
        // Advance confirmed tip to block 2 (pending = block 3).
        for height in 1..=3 {
            db.upsert_block_header_with_protocol_config(
                BlockHeader::mock(height, None, None, &[]),
                Some(config.clone()),
            )
            .await
            .unwrap();
        }

        let account_id =
            AccountId::try_from(miden_protocol::testing::account_id::ACCOUNT_ID_PRIVATE_SENDER)
                .unwrap();
        let expired_new_id = TransactionId::from_raw(Word::from([50_u32, 1, 2, 3]));
        let expired_meta = ValidatedTransactionMetadata {
            account_id,
            ref_block_num: BlockNumber::GENESIS,
            ref_block_commitment: genesis.header().commitment(),
            expiration_block_num: BlockNumber::from(2),
        };
        assert_eq!(
            db.insert_validated_transaction(private_record(expired_new_id, 1), expired_meta)
                .await
                .unwrap(),
            InsertValidatedTransactionResult::Expired,
        );
        assert_eq!(db.count_validated_transactions().await.unwrap(), 0);

        // Adjacent still-valid boundary (`tip + 1 == 3`) succeeds.
        let valid_id = TransactionId::from_raw(Word::from([51_u32, 1, 2, 3]));
        let valid_meta = ValidatedTransactionMetadata {
            expiration_block_num: BlockNumber::from(3),
            ..expired_meta
        };
        let valid_record = private_record(valid_id, 2);
        assert_eq!(
            db.insert_validated_transaction(valid_record.clone(), valid_meta).await.unwrap(),
            InsertValidatedTransactionResult::Stored { inserted_count: 1 },
        );

        // An expired renewal for an existing transaction returns `Expired` without mutating it.
        assert_eq!(
            db.insert_validated_transaction(private_record(valid_id, 3), expired_meta)
                .await
                .unwrap(),
            InsertValidatedTransactionResult::Expired,
        );
        assert_eq!(db.load_private_record(valid_id).await.unwrap(), Some(valid_record.clone()));
        assert_eq!(
            db.load_validated_transactions(vec![valid_id]).await.unwrap().get(&valid_id),
            Some(&vec![valid_meta]),
        );
        assert_eq!(db.count_validated_transactions().await.unwrap(), 1);

        // Independent replays retain both ciphertexts without double counting the transaction.
        let duplicate_record = private_record(valid_id, 4);
        assert_ne!(duplicate_record, valid_record);
        assert_eq!(
            db.insert_validated_transaction(duplicate_record.clone(), valid_meta)
                .await
                .unwrap(),
            InsertValidatedTransactionResult::Stored { inserted_count: 0 },
        );
        assert_eq!(
            db.insert_validated_transaction(valid_record.clone(), valid_meta).await.unwrap(),
            InsertValidatedTransactionResult::Stored { inserted_count: 0 },
        );
        assert_eq!(db.load_private_record(valid_id).await.unwrap().as_ref(), Some(&valid_record));
        assert_record_variants(&db, valid_id, valid_meta, [valid_record, duplicate_record]).await;
        assert_eq!(
            db.load_validated_transactions(vec![valid_id]).await.unwrap()[&valid_id],
            [valid_meta]
        );
        assert_eq!(db.count_validated_transactions().await.unwrap(), 1);
    }

    fn record_hash(record: &StoredPrivateRecord) -> Word {
        miden_protocol::Hasher::hash(&miden_node_persistence::encode(record))
    }

    async fn assert_record_variants(
        db: &ValidatorDbReader,
        id: TransactionId,
        metadata: ValidatedTransactionMetadata,
        records: [StoredPrivateRecord; 2],
    ) {
        let mut hashes = records.each_ref().map(record_hash);
        hashes.sort_by_key(Word::as_bytes);
        let PrivateRecordSelection::Ambiguous(actual) =
            db.select_private_record(id, None, None).await.unwrap()
        else {
            panic!("expected both ciphertexts")
        };
        assert_eq!(actual, hashes);
        for expected in records {
            let selected = record_hash(&expected);
            assert!(
                db.read("check_metadata", move |tx| tx.existing_record(id, metadata, selected))
                    .await
                    .unwrap()
            );
            let PrivateRecordSelection::Found { hash, record } =
                db.select_private_record(id, Some(selected), None).await.unwrap()
            else {
                panic!("missing ciphertext for {selected}")
            };
            assert_eq!(hash, selected);
            assert_eq!(*record, expected);
        }
    }

    #[tokio::test]
    async fn load_initial_metrics_reports_persisted_state() {
        let temp_dir = tempfile::tempdir().expect("failed to create temp directory");
        let db = setup(temp_dir.path().join("validator.sqlite3")).await.unwrap();

        // A freshly bootstrapped database is empty.
        let metrics = db.load_initial_metrics().await.unwrap();
        assert_eq!(metrics.chain_tip, 0);
        assert_eq!(metrics.validated_transactions, 0);
    }

    #[tokio::test]
    async fn corruption_prevents_reads_and_exact_retry_acknowledgement() {
        let temp_dir = tempfile::tempdir().unwrap();
        let db = setup(temp_dir.path().join("validator.sqlite3")).await.unwrap();
        let id = TransactionId::from_raw(Word::from([5u32, 6, 7, 8]));
        let record = private_record(id, 9);
        let config = test_protocol_config();
        let genesis = genesis_header(&config);
        db.upsert_block_header_with_protocol_config(genesis.clone(), Some(config))
            .await
            .unwrap();
        let meta = ValidatedTransactionMetadata {
            account_id: miden_protocol::testing::account_id::ACCOUNT_ID_PRIVATE_SENDER
                .try_into()
                .unwrap(),
            ref_block_num: BlockNumber::GENESIS,
            ref_block_commitment: genesis.commitment(),
            expiration_block_num: BlockNumber::ONE,
        };
        assert_eq!(
            db.insert_validated_transaction(record.clone(), meta).await.unwrap(),
            InsertValidatedTransactionResult::Stored { inserted_count: 1 }
        );
        let key = SigningKey::read_from_bytes(&[7; 32]).unwrap().public_key();
        assert!(matches!(
            db.select_private_record(id, None, Some(&key)).await.unwrap(),
            PrivateRecordSelection::Found { .. }
        ));
        assert!(matches!(
            db.select_private_record(id, None, Some(&SigningKey::new().public_key()))
                .await
                .unwrap(),
            PrivateRecordSelection::Missing
        ));
        db.insert_validated_private_transaction(private_record(id, 10)).await.unwrap();
        assert!(
            matches!(db.select_private_record(id, None, Some(&key)).await.unwrap(), PrivateRecordSelection::Ambiguous(hashes) if hashes.len() == 2)
        );
        let hash = miden_protocol::Hasher::hash(&miden_node_persistence::encode(&record));
        db.insert_legacy_signed_block(
            block_with_header(BlockHeader::mock(1, None, None, &[])),
            ProtocolConfig::mock(),
            vec![id],
        )
        .await
        .unwrap();
        db.execute_raw_sql("UPDATE validated_transactions SET cipher_nonce = zeroblob(24)")
            .await
            .unwrap();
        for error in [
            db.insert_validated_transaction(record, meta).await.unwrap_err(),
            db.select_private_record(id, Some(hash), None).await.unwrap_err(),
            db.list_validated_transactions(ListTransactionsParams {
                start: None,
                block_to: None,
                limit: 1,
                include_records: true,
            })
            .await
            .unwrap_err(),
            db.load_private_records_by_key_epoch(operator_keys()[0].key_epoch())
                .await
                .unwrap_err(),
            db.load_private_records_by_setup_context(operator_keys()[0].setup_context_id())
                .await
                .unwrap_err(),
        ] {
            let DatabaseError::ConversionSqlToRust {
                to: "StoredPrivateRecord",
                inner: Some(cause),
            } = error
            else {
                panic!("unexpected failure: {error:?}");
            };
            assert_eq!(cause.to_string(), format!("record hash mismatch for transaction {id}"));
        }
        assert_eq!(db.count_validated_transactions().await.unwrap(), 1);
    }

    #[tokio::test]
    async fn private_record_indexes_work() {
        let transaction_id = TransactionId::from_raw(Word::from([5u32, 6, 7, 8]));
        let mut expected = [9, 10].map(|seed| private_record(transaction_id, seed));
        expected.sort_by_key(|record| record_hash(record).as_bytes());
        for order in [[0, 1], [1, 0]] {
            let temp_dir = tempfile::tempdir().unwrap();
            let db = setup(temp_dir.path().join("validator.sqlite3")).await.unwrap();
            for index in order {
                db.insert_validated_private_transaction(expected[index].clone()).await.unwrap();
            }
            let first = &expected[order[0]];
            assert_eq!(db.load_private_record(transaction_id).await.unwrap().as_ref(), Some(first));
            let by_epoch =
                db.load_private_records_by_key_epoch(first.context().key_epoch()).await.unwrap();
            assert_eq!(by_epoch, expected);
            let by_setup = db
                .load_private_records_by_setup_context(*first.setup_context_id())
                .await
                .unwrap();
            assert_eq!(by_setup, expected);
        }
    }

    #[tokio::test]
    async fn private_record_rejects_unsupported_formats() {
        let temp_dir = tempfile::tempdir().unwrap();
        let db = setup(temp_dir.path().join("validator.sqlite3")).await.unwrap();
        let transaction_id = TransactionId::from_raw(Word::from([5u32, 6, 7, 8]));
        db.insert_validated_private_transaction(private_record(transaction_id, 9))
            .await
            .unwrap();

        for format_version in [2_u32, 3, u32::MAX] {
            db.writer
                .write("set unsupported record format", move |tx| {
                    tx.execute(
                        "UPDATE validated_transactions SET format_version = ? WHERE id = ?",
                        &[&i64::from(format_version), &transaction_id],
                    )
                })
                .await
                .unwrap();

            let error = db.load_private_record(transaction_id).await.unwrap_err();
            assert!(matches!(
                error,
                DatabaseError::ConversionSqlToRust { inner: Some(source), .. }
                    if matches!(
                        source.downcast_ref::<PrivateRecordError>(),
                        Some(PrivateRecordError::UnsupportedFormat(version))
                            if *version == format_version,
                    ),
            ));
        }
    }

    /// Validated transactions that are not part of a signed block have no position in the committed
    /// order, so the listing does not surface them at all.
    #[tokio::test]
    async fn uncommitted_transactions_are_not_listed() {
        let temp_dir = tempfile::tempdir().expect("failed to create temp directory");
        let db = setup(temp_dir.path().join("validator.sqlite3")).await.unwrap();
        let transaction_ids = [
            TransactionId::from_raw(Word::from([9u32, 0, 0, 0])),
            TransactionId::from_raw(Word::from([1u32, 0, 0, 0])),
        ];
        for (transaction_id, seed) in transaction_ids.into_iter().zip([1u8, 2]) {
            db.insert_validated_private_transaction(private_record(transaction_id, seed))
                .await
                .unwrap();
        }

        let params = ListTransactionsParams {
            start: None,
            block_to: None,
            limit: 10,
            include_records: false,
        };
        assert_eq!(db.list_validated_transactions(params).await.unwrap().transactions, []);
        // They remain reachable by transaction id.
        assert!(db.load_private_record(transaction_ids[0]).await.unwrap().is_some());
    }

    /// A signed block links its transactions in block order; replacing the block at the same height
    /// deletes the replaced block's links along with its header.
    #[tokio::test]
    async fn insert_signed_block_links_and_relinks_transactions() {
        let temp_dir = tempfile::tempdir().expect("failed to create temp directory");
        let db = setup(temp_dir.path().join("validator.sqlite3")).await.unwrap();
        let transaction_ids = (1u64..=3)
            .map(|i| TransactionId::from_raw(Word::try_from([i, i, i, i]).unwrap()))
            .collect::<Vec<_>>();
        for (seed, transaction_id) in [1u8, 2, 3].into_iter().zip(&transaction_ids) {
            db.insert_validated_private_transaction(private_record(*transaction_id, seed))
                .await
                .unwrap();
        }

        let header = BlockHeader::mock(7, None, None, &[]);
        db.insert_legacy_signed_block(
            block_with_header(header.clone()),
            ProtocolConfig::mock(),
            vec![transaction_ids[0], transaction_ids[1]],
        )
        .await
        .unwrap();

        let params = ListTransactionsParams {
            start: None,
            block_to: None,
            limit: 10,
            include_records: false,
        };
        let listed = db.list_validated_transactions(params).await.unwrap().transactions;
        assert_eq!(
            listed
                .iter()
                .map(|item| (item.transaction_id, item.block_num, item.block_tx_index))
                .collect::<Vec<_>>(),
            vec![
                (transaction_ids[0], BlockNumber::from(7u32), 0),
                (transaction_ids[1], BlockNumber::from(7u32), 1),
            ],
        );

        // Replace the block at the same height with one that only includes the third transaction.
        // The two transactions the replacement drops go back to being uncommitted, and stop being
        // listed.
        db.replace_legacy_signed_block(
            block_with_header(header),
            ProtocolConfig::mock(),
            vec![transaction_ids[2]],
        )
        .await
        .unwrap();

        let listed = db.list_validated_transactions(params).await.unwrap().transactions;
        assert_eq!(
            listed
                .iter()
                .map(|item| (item.transaction_id, item.block_num, item.block_tx_index))
                .collect::<Vec<_>>(),
            vec![(transaction_ids[2], BlockNumber::from(7u32), 0)],
        );
    }

    /// A listing keeps its records and chain tip consistent even when the tip is replaced and
    /// advanced while its read snapshot is open.
    #[tokio::test]
    async fn listing_snapshot_survives_tip_replacement_and_advance() {
        let directory = tempfile::tempdir().unwrap();
        let db = setup(directory.path().join("validator.sqlite3")).await.unwrap();
        let original_id = TransactionId::from_raw(Word::from([1u32, 0, 0, 0]));
        let replacement_id = TransactionId::from_raw(Word::from([2u32, 0, 0, 0]));
        let original_record = private_record(original_id, 1);
        let replacement_record = private_record(replacement_id, 2);
        for record in [&original_record, &replacement_record] {
            db.insert_validated_private_transaction(record.clone()).await.unwrap();
        }
        let header = protocol_config_history::header_at(
            &genesis_header(&ProtocolConfig::mock()),
            1,
            &ProtocolConfig::mock(),
        );
        let original_block = block_with_header(header.clone());
        let replacement_header = header_with_next_timestamp(&header);
        let replacement_block = block_with_header(replacement_header.clone());
        db.insert_legacy_signed_block(
            original_block.clone(),
            ProtocolConfig::mock(),
            vec![original_id],
        )
        .await
        .unwrap();

        let snapshot = db.reader.reader.begin_read().await.unwrap();
        let tip = snapshot
            .run("pin_listing_snapshot", |tx| ReadTransaction::new(tx).select_chain_tip())
            .await
            .unwrap();
        assert_eq!(tip.unwrap().block_num(), BlockNumber::from(1u32));

        db.replace_legacy_signed_block(
            replacement_block.clone(),
            ProtocolConfig::mock(),
            vec![replacement_id],
        )
        .await
        .unwrap();
        db.insert_legacy_signed_block(
            block_with_header(BlockHeader::mock(2, None, None, &[])),
            ProtocolConfig::mock(),
            Vec::new(),
        )
        .await
        .unwrap();

        let params = ListTransactionsParams {
            start: None,
            block_to: None,
            limit: 10,
            include_records: true,
        };
        let page = snapshot
            .run("list_snapshot", move |tx| queries::list_validated_transactions(tx, &params))
            .await
            .unwrap();
        assert_eq!(page.chain_tip, BlockNumber::from(1u32));
        assert_eq!(page.transactions.len(), 1);
        assert_eq!(page.transactions[0].transaction_id, original_id);
        assert_eq!(page.transactions[0].block_num, page.chain_tip);
        assert_eq!(page.transactions[0].record.as_ref(), Some(&original_record));
        assert_eq!(
            snapshot
                .run("snapshot_block", |tx| queries::load_block(tx, 1.into()))
                .await
                .unwrap(),
            Some(original_block)
        );
        assert_eq!(db.load_block(1.into()).await.unwrap(), Some(replacement_block));
        snapshot.close().await.unwrap();

        let current = db.list_validated_transactions(params).await.unwrap();
        assert_eq!(current.chain_tip, BlockNumber::from(2u32));
        assert_eq!(current.transactions.len(), 1);
        assert_eq!(current.transactions[0].transaction_id, replacement_id);
        assert_eq!(current.transactions[0].block_num, BlockNumber::from(1u32));
        assert_eq!(current.transactions[0].record.as_ref(), Some(&replacement_record));
    }

    /// A full sweep pages through committed transactions in committed order, honoring the row limit
    /// exactly, with each page resuming one position past the last row of the previous one.
    #[tokio::test]
    async fn list_validated_transactions_pages_in_committed_order() {
        let temp_dir = tempfile::tempdir().expect("failed to create temp directory");
        let db = setup(temp_dir.path().join("validator.sqlite3")).await.unwrap();
        let transaction_ids = (1u64..=5)
            .map(|i| TransactionId::from_raw(Word::try_from([i, i, i, i]).unwrap()))
            .collect::<Vec<_>>();
        for (seed, transaction_id) in (1u8..=5).zip(&transaction_ids) {
            db.insert_validated_private_transaction(private_record(*transaction_id, seed))
                .await
                .unwrap();
        }
        let first = db.load_private_record(transaction_ids[1]).await.unwrap().unwrap();
        db.insert_validated_private_transaction(private_record(transaction_ids[1], 7))
            .await
            .unwrap();
        // Blocks 1 and 2 include two transactions each; the fifth is never committed. The later
        // insertion is committed in the earlier block, to prove the listing follows committed order
        // rather than insertion order.
        let block_1 = BlockHeader::mock(1, None, None, &[]);
        let block_2 = BlockHeader::mock(2, None, None, &[]);
        db.insert_legacy_signed_block(
            block_with_header(block_1),
            ProtocolConfig::mock(),
            vec![transaction_ids[3], transaction_ids[0]],
        )
        .await
        .unwrap();
        db.insert_legacy_signed_block(
            block_with_header(block_2),
            ProtocolConfig::mock(),
            vec![transaction_ids[1], transaction_ids[2]],
        )
        .await
        .unwrap();
        let expected_order =
            [transaction_ids[3], transaction_ids[0], transaction_ids[1], transaction_ids[2]];

        // Sweep with a limit of three: the first page ends mid-block, and the next page resumes one
        // position past the last row returned.
        let mut swept = Vec::new();
        let mut start = None;
        loop {
            let params = ListTransactionsParams {
                start,
                block_to: None,
                limit: 3,
                include_records: false,
            };
            let page = db.list_validated_transactions(params).await.unwrap().transactions;
            let Some(last) = page.last() else { break };
            assert!(page.len() <= 3, "a page must honor the row limit");
            start = Some((last.block_num, last.block_tx_index + 1));
            swept.extend(page.into_iter().map(|item| item.transaction_id));
        }
        assert_eq!(swept, expected_order);
        let page = db
            .list_validated_transactions(ListTransactionsParams {
                start: Some((BlockNumber::from(2u32), 0)),
                block_to: None,
                limit: 1,
                include_records: true,
            })
            .await
            .unwrap();
        let item = &page.transactions[0];
        assert_eq!(
            item.record_hash,
            miden_protocol::Hasher::hash(&miden_node_persistence::encode(&first))
        );
        assert_eq!(item.record.as_ref(), Some(&first));

        // Bounding by block number: `start` excludes block 1, `block_to` excludes block 2.
        let from_block_2 = db
            .list_validated_transactions(ListTransactionsParams {
                start: Some((BlockNumber::from(2u32), 0)),
                block_to: None,
                limit: 10,
                include_records: false,
            })
            .await
            .unwrap();
        assert_eq!(
            from_block_2
                .transactions
                .iter()
                .map(|item| item.transaction_id)
                .collect::<Vec<_>>(),
            vec![transaction_ids[1], transaction_ids[2]],
        );
        let up_to_block_1 = db
            .list_validated_transactions(ListTransactionsParams {
                start: None,
                block_to: Some(BlockNumber::from(1u32)),
                limit: 10,
                include_records: false,
            })
            .await
            .unwrap();
        assert_eq!(
            up_to_block_1
                .transactions
                .iter()
                .map(|item| item.transaction_id)
                .collect::<Vec<_>>(),
            vec![transaction_ids[3], transaction_ids[0]],
        );
    }

    #[tokio::test]
    async fn stored_private_record_opens_with_threshold_shares() {
        let temp_dir = tempfile::tempdir().expect("failed to create temp directory");
        let db = setup(temp_dir.path().join("validator.sqlite3")).await.unwrap();
        let operators = operator_keys();
        let transaction_id = TransactionId::from_raw(Word::from([9u32, 10, 11, 12]));
        let context = PrivateRecordContext::new(CHAIN_ID, operators[0].key_epoch(), transaction_id);
        let plaintext = b"private transaction inputs";
        let mut seal_rng = ChaCha20Rng::from_seed([40; 32]);
        let record = PrivateRecordSealer::from_operator_key(&operators[0])
            .seal(&mut seal_rng, record_id(transaction_id), context, plaintext)
            .unwrap();
        db.insert_validated_private_transaction(record).await.unwrap();

        let stored = db.load_private_record(transaction_id).await.unwrap().unwrap();
        let request = PrivateRecordShareRequest::for_record(&stored);
        let mut first_rng = ChaCha20Rng::from_seed([41; 32]);
        let mut second_rng = ChaCha20Rng::from_seed([42; 32]);
        let shares = [
            operators[0]
                .issue_private_record_share(&mut first_rng, &request, &stored)
                .unwrap(),
            operators[1]
                .issue_private_record_share(&mut second_rng, &request, &stored)
                .unwrap(),
        ];

        let opened = PrivateRecordCombiner::from_operator_key(&operators[2])
            .unwrap()
            .open(&request, &stored, &shares)
            .unwrap();
        assert_eq!(opened.as_slice(), plaintext);
    }

    #[tokio::test]
    async fn private_record_schema_has_required_indexes() {
        let temp_dir = tempfile::tempdir().expect("failed to create temp directory");
        let db = setup(temp_dir.path().join("validator.sqlite3")).await.unwrap();

        let schema = db
            .reader
            .reader
            .read("private_record_schema", |tx| {
                tx.query(
                    "SELECT sql FROM sqlite_schema \
                     WHERE tbl_name IN ('validated_transactions', 'block_transactions') \
                       AND sql IS NOT NULL \
                     ORDER BY name",
                    &[],
                    |row| row.get::<String>(0),
                )
            })
            .await
            .unwrap()
            .join("\n");

        assert!(schema.contains("insertion_sequence    INTEGER PRIMARY KEY AUTOINCREMENT"));
        assert!(schema.contains("UNIQUE (id, record_hash)"));
        assert!(schema.contains("idx_validated_transactions_key_epoch"));
        assert!(schema.contains("idx_validated_transactions_setup_context_id"));
        assert!(schema.contains("PRIMARY KEY (block_num, block_tx_index)"));
    }
}
