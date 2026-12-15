//! The `create-proofs` orchestrator and everything it needs to build the
//! proven-tx bundle locally:
//!
//! - `run` orchestrates the genesis fetch + faucet/wallet construction + mint phase + consume phase
//!   + final write-out to `./benchmark-proofs/`.
//! - `create_faucet` / `create_wallet` build the accounts the bench uses.
//! - `BenchmarkDataStore` is the in-memory `DataStore` impl that feeds the `TransactionExecutor`
//!   while we generate proofs locally.

use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use miden_node_proto::DecodeMessageExt;
use miden_node_proto::clients::RpcClient;
use miden_protocol::account::auth::{AuthScheme, AuthSecretKey};
use miden_protocol::account::{
    Account,
    AccountBuilder,
    AccountComponent,
    AccountId,
    AccountType,
    PartialAccount,
    StorageMapKey,
};
use miden_protocol::asset::{Asset, AssetId, AssetWitness, FungibleAsset, TokenSymbol};
use miden_protocol::block::code_tree::{CodeTreeRoot, CodeWitness};
use miden_protocol::block::{BlockHeader, BlockNumber};
use miden_protocol::code::ProcedureRoot;
use miden_protocol::crypto::dsa::falcon512_eidos::{PublicKey, SecretKey};
use miden_protocol::crypto::rand::EidosRandomCoin;
use miden_protocol::note::{Note, PartialNote};
use miden_protocol::protocol_config::ProtocolConfig;
use miden_protocol::transaction::{
    AccountInputs,
    InputNote,
    InputNotes,
    PartialBlockchain,
    ProvableTransaction,
    ProvenTransaction,
    TransactionArgs,
    TransactionInputs,
};
use miden_protocol::vm::FutureMaybeSend;
use miden_protocol::{Felt, MastForest, Word};
use miden_standards::account::auth::{Approver, AuthSingleSig};
use miden_standards::account::faucets::{FungibleFaucet, TokenName};
use miden_standards::account::policies::{BurnPolicy, MintPolicy, TokenPolicyManager};
use miden_standards::account::wallets::BasicWallet;
use miden_standards::note::P2idNote;
use miden_standards::tx_script::SendNotesTransactionScript;
use miden_tx::auth::BasicAuthenticator;
use miden_tx::{
    DataStore,
    DataStoreError,
    LoadedMastForest,
    MastForestStore,
    TransactionExecutor,
    TransactionMastStore,
};
use rand::RngExt;
use rayon::prelude::*;
use url::Url;

use crate::artifacts::{write_inputs, write_transactions};
use crate::prover::BenchmarkProver;
use crate::rpc_state::fetch_chain_tip_state;
use crate::summary::print_proving_summary;
use crate::{PROOFS_DIR, create_genesis_aware_rpc_client, get_genesis_header_request};

// CONSTANTS
// ================================================================================================

/// Maximum number of output notes packed into a single mint transaction.
///
/// 100 notes (~3.3 MB) keeps us comfortably under the 4 MiB gRPC limit with margin for the proof
/// growing slightly linearly in the note count.
const MAX_NOTES_PER_MINT_TX: usize = 100;

// PROVING TASK HELPERS
// ================================================================================================

/// Result of a single proving job: the proof attempt and the wall time it spent (which, for the
/// remote path, includes rate-limit and retry waits).
type ProveOutcome = (anyhow::Result<ProvenTransaction>, Duration);

/// Accumulates the proving jobs of one phase, dispatching them according to the prover's strategy:
///
/// - [`BenchmarkProver::supports_concurrent_proving`] true (remote): each job is spawned as a task
///   and awaited at [`collect`](Self::collect) time, so proving overlaps with later executions while
///   the prover's own rate limiter + in-flight cap bound the concurrency.
/// - false (local): each job runs inline and sequentially as it is submitted, since local proving is
///   single-process and memory-heavy.
enum ProofCollector {
    Sequential(Vec<ProveOutcome>),
    Concurrent(Vec<tokio::task::JoinHandle<ProveOutcome>>),
}

impl ProofCollector {
    fn new(prover: &BenchmarkProver, capacity: usize) -> Self {
        if prover.supports_concurrent_proving() {
            Self::Concurrent(Vec::with_capacity(capacity))
        } else {
            Self::Sequential(Vec::with_capacity(capacity))
        }
    }

    /// Submits one executed transaction for proving.
    ///
    /// The remote prover uses a concurrent task and returns immediately. The local prover blocks
    /// until it completes the proof.
    async fn submit(&mut self, prover: &Arc<BenchmarkProver>, executed_tx: ProvableTransaction) {
        match self {
            Self::Concurrent(tasks) => {
                let prover = Arc::clone(prover);
                tasks.push(tokio::spawn(async move {
                    let prove_t0 = Instant::now();
                    let result = prover.prove(executed_tx).await;
                    (result, prove_t0.elapsed())
                }));
            },
            Self::Sequential(outcomes) => {
                let prove_t0 = Instant::now();
                // Box the proof future so it doesn't inflate the caller's (`run`) future, which the
                // spawned remote path keeps off-stack via `tokio::spawn`.
                let result = Box::pin(prover.prove(executed_tx)).await;
                outcomes.push((result, prove_t0.elapsed()));
            },
        }
    }

    /// Gather every proof in submission order, returning them plus the summed per-job wall time. If
    /// any job fails (or a spawned task panics) we print the error and exit with a non-zero status.
    /// Proven txs later in the bundle reference earlier ones, so a single failure makes the bundle
    /// unusable anyway.
    async fn collect(self, label: &str) -> (Vec<ProvenTransaction>, Duration) {
        let outcomes = match self {
            Self::Sequential(outcomes) => outcomes,
            Self::Concurrent(tasks) => {
                let mut outcomes = Vec::with_capacity(tasks.len());
                for (i, handle) in tasks.into_iter().enumerate() {
                    outcomes.push(handle.await.unwrap_or_else(|err| {
                        eprintln!("{label} proving task {i} panicked: {err}");
                        std::process::exit(1);
                    }));
                }
                outcomes
            },
        };

        let mut proofs = Vec::with_capacity(outcomes.len());
        let mut total = Duration::ZERO;
        for (i, (result, elapsed)) in outcomes.into_iter().enumerate() {
            total += elapsed;
            match result {
                Ok(tx) => proofs.push(tx),
                Err(err) => {
                    eprintln!("{label} proving failed for tx {i}: {err:#}");
                    std::process::exit(1);
                },
            }
        }
        (proofs, total)
    }
}

// ORCHESTRATOR
// ================================================================================================

#[expect(
    clippy::too_many_lines,
    reason = "single linear orchestration of genesis fetch + mint phase + consume phase; \
              splitting would just shuffle locals (faucet, data_store, authenticator) around"
)]
pub(crate) async fn run(
    rpc_url: Url,
    num_transactions: u64,
    remote_prover_url: Option<String>,
    max_decoding_message_size: usize,
) {
    let mut rpc_client = create_genesis_aware_rpc_client(
        &rpc_url,
        Duration::from_secs(10),
        max_decoding_message_size,
    )
    .await
    .unwrap();

    println!("Fetching genesis block header from {rpc_url}...");
    let genesis_header_proto = rpc_client
        .get_block_header_by_number(get_genesis_header_request())
        .await
        .unwrap()
        .into_inner()
        .block_header
        .expect("RPC returned no block header");
    // SAFETY: Genesis has no parent. This benchmark trusts the configured RPC for genesis.
    let genesis_header: BlockHeader = genesis_header_proto.decode_and_build_unchecked().unwrap();
    println!("Fetching chain tip state...");
    let (ref_block_header, protocol_config, partial_blockchain) =
        fetch_chain_tip_state(&mut rpc_client, &genesis_header)
            .await
            .expect("failed to fetch the chain tip transaction anchor");
    let ref_block_num = ref_block_header.block_num();

    println!("Creating faucet...");
    let (mut faucet, faucet_secret_key) = create_faucet();

    let coin_seed: [u64; 4] = rand::rng().random();
    let mut seed_rng = EidosRandomCoin::new(coin_seed.map(Felt::new_unchecked).into());
    let wallet_secret_key = SecretKey::with_rng(&mut rand::rng());
    let wallet_public_key = wallet_secret_key.public_key();

    println!("Creating {num_transactions} wallets in parallel...");
    let wallets: Vec<Account> = (0..num_transactions)
        .into_par_iter()
        .map(|index| create_wallet(&wallet_public_key, index))
        .collect();

    let mut data_store = BenchmarkDataStore::new(
        rpc_client,
        ref_block_header.clone(),
        protocol_config,
        partial_blockchain,
    );
    data_store.add_account(faucet.clone());
    for wallet in &wallets {
        data_store.add_account(wallet.clone());
    }

    let authenticator = BasicAuthenticator::new(&[
        AuthSecretKey::Falcon512Eidos(faucet_secret_key),
        AuthSecretKey::Falcon512Eidos(wallet_secret_key),
    ]);

    let prover = Arc::new(match remote_prover_url {
        Some(url) => {
            println!("Using remote prover at {url} (rate-limited ramp from 1 to 10 req/s).");
            BenchmarkProver::remote(&url, max_decoding_message_size)
                .expect("remote prover client should be constructed")
        },
        None => BenchmarkProver::local(),
    });
    let faucet_id = faucet.id();

    // Mint phase: executions are sequential (each mutates the shared faucet), but proving runs
    // concurrently on the prover (under the rate limiter when remote). Each mint tx emits as many
    // output notes as execution allows (`MAX_NOTES_PER_MINT_TX`), one per destination wallet, so
    // the sequential phase shrinks from `num_transactions` txs to `ceil(num_transactions /
    // MAX_NOTES_PER_MINT_TX)` while still producing exactly one note per wallet for the consume
    // phase to spend.
    let num_mint_txs = (num_transactions as usize).div_ceil(MAX_NOTES_PER_MINT_TX);
    println!(
        "Executing {num_mint_txs} mint transactions (sequential, up to {MAX_NOTES_PER_MINT_TX} \
         notes each, {num_transactions} notes total)..."
    );
    let mut mint_proofs = ProofCollector::new(&prover, num_mint_txs);
    let mut mint_tx_inputs: Vec<TransactionInputs> = Vec::with_capacity(num_mint_txs);
    let mut mint_notes: Vec<Note> = Vec::with_capacity(num_transactions as usize);
    let mint_phase_start = Instant::now();
    let mut mint_exec_total = Duration::ZERO;

    for (mint_tx_index, wallet_chunk) in wallets.chunks(MAX_NOTES_PER_MINT_TX).enumerate() {
        // One P2ID note per wallet in this chunk; they all become output notes of a single mint tx.
        let notes: Vec<Note> = wallet_chunk
            .iter()
            .map(|wallet| {
                let asset = Asset::from(FungibleAsset::new(faucet_id, 10).unwrap());
                P2idNote::builder()
                    .sender(faucet_id)
                    .target(wallet.id())
                    .asset(asset)
                    .note_type(miden_protocol::note::NoteType::Public)
                    .generate_serial_number(&mut seed_rng)
                    .build()
                    .expect("note creation failed")
                    .into()
            })
            .collect();

        let partial_notes: Vec<PartialNote> = notes.iter().map(|n| n.clone().into()).collect();
        let code_interface = faucet.code_interface();
        let script = SendNotesTransactionScript::new(&code_interface, &partial_notes)
            .expect("failed to build mint send-notes script");

        let mut tx_args = TransactionArgs::default()
            .with_tx_script_and_args(script.tx_script().clone(), script.tx_script_args());
        for note in &notes {
            tx_args.add_output_note_recipient(note.recipient().clone());
        }

        let executor = TransactionExecutor::new(&data_store).with_authenticator(&authenticator);

        let exec_t0 = Instant::now();
        let executed_tx = Box::pin(executor.execute_provable_transaction(
            faucet_id,
            ref_block_num,
            InputNotes::default(),
            tx_args,
        ))
        .await
        .expect("failed to execute mint transaction");
        mint_exec_total += exec_t0.elapsed();

        let tx_inputs = executed_tx.executed_transaction().tx_inputs().clone();
        let patch = executed_tx.executed_transaction().account_patch().clone();

        // Evolve the faucet state for the next iteration before we hand the executed tx off for
        // proving. The first mint tx also creates the faucet on-chain.
        faucet.apply_patch(&patch).expect("failed to apply faucet patch");
        data_store.add_account(faucet.clone());

        mint_proofs.submit(&prover, executed_tx).await;
        mint_tx_inputs.push(tx_inputs);
        mint_notes.extend(notes);

        println!(
            "  executed {} / {num_mint_txs} mint txs ({} / {num_transactions} notes)",
            mint_tx_index + 1,
            mint_notes.len(),
        );
    }

    println!("Awaiting {num_mint_txs} mint proofs...");
    let (mint_txs, mint_prove_total) = mint_proofs.collect("mint").await;
    let mint_phase_elapsed = mint_phase_start.elapsed();
    print_proving_summary(
        "Mint",
        num_mint_txs as u64,
        mint_phase_elapsed,
        mint_exec_total,
        mint_prove_total,
    );

    // Consume phase — same shape: sequential executions; proving dispatched per the prover
    // strategy.
    println!("Executing {num_transactions} consume transactions (sequential)...");
    let mut consume_proofs = ProofCollector::new(&prover, num_transactions as usize);
    let mut consume_tx_inputs: Vec<TransactionInputs> =
        Vec::with_capacity(num_transactions as usize);
    let consume_phase_start = Instant::now();
    let mut consume_exec_total = Duration::ZERO;

    for index in 0..num_transactions {
        let wallet_id = wallets[index as usize].id();
        let note = mint_notes[index as usize].clone();
        let input_note = InputNote::Unauthenticated { note };
        let input_notes =
            InputNotes::new(vec![input_note]).expect("failed to construct input notes for consume");

        let executor = TransactionExecutor::new(&data_store).with_authenticator(&authenticator);

        let exec_t0 = Instant::now();
        let executed_tx = Box::pin(executor.execute_provable_transaction(
            wallet_id,
            ref_block_num,
            input_notes,
            TransactionArgs::default(),
        ))
        .await
        .expect("failed to execute consume transaction");
        consume_exec_total += exec_t0.elapsed();

        let tx_inputs = executed_tx.executed_transaction().tx_inputs().clone();

        consume_proofs.submit(&prover, executed_tx).await;
        consume_tx_inputs.push(tx_inputs);

        if (index + 1) % 10 == 0 || index + 1 == num_transactions {
            println!("  executed {} / {num_transactions} consume txs", index + 1);
        }
    }

    println!("Awaiting {num_transactions} consume proofs...");
    let (consume_txs, consume_prove_total) = consume_proofs.collect("consume").await;
    let consume_phase_elapsed = consume_phase_start.elapsed();
    print_proving_summary(
        "Consume",
        num_transactions,
        consume_phase_elapsed,
        consume_exec_total,
        consume_prove_total,
    );

    let out_dir = PathBuf::from(PROOFS_DIR);
    println!("Writing proofs to {}/", out_dir.display());
    fs_err::create_dir_all(&out_dir).unwrap();
    write_transactions(&out_dir.join("mint_txs.bin"), &mint_txs)
        .expect("failed to write mint transactions");
    write_inputs(&out_dir.join("mint_tx_inputs.bin"), &mint_tx_inputs)
        .expect("failed to write mint inputs");
    write_transactions(&out_dir.join("consume_txs.bin"), &consume_txs)
        .expect("failed to write consume transactions");
    write_inputs(&out_dir.join("consume_tx_inputs.bin"), &consume_tx_inputs)
        .expect("failed to write consume inputs");
    println!("Done.");
}

// ACCOUNT BUILDERS
// ================================================================================================

/// Creates a new faucet account and returns it alongside its secret key.
fn create_faucet() -> (Account, SecretKey) {
    let key_pair = SecretKey::with_rng(&mut rand::rng());
    let init_seed = [0_u8; 32];

    let fungible_faucet: AccountComponent = FungibleFaucet::builder()
        .name(TokenName::new("BENCHMARK").unwrap())
        .symbol(TokenSymbol::new("BCM").unwrap())
        .decimals(2)
        .max_supply(FungibleAsset::MAX_AMOUNT)
        .build()
        .unwrap()
        .into();

    let faucet = AccountBuilder::new(init_seed)
        .account_type(AccountType::Private)
        .with_component(fungible_faucet)
        .with_components(
            TokenPolicyManager::builder()
                .active_mint_policy(MintPolicy::allow_all())
                .active_burn_policy(BurnPolicy::allow_all())
                .build(),
        )
        .with_component(AuthSingleSig::new(Approver::new(
            key_pair.public_key().into(),
            AuthScheme::Falcon512Eidos,
        )))
        .build()
        .unwrap();
    (faucet, key_pair)
}

/// Creates a new wallet account with the given public key, using `index` to vary the init seed so
/// each wallet ends up with a distinct account ID.
fn create_wallet(public_key: &PublicKey, index: u64) -> Account {
    let init_seed: Vec<_> = index.to_be_bytes().into_iter().chain([0u8; 24]).collect();
    AccountBuilder::new(init_seed.try_into().unwrap())
        .account_type(AccountType::Private)
        .with_component(AuthSingleSig::new(Approver::new(
            public_key.clone().into(),
            AuthScheme::Falcon512Eidos,
        )))
        .with_component(BasicWallet)
        .build()
        .unwrap()
}

// BENCHMARK DATA STORE
// ================================================================================================

/// In-memory `DataStore` impl used to feed the [`TransactionExecutor`] when generating real proofs
/// locally. Modelled on the network-monitor's `MonitorDataStore`.
struct BenchmarkDataStore {
    rpc_client: RpcClient,
    accounts: HashMap<AccountId, Account>,
    block_header: BlockHeader,
    protocol_config: ProtocolConfig,
    partial_block_chain: PartialBlockchain,
    mast_store: TransactionMastStore,
}

impl BenchmarkDataStore {
    fn new(
        rpc_client: RpcClient,
        block_header: BlockHeader,
        protocol_config: ProtocolConfig,
        partial_block_chain: PartialBlockchain,
    ) -> Self {
        Self {
            rpc_client,
            accounts: HashMap::new(),
            block_header,
            protocol_config,
            partial_block_chain,
            mast_store: TransactionMastStore::new(),
        }
    }

    fn add_account(&mut self, account: Account) {
        self.mast_store.load_account_code(account.code());
        self.accounts.insert(account.id(), account);
    }

    fn get_account(&self, account_id: AccountId) -> Result<&Account, DataStoreError> {
        self.accounts.get(&account_id).ok_or_else(|| DataStoreError::Other {
            error_msg: "unknown account".into(),
            source: None,
        })
    }
}

impl DataStore for BenchmarkDataStore {
    fn get_transaction_inputs(
        &self,
        account_id: AccountId,
        _block_refs: BTreeSet<BlockNumber>,
    ) -> impl FutureMaybeSend<
        Result<(PartialAccount, BlockHeader, ProtocolConfig, PartialBlockchain), DataStoreError>,
    > {
        async move {
            let account = self.get_account(account_id)?;
            let partial_account = PartialAccount::from(account);
            Ok((
                partial_account,
                self.block_header.clone(),
                self.protocol_config.clone(),
                self.partial_block_chain.clone(),
            ))
        }
    }

    fn get_storage_map_witness(
        &self,
        account_id: AccountId,
        map_root: Word,
        map_key: StorageMapKey,
    ) -> impl FutureMaybeSend<Result<miden_protocol::account::StorageMapWitness, DataStoreError>>
    {
        async move {
            let account = self.get_account(account_id)?;
            for slot in account.storage().slots() {
                if let miden_protocol::account::StorageSlotContent::Map(map) = slot.content() {
                    if map.root() == map_root {
                        return Ok(map.open(&map_key));
                    }
                }
            }
            Err(DataStoreError::Other {
                error_msg: format!(
                    "no storage map with the requested root in account {account_id}"
                )
                .into(),
                source: None,
            })
        }
    }

    fn get_foreign_account_inputs(
        &self,
        _foreign_account_id: AccountId,
        _ref_block: BlockNumber,
    ) -> impl FutureMaybeSend<Result<AccountInputs, DataStoreError>> {
        async move { unimplemented!("foreign account inputs are not needed for the benchmark") }
    }

    fn get_vault_asset_witnesses(
        &self,
        account_id: AccountId,
        vault_root: Word,
        vault_keys: BTreeSet<AssetId>,
    ) -> impl FutureMaybeSend<Result<Vec<AssetWitness>, DataStoreError>> {
        async move {
            let account = self.get_account(account_id)?;

            if account.vault().root() != vault_root {
                return Err(DataStoreError::Other {
                    error_msg: "vault root mismatch".into(),
                    source: None,
                });
            }

            vault_keys
                .into_iter()
                .map(|vault_key| {
                    AssetWitness::new(account.vault().open(vault_key).into(), [vault_key]).map_err(
                        |err| DataStoreError::Other {
                            error_msg: "failed to open vault asset tree".into(),
                            source: Some(Box::new(err)),
                        },
                    )
                })
                .collect::<Result<Vec<_>, _>>()
        }
    }

    fn get_code_witnesses(
        &self,
        code_tree_root: CodeTreeRoot,
        procedure_roots: Vec<ProcedureRoot>,
    ) -> impl FutureMaybeSend<Result<Vec<CodeWitness>, DataStoreError>> {
        async move {
            self.rpc_client
                .fetch_code_witnesses(code_tree_root, &procedure_roots)
                .await
                .map_err(|err| DataStoreError::Other {
                    error_msg: "failed to fetch code witnesses".into(),
                    source: Some(err.into()),
                })
        }
    }

    /// This store has no code designated for publication in the code registry.
    fn get_code_to_register(
        &self,
        _procedure_roots: BTreeSet<ProcedureRoot>,
    ) -> impl FutureMaybeSend<Result<Vec<Arc<MastForest>>, DataStoreError>> {
        async move { Ok(Vec::new()) }
    }

    fn get_mast_forest(
        &self,
        procedure_root: ProcedureRoot,
    ) -> impl FutureMaybeSend<Result<Option<LoadedMastForest>, DataStoreError>> {
        async move { Ok(self.get(&procedure_root.as_word())) }
    }
}

impl MastForestStore for BenchmarkDataStore {
    fn get(&self, procedure_hash: &Word) -> Option<LoadedMastForest> {
        self.mast_store.get(procedure_hash)
    }
}
