mod bootstrap;
mod decrypt_private_record;
mod dkg;
mod export_private_record;
mod issue_private_record_share;
mod privacy;
mod start;
mod validator_config;

use std::net::SocketAddr;
use std::num::{NonZeroU32, NonZeroUsize};
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Context;
use base64::Engine;
use clap::Parser;
use miden_node_tracing::{OpenTelemetry, info};
use miden_node_utils::clap::GrpcOptions;
use miden_node_utils::shutdown::CancellationToken;
use miden_protocol::crypto::dsa::ecdsa_k256_keccak::SigningKey;
use miden_protocol::crypto::dsa::eddsa_25519_sha512::KeyExchangeKey;
use miden_protocol::utils::serde::{Deserializable, Serializable};
use miden_validator::{
    DataDirectory,
    DkgOutputCommitment,
    EncodedGoldenOperatorKey,
    EncodedGoldenSealingBundle,
    GoldenOperatorKey,
    LocalX25519TransactionInputDecrypter,
    PrivateRecordSealer,
    TransactionInputDecrypter,
    ValidatorSigner,
};
use zeroize::Zeroizing;

const ENV_DATA_DIRECTORY: &str = "MIDEN_VALIDATOR_DATA_DIRECTORY";
const ENV_LISTEN: &str = "MIDEN_VALIDATOR_LISTEN";
const ENV_SIGNING_KEY: &str = "MIDEN_VALIDATOR_SIGNING_KEY";
const ENV_SIGNING_KEY_KMS_ID: &str = "MIDEN_VALIDATOR_SIGNING_KEY_KMS_ID";
const ENV_ENCRYPTION_KEY: &str = "MIDEN_VALIDATOR_ENCRYPTION_KEY";
const ENV_ENCRYPTION_KEY_KMS_CIPHERTEXT: &str = "MIDEN_VALIDATOR_ENCRYPTION_KEY_KMS_CIPHERTEXT";
const ENV_SQLITE_CONNECTION_POOL_SIZE: &str = "MIDEN_VALIDATOR_SQLITE_CONNECTION_POOL_SIZE";
const ENV_STORAGE_KEY_FILE: &str = "MIDEN_VALIDATOR_STORAGE_KEY_FILE";
const ENV_PROVING_INPUT_RETENTION_BLOCKS: &str = "MIDEN_VALIDATOR_PROVING_INPUT_RETENTION_BLOCKS";

// VALIDATOR COMMAND
// ================================================================================================

/// Local inputs for issuing one private-record share.
#[derive(clap::Args)]
pub struct PrivateRecordShareOptions {
    /// Canonical private-record bundle for which to issue a share.
    #[arg(long, value_name = "FILE")]
    record: PathBuf,

    /// File that receives the canonical share bytes.
    #[arg(long, value_name = "FILE")]
    output: PathBuf,

    /// Canonical storage key material for this validator.
    #[command(flatten)]
    storage_key: ValidatorStorageKey,
}

/// Local inputs for recovering one private record with externally collected shares.
#[derive(clap::Args)]
pub struct PrivateRecordDecryptOptions {
    /// Canonical private-record bundle to decrypt.
    #[arg(long, value_name = "FILE")]
    record: PathBuf,

    /// Canonical share file from one participant; repeat for each required participant.
    #[arg(long = "share", required = true, value_name = "FILE")]
    shares: Vec<PathBuf>,

    /// File that receives the authenticated plaintext bytes.
    #[arg(long, value_name = "FILE")]
    output: PathBuf,

    /// Storage key bundle whose public setup matches the record.
    #[command(flatten)]
    storage_key: ValidatorStorageKey,
}

/// Local inputs for exporting one private-record bundle.
#[derive(clap::Args)]
pub struct PrivateRecordExportOptions {
    /// Directory containing the validator database that owns the record.
    #[arg(long, env = ENV_DATA_DIRECTORY, value_name = "DIR")]
    data_directory: PathBuf,

    /// Hex-encoded transaction identifier.
    #[arg(long, value_name = "TRANSACTION_ID")]
    transaction_id: String,

    /// `0x`-prefixed signing public key of the processor that produced the record.
    #[arg(long, value_name = "PROCESSOR_ID")]
    processor_id: String,

    /// Hex-encoded record hash. Required when several ciphertexts exist for this transaction.
    #[arg(long)]
    record_hash: Option<String>,

    /// File that receives the canonical private-record bundle.
    #[arg(long, value_name = "FILE")]
    output: PathBuf,
}

#[derive(Parser)]
#[command(version, about, long_about = None)]
pub enum ValidatorCommand {
    /// Seeds this validator's database from a genesis block file.
    ///
    /// Every validator runs this once before `start`, against the genesis block file produced by
    /// `miden-genesis build`. The genesis block is the chain's trust root and carries no
    /// signatures; the file must come from a trusted source.
    Bootstrap {
        /// Directory in which to store the validator's database.
        #[arg(long, env = ENV_DATA_DIRECTORY, value_name = "DIR")]
        data_directory: PathBuf,
        /// Maximum number of SQLite connections in the validator database connection pool.
        #[arg(
            long = "sqlite.connection_pool_size",
            env = ENV_SQLITE_CONNECTION_POOL_SIZE,
            default_value_t = miden_node_db::default_connection_pool_size(),
            value_name = "NUM"
        )]
        sqlite_connection_pool_size: NonZeroUsize,
        /// Genesis block file to seed this validator's database from.
        #[arg(long = "genesis", value_name = "FILE")]
        genesis_block_file: PathBuf,
    },

    /// Prints the `0x`-prefixed hex public key for the configured validator signing key.
    ///
    /// Every validator operator runs this and sends the printed key to whoever runs
    /// `miden-genesis build`, which commits the full set to the genesis header via its
    /// `--validator.key` flags.
    Pubkey {
        #[command(flatten)]
        signing_key: ValidatorSigningKey,
    },

    /// Generates a validator signing key-pair and a shared transaction encryption key.
    ///
    /// Prints hex-encoded key material to stdout: the signing secret key (`start
    /// --signing-key.hex`), its `0x`-prefixed public key (`miden-genesis build --validator.key`),
    /// and a transaction encryption key (`start --encryption-key.hex`), which must be shared by
    /// every validator in the set.
    ///
    /// Intended for local networks; production deployments should prefer KMS-backed keys
    /// (`--signing-key.kms-id`, `--encryption-key.kms-ciphertext`).
    Keygen,

    /// Applies pending validator database migrations.
    ///
    /// Cannot be run on an empty data directory; run `bootstrap` first.
    Migrate {
        /// Directory in which to store the validator's data.
        #[arg(long, env = ENV_DATA_DIRECTORY, value_name = "DIR")]
        data_directory: PathBuf,
    },

    /// Storage-key ceremonies and private-record recovery commands.
    Privacy(privacy::PrivacyOptions),

    /// Manage validator configuration changes on a running validator.
    ValidatorConfig(validator_config::ValidatorConfigOptions),

    /// Starts the validator component.
    Start {
        /// Public full-node RPC endpoint serving the committed chain used for validator catch-up.
        #[arg(long = "recovery.url", env = "MIDEN_VALIDATOR_RECOVERY_URL", value_name = "URL", value_parser = |s: &str| s.parse::<url::Url>().map(Box::new))]
        recovery_url: Box<url::Url>,

        /// Socket address at which to serve the gRPC API.
        #[arg(long = "listen", env = ENV_LISTEN, value_name = "IP:PORT")]
        listen: std::net::SocketAddr,

        /// Private administration API. Requires --storage-key-path and external authentication and
        /// network isolation.
        #[arg(
            long,
            visible_alias = "admin.listen",
            env = "MIDEN_ADMIN_LISTEN",
            value_name = "IP:PORT"
        )]
        admin_address: Option<SocketAddr>,

        #[command(flatten)]
        grpc_options: GrpcOptions,

        /// Maximum number of SQLite connections in the validator database connection pool.
        #[arg(
            long = "sqlite.connection_pool_size",
            env = ENV_SQLITE_CONNECTION_POOL_SIZE,
            default_value_t = miden_node_db::default_connection_pool_size(),
            value_name = "NUM"
        )]
        sqlite_connection_pool_size: NonZeroUsize,

        /// Number of recent blocks whose proving inputs are retained. Older inputs are pruned even
        /// if their blocks remain unproven.
        #[arg(
            long,
            env = ENV_PROVING_INPUT_RETENTION_BLOCKS,
            default_value_t = miden_validator::db::DEFAULT_PROVING_INPUT_RETENTION_BLOCKS,
            value_name = "BLOCKS"
        )]
        proving_input_retention_blocks: NonZeroU32,

        /// Directory in which to store the validator's data.
        #[arg(long, env = ENV_DATA_DIRECTORY, value_name = "DIR")]
        data_directory: PathBuf,

        /// Signing key used by the validator to sign blocks.
        #[command(flatten)]
        signing_key: ValidatorSigningKey,

        /// Shared transaction encryption key.
        #[command(flatten)]
        encryption_key: ValidatorEncryptionKey,

        /// Operator bundle with this validator's private share. Required for the admin API.
        #[arg(
            long,
            visible_alias = "storage-key.file",
            env = ENV_STORAGE_KEY_FILE,
            value_name = "FILE",
            required_unless_present = "sealing_key_path"
        )]
        storage_key_path: Option<PathBuf>,

        /// Public bundle from `privacy export-sealing-key`. Use only without the admin API.
        #[arg(
            long,
            value_name = "FILE",
            requires = "sealing_key_commitment",
            conflicts_with_all = ["storage_key_path", "admin_address"]
        )]
        sealing_key_path: Option<PathBuf>,

        /// Trusted DKG output commitment in hex. Required with --sealing-key-path.
        #[arg(
            long,
            env = "MIDEN_VALIDATOR_SEALING_KEY_COMMITMENT",
            requires = "sealing_key_path",
            value_name = "HEX"
        )]
        sealing_key_commitment: Option<DkgOutputCommitment>,
    },
}

impl ValidatorCommand {
    pub async fn handle(self, shutdown: CancellationToken) -> anyhow::Result<()> {
        match self {
            Self::Bootstrap {
                data_directory,
                sqlite_connection_pool_size,
                genesis_block_file,
            } => {
                bootstrap::bootstrap(
                    &data_directory,
                    sqlite_connection_pool_size,
                    &genesis_block_file,
                )
                .await
            },
            Self::Pubkey { signing_key } => {
                let signer = signing_key.into_signer().await?;
                println!("{}", signer.public_key());
                Ok(())
            },
            Self::Keygen => {
                let signing_key = SigningKey::new();
                let encryption_key = KeyExchangeKey::new();
                println!("signing-key: {}", hex::encode(signing_key.to_bytes()));
                println!("validator-key: {}", signing_key.public_key());
                println!("encryption-key: {}", hex::encode(encryption_key.to_bytes()));
                Ok(())
            },
            Self::Migrate { data_directory } => {
                let data_dir = DataDirectory::load(data_directory)
                    .context("failed to load validator data directory")?;
                miden_validator::db::migrate(data_dir.database_path())
                    .context("failed to apply validator database migrations")?;
                Ok(())
            },
            Self::Privacy(options) => options.handle(shutdown).await,
            Self::ValidatorConfig(options) => options.handle().await,
            Self::Start {
                recovery_url,
                listen,
                admin_address,
                grpc_options,
                signing_key,
                data_directory,
                sqlite_connection_pool_size,
                proving_input_retention_blocks,
                encryption_key,
                storage_key_path,
                sealing_key_path,
                sealing_key_commitment,
            } => {
                let address = listen;
                let (sealer, admin) = load_storage_keys(
                    storage_key_path,
                    sealing_key_path,
                    sealing_key_commitment,
                    admin_address,
                )?;
                info!(
                    "Starting validator",
                    service.name = "miden-validator",
                    service.version = env!("CARGO_PKG_VERSION"),
                    validator.listen = address.to_string(),
                    validator.admin_listen = admin_address
                        .map_or_else(|| "disabled".to_owned(), |address| address.to_string(),),
                    data.directory = data_directory.as_path(),
                    validator.signer = if signing_key.signing_key_kms_id.is_some() {
                        "kms"
                    } else {
                        "local"
                    },
                    db.sqlite.connection_pool_size = sqlite_connection_pool_size.get(),
                    validator.proving_input_retention_blocks = proving_input_retention_blocks.get()
                );

                let data_directory = DataDirectory::load(data_directory)
                    .context("failed to load validator data directory")?;

                let decrypter = encryption_key.into_decrypter().await?;

                let signer = signing_key.into_signer().await?;

                start::start(
                    address,
                    *recovery_url,
                    grpc_options,
                    start::ValidatorKeys { signer, decrypter, sealer, admin },
                    start::ValidatorDatabaseOptions {
                        data_directory,
                        connection_pool_size: sqlite_connection_pool_size,
                        proving_input_retention_blocks,
                    },
                    shutdown,
                )
                .await
            },
        }
    }

    pub fn open_telemetry(&self) -> OpenTelemetry {
        match self {
            Self::Start { .. } => OpenTelemetry::from_env().with_name("validator"),
            Self::Bootstrap { .. }
            | Self::Pubkey { .. }
            | Self::Keygen
            | Self::Privacy(_)
            | Self::ValidatorConfig(_)
            | Self::Migrate { .. } => OpenTelemetry::Disabled,
        }
    }
}

/// Configuration for the shared transaction encryption key.
#[derive(clap::Args)]
#[group(required = true, multiple = false)]
pub struct ValidatorEncryptionKey {
    /// Hex-encoded shared secret of the transaction encryption key.
    ///
    /// Unlike the per-validator signing key, this value must be identical across every
    /// validator in the set. `keygen` generates a fresh key for local networks.
    ///
    /// Cannot be used with `encryption-key.kms-ciphertext`.
    #[arg(
        long = "encryption-key.hex",
        env = ENV_ENCRYPTION_KEY,
        value_name = "VALIDATOR_ENCRYPTION_KEY"
    )]
    encryption_key: Option<String>,
    /// Base64-encoded KMS ciphertext of the shared transaction encryption key, as returned
    /// by `kms:Encrypt`.
    ///
    /// The wrapped key material is recovered at startup with `kms:Decrypt`. The ciphertext
    /// must have been produced by `kms:Encrypt` under a symmetric KMS key, whose ID is
    /// embedded in the ciphertext blob.
    ///
    /// Cannot be used with `encryption-key.hex`.
    #[arg(
        long = "encryption-key.kms-ciphertext",
        env = ENV_ENCRYPTION_KEY_KMS_CIPHERTEXT,
        value_name = "VALIDATOR_ENCRYPTION_KEY_KMS_CIPHERTEXT"
    )]
    encryption_key_kms_ciphertext: Option<String>,
}

impl ValidatorEncryptionKey {
    /// Builds the transaction input decrypter from the configured shared encryption key: either the
    /// KMS-wrapped ciphertext, or the hex-encoded key material.
    async fn into_decrypter(self) -> anyhow::Result<Arc<dyn TransactionInputDecrypter>> {
        let encryption_key_bytes = if let Some(ciphertext) = self.encryption_key_kms_ciphertext {
            let ciphertext = base64::engine::general_purpose::STANDARD
                .decode(ciphertext)
                .context("failed to decode the encryption key KMS ciphertext base64")?;
            miden_validator::decrypt_key_material(ciphertext)
                .await
                .context("failed to decrypt the encryption key with KMS")?
        } else {
            let encryption_key = self
                .encryption_key
                .expect("clap guarantees exactly one encryption key source is set");
            hex::decode(encryption_key).context("failed to decode the encryption key hex")?
        };
        let encryption_key = KeyExchangeKey::read_from_bytes(&encryption_key_bytes)
            .context("failed to construct the encryption key")?;
        Ok(Arc::new(LocalX25519TransactionInputDecrypter::new(encryption_key)))
    }
}

/// Loads the public sealer and retains the private share only for a configured admin listener.
fn load_storage_keys(
    storage_key_path: Option<PathBuf>,
    sealing_key_path: Option<PathBuf>,
    sealing_key_commitment: Option<DkgOutputCommitment>,
    admin_address: Option<SocketAddr>,
) -> anyhow::Result<(PrivateRecordSealer, Option<(SocketAddr, GoldenOperatorKey)>)> {
    match (storage_key_path, sealing_key_path, sealing_key_commitment, admin_address) {
        (Some(file), None, None, address) => {
            let key = ValidatorStorageKey { file }.load()?;
            Ok((PrivateRecordSealer::from_operator_key(&key), address.map(|addr| (addr, key))))
        },
        (None, Some(file), Some(expected), None) => {
            let bytes = Zeroizing::new(fs_err::read(file)?);
            let encoded = EncodedGoldenSealingBundle::from_bytes(&bytes)
                .context("failed to decode sealing bundle")?;
            let bundle = encoded.decode(expected).context("failed to validate sealing bundle")?;
            Ok((PrivateRecordSealer::from_sealing_key(&bundle), None))
        },
        _ => {
            anyhow::bail!("choose one storage bundle and use --storage-key-path for the admin API")
        },
    }
}

/// Path to the storage-key bundle for one validator.
///
/// The path is independent of the validator data directory so deployments can supply the bundle
/// from a secrets mount.
#[derive(clap::Args)]
pub struct ValidatorStorageKey {
    /// File containing this validator's epoch, public setup and private share.
    #[arg(long = "storage-key.file", visible_alias = "storage-key-path", env = ENV_STORAGE_KEY_FILE, value_name = "FILE")]
    file: PathBuf,
}

impl ValidatorStorageKey {
    /// Loads the bundle and checks that its epoch, public setup, and local secret share are consistent.
    ///
    /// The file contains private key material, so the read buffer is cleared on drop. These checks
    /// do not establish whether the ceremony completed successfully; provisioning must ensure that.
    fn load(self) -> anyhow::Result<GoldenOperatorKey> {
        let bytes = Zeroizing::new(fs_err::read(&self.file).with_context(|| {
            format!("failed to read storage key bundle from {}", self.file.display())
        })?);
        EncodedGoldenOperatorKey::from_bytes(&bytes)
            .context("failed to decode storage key bundle")?
            .decode()
            .context("failed to validate storage key material")
    }
}

// VALIDATOR SIGNING KEY
// ================================================================================================

/// Configuration for the validator signing key used to sign blocks.
#[derive(clap::Args)]
#[group(required = true, multiple = false)]
pub struct ValidatorSigningKey {
    /// Hex-encoded validator secret key.
    ///
    /// `keygen` generates a fresh key-pair for local networks; production deployments should
    /// prefer `signing-key.kms-id`.
    ///
    /// Cannot be used with `signing-key.kms-id`.
    #[arg(
        long = "signing-key.hex",
        env = ENV_SIGNING_KEY,
        value_name = "VALIDATOR_SIGNING_KEY",
    )]
    pub signing_key: Option<String>,
    /// Key ID for the KMS key used by validator to sign blocks.
    ///
    /// Cannot be used with `signing-key.hex`.
    #[arg(
        long = "signing-key.kms-id",
        env = ENV_SIGNING_KEY_KMS_ID,
        value_name = "VALIDATOR_SIGNING_KEY_KMS_ID",
    )]
    pub signing_key_kms_id: Option<String>,
}

impl ValidatorSigningKey {
    pub async fn into_signer(self) -> anyhow::Result<ValidatorSigner> {
        if let Some(kms_key_id) = self.signing_key_kms_id {
            Ok(ValidatorSigner::new_kms(kms_key_id).await?)
        } else {
            let signing_key =
                self.signing_key.expect("clap guarantees exactly one signing key source is set");
            let signer = SigningKey::read_from_bytes(hex::decode(signing_key)?.as_ref())?;
            Ok(ValidatorSigner::new_local(signer))
        }
    }
}

// TESTS
// ================================================================================================

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::Path;

    use golden_core::{GoldenGroup, GoldenScalar, ParticipantIndex, SessionId};
    use golden_ehtdh1::wire::{from_wire_bytes, to_wire_bytes};
    use golden_ehtdh1::{
        DecryptionShare,
        PublicKeySet,
        PublicShare,
        SecretShare,
        SetupContext,
        derive_context_session_id,
    };
    use golden_halo2curves::golden_group::{Secp256k1GoldenGroup, Secp256k1Scalar};
    use miden_protocol::Word;
    use miden_protocol::account::auth::AuthScheme;
    use miden_protocol::transaction::{TransactionId, TransactionInputs};
    use miden_protocol::utils::serde::{Deserializable, Serializable};
    use miden_testing::{Auth, MockChainBuilder};
    use miden_validator::StorageKeyEpoch;
    use rand_chacha_03::ChaCha20Rng;
    use rand_chacha_03::rand_core::SeedableRng;

    use super::*;

    type TestStorageGroup = Secp256k1GoldenGroup;

    const TEST_SIGNING_KEY_HEX: &str =
        "0101010101010101010101010101010101010101010101010101010101010101";
    const TEST_ENCRYPTION_KEY_HEX: &str =
        "0202020202020202020202020202020202020202020202020202020202020202";

    const BASE_START_ARGS: [&str; 8] = [
        "miden-validator",
        "start",
        "--listen",
        "127.0.0.1:50101",
        "--data-directory",
        "/tmp/validator-data",
        "--signing-key.hex",
        TEST_SIGNING_KEY_HEX,
    ];
    const RECOVERY_URL_ARGS: [&str; 2] = ["--recovery.url", "http://127.0.0.1:57291"];
    const ENCRYPTION_KEY_ARGS: [&str; 2] = ["--encryption-key.hex", TEST_ENCRYPTION_KEY_HEX];

    // Keep argument tests independent of the operator's shell. The binary tests exercise env vars.
    fn parse_start_args<'a>(
        args: impl IntoIterator<Item = &'a str>,
    ) -> Result<ValidatorCommand, clap::Error> {
        use clap::{CommandFactory, FromArgMatches};

        let matches = ValidatorCommand::command()
            .mut_subcommand("start", |cmd| cmd.mut_args(|arg| arg.env(None)))
            .try_get_matches_from(args)?;
        ValidatorCommand::from_arg_matches(&matches)
    }

    pub(super) fn parse_sealing_start(extra: &[&str]) -> Result<ValidatorCommand, clap::Error> {
        parse_start_args(
            BASE_START_ARGS
                .into_iter()
                .chain(RECOVERY_URL_ARGS)
                .chain(ENCRYPTION_KEY_ARGS)
                .chain(extra.iter().copied()),
        )
    }

    fn parse_start(extra: &[&str]) -> Result<ValidatorCommand, clap::Error> {
        parse_start_args(
            BASE_START_ARGS
                .into_iter()
                .chain(["--storage-key.file", "/tmp/storage-key.bundle"])
                .chain(RECOVERY_URL_ARGS)
                .chain(extra.iter().copied()),
        )
    }

    #[test]
    fn cli_decoding_limit_defaults_and_overrides() {
        for (extra, expected) in [
            (vec![], 4_194_304),
            (vec!["--grpc.max-decoding-message-size", "16777216"], 16_777_216),
        ] {
            let command =
                parse_start(&ENCRYPTION_KEY_ARGS.into_iter().chain(extra).collect::<Vec<_>>())
                    .unwrap();
            let ValidatorCommand::Start { grpc_options, .. } = command else {
                panic!("expected start")
            };
            assert_eq!(grpc_options.message_size.max_decoding_message_size.get(), expected);
        }
    }

    pub(super) fn test_operator_keys(epoch: u8, setup_marker: u8) -> Vec<GoldenOperatorKey> {
        let participants = [1, 2, 3].map(|value| ParticipantIndex::new(value).unwrap());
        let decryption_secret = Secp256k1Scalar::from_u64(11).unwrap();
        let decryption_coefficient = Secp256k1Scalar::from_u64(7).unwrap();
        let context_coefficient = Secp256k1Scalar::from_u64(13).unwrap();
        let mut public_shares = BTreeMap::new();
        let secret_shares = participants.map(|participant| {
            let point = participant.to_scalar::<Secp256k1Scalar>().unwrap();
            let decryption = decryption_secret.add(&decryption_coefficient.mul(&point));
            let context = context_coefficient.mul(&point);
            public_shares.insert(
                participant,
                PublicShare {
                    decryption: TestStorageGroup::mul_generator(&decryption),
                    context: TestStorageGroup::mul_generator(&context),
                },
            );
            SecretShare { participant, decryption, context }
        });
        let public_key_set = PublicKeySet::new(
            2,
            TestStorageGroup::mul_generator(&decryption_secret),
            public_shares,
        )
        .unwrap();
        let decryption_session_id = SessionId([2; 32]);
        let setup_context = SetupContext {
            backend_id: TestStorageGroup::BACKEND_ID.to_owned(),
            threshold: 2,
            registry_root: [1; 32],
            participants: participants.to_vec(),
            decryption_session_id,
            context_session_id: derive_context_session_id(decryption_session_id),
            decryption_transcript_root: [setup_marker; 32],
            context_transcript_root: [4; 32],
            epoch: [epoch; 32],
        };
        secret_shares
            .into_iter()
            .map(|secret_share| {
                GoldenOperatorKey::new(
                    StorageKeyEpoch::new([epoch; 32]),
                    setup_context.clone(),
                    public_key_set.clone(),
                    secret_share,
                )
                .unwrap()
            })
            .collect()
    }

    fn transaction_inputs() -> TransactionInputs {
        let mut builder = MockChainBuilder::new();
        let account = builder
            .add_existing_wallet(Auth::BasicAuth { auth_scheme: AuthScheme::Falcon512Eidos })
            .unwrap();
        builder.build().unwrap().get_transaction_inputs(&account, &[], &[]).unwrap()
    }

    fn issue_error(record: &Path, output: &Path, operator_key: &GoldenOperatorKey) -> String {
        let error = issue_private_record_share::issue(record, output, operator_key).unwrap_err();
        format!("{error:#}")
    }

    fn assert_issue_error(
        record: &Path,
        output: &Path,
        operator_key: &GoldenOperatorKey,
        expected: &str,
    ) {
        let error = issue_error(record, output, operator_key);
        assert!(error.contains(expected), "expected {expected:?} in {error:?}");
    }

    fn issue_share_file(record: &Path, output: &Path, operator_key: &GoldenOperatorKey) -> Vec<u8> {
        issue_private_record_share::issue(record, output, operator_key).unwrap();
        fs_err::read(output).unwrap()
    }

    fn store_private_record(db_path: &Path, record: &miden_validator::StoredPrivateRecord) {
        const SQL: &str = include_str!(
            "../db/queries/insert_validated_private_transaction/\
             insert_validated_private_transaction.sql"
        );
        let conn = miden_node_db::Connection::open(db_path).unwrap();
        let context = record.context();
        conn.execute(
            SQL,
            (
                context.transaction_id().as_word().to_bytes(),
                record.record_id().validator_id().to_vec(),
                context.chain_id().as_bytes().to_vec(),
                context.key_epoch().as_bytes().to_vec(),
                record.setup_context_id().to_vec(),
                i64::from(context.format_version().as_u32()),
                record.nonce().to_vec(),
                record.encrypted_record().to_vec(),
                record.encrypted_record_key().to_vec(),
                miden_protocol::Hasher::hash(&miden_node_persistence::encode(record))
                    .as_bytes()
                    .to_vec(),
            ),
        )
        .unwrap();
    }

    async fn assert_export_errors(
        directory: &Path,
        tx: &str,
        processor: &str,
        other: &miden_validator::StoredPrivateRecord,
    ) {
        let existing = directory.join("existing-record.bin");
        let original = miden_node_persistence::encode(other);
        fs_err::write(&existing, &original).unwrap();
        let export = |id| {
            export_private_record::export(PrivateRecordExportOptions {
                data_directory: directory.to_path_buf(),
                transaction_id: tx.to_owned(),
                processor_id: id,
                record_hash: None,
                output: existing.clone(),
            })
        };
        let error = export(processor.to_owned()).await.unwrap_err();
        assert_eq!(
            error.downcast_ref::<tempfile::PersistError>().unwrap().error.kind(),
            std::io::ErrorKind::AlreadyExists
        );
        let missing = format!("0x{}", hex::encode(other.record_id().validator_id()));
        let error = export(missing.clone()).await.unwrap_err();
        let id = other.record_id().transaction_id();
        assert_eq!(error.to_string(), format!("private record ({id}, {missing}) was not found"));
        assert_eq!(fs_err::read(existing).unwrap(), original);
    }

    #[test]
    fn encryption_key_is_required() {
        let Err(error) = parse_start(&[]) else {
            panic!("start without an encryption key must be rejected");
        };
        assert_eq!(error.kind(), clap::error::ErrorKind::MissingRequiredArgument);
    }

    #[test]
    fn signing_key_is_required() {
        let Err(error) = parse_start_args(
            ["miden-validator", "start", "--listen", "127.0.0.1:50101"]
                .into_iter()
                .chain(RECOVERY_URL_ARGS)
                .chain(["--data-directory", "/tmp/validator-data"])
                .chain(["--storage-key.file", "/tmp/storage-key.bundle"])
                .chain(ENCRYPTION_KEY_ARGS),
        ) else {
            panic!("start without a signing key must be rejected");
        };
        assert_eq!(error.kind(), clap::error::ErrorKind::MissingRequiredArgument);
    }

    #[test]
    fn sealing_only_start_requires_a_single_bundle_and_no_admin_listener() {
        let public = ["--sealing-key-path", "public.bundle"];
        let hex = "01".repeat(32);
        let commitment = ["--sealing-key-commitment", &hex];
        assert!(matches!(
            parse_sealing_start(&[public, commitment].concat()),
            Ok(ValidatorCommand::Start {
                admin_address: None, storage_key_path: None, sealing_key_path: Some(path), ..
            }) if path == Path::new("public.bundle")
        ));
        for missing in [&[][..], &public, &commitment] {
            assert_eq!(
                parse_sealing_start(missing).err().unwrap().kind(),
                clap::error::ErrorKind::MissingRequiredArgument
            );
        }
        for invalid in ["01", &"zz".repeat(32)] {
            let err =
                parse_sealing_start(&[public, ["--sealing-key-commitment", invalid]].concat())
                    .err()
                    .unwrap();
            assert_eq!(err.kind(), clap::error::ErrorKind::ValueValidation);
        }
        for conflict in [
            ["--storage-key-path", "operator.bundle"],
            ["--storage-key.file", "operator.bundle"],
            ["--admin-address", "127.0.0.1:50102"],
            ["--admin.listen", "127.0.0.1:50102"],
        ] {
            let err = parse_sealing_start(&[public, commitment, conflict].concat()).err().unwrap();
            assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
            assert!(err.to_string().contains("--sealing-key-path"));
        }
    }

    #[tokio::test]
    async fn export_sealing_key_writes_only_the_public_bundle() -> anyhow::Result<()> {
        let root = tempfile::tempdir()?;
        let operator = root.path().join("operator.bundle");
        let public = root.path().join("public.bundle");
        let key = test_operator_keys(9, 3).remove(0);
        fs_err::write(&operator, key.encode().to_bytes())?;
        let export = |output: &Path| {
            ValidatorCommand::try_parse_from([
                "miden-validator",
                "privacy",
                "export-sealing-key",
                "--storage-key-path",
                operator.to_str().unwrap(),
                "--output",
                output.to_str().unwrap(),
            ])
        };
        export(&public)?.handle(CancellationToken::new()).await?;
        let bytes = fs_err::read(&public)?;
        assert_eq!(bytes, key.sealing_bundle().encode().to_bytes());
        assert!(EncodedGoldenOperatorKey::from_bytes(&bytes).is_err());
        assert!(export(&operator)?.handle(CancellationToken::new()).await.is_err());
        assert_eq!(fs_err::read(&operator)?, *key.encode().to_bytes());
        assert_eq!(fs_err::read_dir(root.path())?.count(), 2);
        fs_err::remove_file(operator)?;
        let (_, expected) = key.export_sealing_bundle();
        let (sealer, admin) = load_storage_keys(None, Some(public), Some(expected), None)?;
        assert_eq!(sealer.key_epoch(), key.key_epoch());
        assert!(admin.is_none());
        Ok(())
    }

    #[test]
    fn admin_listener_is_opt_in() {
        let command =
            parse_start(&ENCRYPTION_KEY_ARGS).expect("start without an admin listener must parse");
        let ValidatorCommand::Start { admin_address, .. } = command else {
            panic!("expected the start command");
        };
        assert_eq!(admin_address, None);

        let command = parse_start(
            &[ENCRYPTION_KEY_ARGS.as_slice(), &["--admin.listen", "127.0.0.1:50102"]].concat(),
        )
        .expect("start with an admin listener must parse");
        let ValidatorCommand::Start { admin_address, .. } = command else {
            panic!("expected the start command");
        };
        assert_eq!(admin_address, Some("127.0.0.1:50102".parse().unwrap()));
    }

    #[test]
    fn encryption_key_kms_ciphertext_parses_alone() {
        let command = parse_start(&["--encryption-key.kms-ciphertext", "deadbeef"])
            .expect("KMS ciphertext without a hex key must parse");
        let ValidatorCommand::Start { encryption_key, .. } = command else {
            panic!("expected the start command");
        };
        assert_eq!(encryption_key.encryption_key_kms_ciphertext.as_deref(), Some("deadbeef"));
        assert_eq!(encryption_key.encryption_key, None);
    }

    #[test]
    fn encryption_key_hex_and_kms_ciphertext_conflict() {
        let result = parse_start(&[
            "--encryption-key.hex",
            TEST_ENCRYPTION_KEY_HEX,
            "--encryption-key.kms-ciphertext",
            "deadbeef",
        ]);
        let Err(error) = result else {
            panic!("hex key and KMS ciphertext together must be rejected");
        };
        assert_eq!(error.kind(), clap::error::ErrorKind::ArgumentConflict);
    }

    #[tokio::test]
    async fn start_requires_storage_key_bundle() -> anyhow::Result<()> {
        let root = tempfile::tempdir()?;
        let bundle_file = root.path().join("missing.bundle");
        let command = parse_start_args([
            "miden-validator",
            "start",
            "--listen",
            "127.0.0.1:0",
            "--recovery.url",
            "http://127.0.0.1:57291",
            "--data-directory",
            root.path().to_str().unwrap(),
            "--signing-key.hex",
            TEST_SIGNING_KEY_HEX,
            "--encryption-key.hex",
            TEST_ENCRYPTION_KEY_HEX,
            "--storage-key.file",
            bundle_file.to_str().unwrap(),
        ])?;
        let error = command
            .handle(CancellationToken::new())
            .await
            .expect_err("start without a storage key bundle must fail");
        assert!(format!("{error:#}").contains("failed to read storage key bundle"));
        Ok(())
    }

    #[test]
    fn storage_key_loader_rejects_bundle_epoch_mismatch() -> anyhow::Result<()> {
        let root = tempfile::tempdir()?;
        let file = root.path().join("operator.bundle");
        let (_, setup_context, public_key_set, secret_share) =
            test_operator_keys(9, 3).remove(0).encode().into_parts().unwrap();
        let bundle = EncodedGoldenOperatorKey::new(
            StorageKeyEpoch::new([10; 32]),
            setup_context,
            public_key_set,
            secret_share.to_vec(),
        );
        fs_err::write(&file, bundle.to_bytes())?;

        let error = ValidatorStorageKey { file }
            .load()
            .expect_err("a structurally valid bundle must still have consistent key material");
        assert!(format!("{error:#}").contains("Golden setup epoch does not match"));
        Ok(())
    }

    #[test]
    fn keygen_command_parses() {
        let command = ValidatorCommand::try_parse_from(["miden-validator", "keygen"])
            .expect("the keygen command must parse");
        assert!(matches!(command, ValidatorCommand::Keygen));
    }

    #[test]
    fn private_record_share_output_is_required() {
        let result = ValidatorCommand::try_parse_from([
            "miden-validator",
            "privacy",
            "record",
            "issue-share",
            "--record",
            "/tmp/record.bin",
            "--storage-key.file",
            "/tmp/storage-key.bundle",
        ]);

        let Err(error) = result else {
            panic!("share output must be explicit");
        };
        assert_eq!(error.kind(), clap::error::ErrorKind::MissingRequiredArgument);
    }

    /// Privacy commands accept existing artifact paths without enabling service telemetry.
    #[test]
    fn privacy_commands_accept_existing_artifacts() {
        for args in [
            vec![
                "miden-validator",
                "privacy",
                "dkg",
                "generate-endpoint",
                "--output-file",
                "endpoint.secret",
            ],
            vec![
                "miden-validator",
                "privacy",
                "dkg",
                "validate-fixture",
                "--bundle-file",
                "operator.bundle",
                "--expected-participant",
                "1",
            ],
            vec![
                "miden-validator",
                "privacy",
                "record",
                "issue-share",
                "--record",
                "record.bin",
                "--storage-key.file",
                "operator.bundle",
                "--output",
                "share.bin",
            ],
            vec![
                "miden-validator",
                "privacy",
                "record",
                "decrypt",
                "--record",
                "record.bin",
                "--share",
                "one.bin",
                "--share",
                "two.bin",
                "--storage-key.file",
                "operator.bundle",
                "--output",
                "plaintext.bin",
            ],
            vec![
                "miden-validator",
                "privacy",
                "record",
                "export",
                "--data-directory",
                "validator",
                "--transaction-id",
                "00",
                "--processor-id",
                "00",
                "--output",
                "record.bin",
            ],
        ] {
            let command =
                ValidatorCommand::try_parse_from(args).expect("privacy command must parse");
            assert!(matches!(command.open_telemetry(), OpenTelemetry::Disabled));
        }
    }

    /// Nested help exposes recovery and ceremony operations without the removed top-level names.
    #[test]
    fn privacy_help_and_removed_commands() {
        for (args, operations) in [
            (vec!["miden-validator", "privacy", "--help"], vec!["dkg", "record"]),
            (
                vec!["miden-validator", "privacy", "record", "--help"],
                vec!["export", "issue-share", "decrypt"],
            ),
            (
                vec!["miden-validator", "privacy", "dkg", "--help"],
                vec!["generate-endpoint", "participate"],
            ),
        ] {
            let Err(help) = ValidatorCommand::try_parse_from(args) else {
                panic!("help must display without running a command");
            };
            assert_eq!(help.kind(), clap::error::ErrorKind::DisplayHelp);
            for operation in operations {
                assert!(help.to_string().contains(operation));
            }
        }
        for removed in ["dkg", "export-private-record", "issue-private-record-share"] {
            let Err(error) = ValidatorCommand::try_parse_from(["miden-validator", removed]) else {
                panic!("removed top-level command must be rejected");
            };
            assert_eq!(error.kind(), clap::error::ErrorKind::InvalidSubcommand);
        }
    }

    /// Offline recovery requires explicit input, shares, key material, and output paths.
    #[test]
    fn private_record_decrypt_arguments() {
        let required = [
            ["--record", "record.bin"],
            ["--share", "share.bin"],
            ["--storage-key.file", "operator.bundle"],
            ["--output", "plaintext.bin"],
        ];
        let base = ["miden-validator", "privacy", "record", "decrypt"];
        let args = base
            .into_iter()
            .chain(required.iter().flatten().copied())
            .chain(["--share", "second.bin"]);
        assert!(ValidatorCommand::try_parse_from(args).is_ok());
        for omitted in 0..required.len() {
            let args = base.into_iter().chain(
                required
                    .iter()
                    .enumerate()
                    .filter(|(index, _)| *index != omitted)
                    .flat_map(|(_, pair)| *pair),
            );
            let Err(error) = ValidatorCommand::try_parse_from(args) else {
                panic!("missing argument must be rejected");
            };
            assert_eq!(error.kind(), clap::error::ErrorKind::MissingRequiredArgument);
        }
    }

    /// Runs parsed decryption arguments against binary files and checks the output is owner-only.
    async fn decrypt_record_file(
        record: &Path,
        shares: &[PathBuf; 2],
        output: &Path,
        operator_key: &GoldenOperatorKey,
    ) {
        let bundle_file = output.with_extension("bundle");
        fs_err::write(&bundle_file, operator_key.encode().to_bytes()).unwrap();
        let command = ValidatorCommand::try_parse_from([
            "miden-validator",
            "privacy",
            "record",
            "decrypt",
            "--record",
            record.to_str().unwrap(),
            "--share",
            shares[0].to_str().unwrap(),
            "--share",
            shares[1].to_str().unwrap(),
            "--storage-key.file",
            bundle_file.to_str().unwrap(),
            "--output",
            output.to_str().unwrap(),
        ])
        .unwrap();
        command.handle(CancellationToken::new()).await.unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // Recovery must restrict the output even when it replaces a more permissive file.
            assert_eq!(fs_err::metadata(output).unwrap().permissions().mode() & 0o777, 0o600);
        }
    }

    /// Recovery failures preserve a previously written plaintext file.
    fn assert_decrypt_preserves_output(
        target_file: &Path,
        share_paths: &[PathBuf; 2],
        output: &Path,
        operator_keys: &[GoldenOperatorKey],
        other_record: &miden_validator::StoredPrivateRecord,
    ) {
        let directory = tempfile::tempdir().unwrap();
        let [first_output, second_output] = share_paths;
        // A rejected share set must not truncate a previously recovered record.
        let before = fs_err::read(output).unwrap();
        for paths in [
            vec![],
            vec![first_output.clone()],
            vec![first_output.clone(), first_output.clone()],
            vec![first_output.clone(), second_output.clone(), first_output.clone()],
        ] {
            assert!(
                decrypt_private_record::decrypt(target_file, &paths, output, &operator_keys[2],)
                    .is_err()
            );
            assert_eq!(fs_err::read(output).unwrap(), before);
        }

        // Invalid artifacts and mismatched record/key inputs must preserve an existing output.
        let invalid_file = directory.path().join("invalid.bin");
        fs_err::write(&invalid_file, [0xff]).unwrap();
        let missing_file = directory.path().join("missing.bin");
        let other_file = directory.path().join("other-record.bin");
        fs_err::write(&other_file, miden_node_persistence::encode(other_record)).unwrap();
        let other_share = directory.path().join("other-share.bin");
        issue_share_file(&other_file, &other_share, &operator_keys[0]);
        let valid_shares = vec![first_output.clone(), second_output.clone()];
        for (record, paths, key) in [
            (
                target_file,
                vec![invalid_file.clone(), second_output.clone()],
                &operator_keys[2],
            ),
            (target_file, vec![missing_file, second_output.clone()], &operator_keys[2]),
            (&invalid_file, valid_shares.clone(), &operator_keys[2]),
            (target_file, valid_shares.clone(), &test_operator_keys(10, 3)[2]),
            (target_file, vec![other_share, second_output.clone()], &operator_keys[2]),
        ] {
            assert!(decrypt_private_record::decrypt(record, &paths, output, key).is_err());
            assert_eq!(fs_err::read(output).unwrap(), before);
        }
    }

    async fn assert_export_by_hash(
        directory: &Path,
        target: &miden_validator::StoredPrivateRecord,
        other: &miden_validator::StoredPrivateRecord,
        sealer: &miden_validator::PrivateRecordSealer,
    ) {
        let mut rng = ChaCha20Rng::from_seed([42; 32]);
        let replay = sealer
            .seal(
                &mut rng,
                target.record_id(),
                target.context(),
                &miden_node_persistence::encode(&transaction_inputs()),
            )
            .unwrap();
        store_private_record(&directory.join("validator.sqlite3"), &replay);
        let id = target.record_id().transaction_id();
        let processor = format!("0x{}", hex::encode(target.record_id().validator_id()));
        let export = |record_hash, output| {
            export_private_record::export(PrivateRecordExportOptions {
                data_directory: directory.to_path_buf(),
                transaction_id: hex::encode(id.as_word().to_bytes()),
                processor_id: processor.clone(),
                record_hash,
                output,
            })
        };
        let hash = |record: &miden_validator::StoredPrivateRecord| {
            hex::encode(
                miden_protocol::Hasher::hash(&miden_node_persistence::encode(record)).as_bytes(),
            )
        };
        let mut hashes = [hash(target), hash(&replay)];
        hashes.sort();
        let output = directory.join("invalid-export.bin");
        for (selector, expected) in [
            (None, format!("select --record-hash from {}", hashes.join(", "))),
            (Some("zz".into()), "record hash is not valid hex".into()),
            (Some("00".into()), "record hash must be 32 bytes".into()),
            (Some("ff".repeat(32)), "record hash is not canonical".into()),
            (Some(hash(other)), format!("private record ({id}, {processor}) was not found")),
        ] {
            let error = export(selector, output.clone()).await.unwrap_err();
            assert_eq!(error.to_string(), expected);
            assert!(!output.exists());
        }
        for record in [target, &replay] {
            let selected = hash(record);
            let output = directory.join(&selected);
            export(Some(selected), output.clone()).await.unwrap();
            assert_eq!(fs_err::read(output).unwrap(), miden_node_persistence::encode(record));
        }
    }

    /// Two participants recover an exported processor record through offline commands.
    #[tokio::test]
    async fn two_validators_issue_shares_for_processor_record() {
        let directory = tempfile::tempdir().unwrap();
        let db_path = directory.path().join("validator.sqlite3");
        let _writer = miden_validator::db::setup(db_path.clone()).await.unwrap();
        let operator_keys = test_operator_keys(9, 3);
        let processor_signers = [7u8, 8, 9].map(|seed| {
            SigningKey::read_from_bytes(&[seed; 32]).expect("test signing key should decode")
        });
        let transaction_id = TransactionId::from_raw(Word::from([1u32, 2, 3, 4]));
        let inputs = transaction_inputs();
        let mut records = Vec::new();
        for (index, signer) in processor_signers.iter().enumerate() {
            let record_id =
                miden_validator::PrivateRecordId::new(transaction_id, &signer.public_key());
            let context = miden_validator::PrivateRecordContext::new(
                miden_validator::PrivateRecordChainId::new([5; 32]),
                operator_keys[index].key_epoch(),
                transaction_id,
            );
            let mut rng = ChaCha20Rng::from_seed([6 + index as u8; 32]);
            records.push(
                miden_validator::PrivateRecordSealer::from_operator_key(&operator_keys[index])
                    .seal(&mut rng, record_id, context, &miden_node_persistence::encode(&inputs))
                    .unwrap(),
            );
        }
        assert_ne!(records[0].record_id(), records[1].record_id());
        assert_ne!(records[1].record_id(), records[2].record_id());
        assert_ne!(records[0].encrypted_record_key(), records[1].encrypted_record_key());
        assert_ne!(records[1].encrypted_record_key(), records[2].encrypted_record_key());

        let target = records.remove(2);
        store_private_record(&db_path, &records[1]);
        store_private_record(&db_path, &target);
        let target_file = directory.path().join("target-record.bin");
        let encoded_transaction_id = hex::encode(transaction_id.as_word().to_bytes());
        let encoded_processor_id = format!("0x{}", hex::encode(target.record_id().validator_id()));
        assert_export_errors(
            directory.path(),
            &encoded_transaction_id,
            &encoded_processor_id,
            &records[0],
        )
        .await;
        export_private_record::export(PrivateRecordExportOptions {
            data_directory: directory.path().to_path_buf(),
            transaction_id: encoded_transaction_id,
            processor_id: encoded_processor_id,
            record_hash: None,
            output: target_file.clone(),
        })
        .await
        .unwrap();
        assert_eq!(
            miden_node_persistence::decode::<miden_validator::StoredPrivateRecord>(
                &fs_err::read(&target_file).unwrap()
            )
            .unwrap(),
            target,
        );

        assert_export_by_hash(
            directory.path(),
            &target,
            &records[1],
            &miden_validator::PrivateRecordSealer::from_operator_key(&operator_keys[2]),
        )
        .await;
        let first_output = directory.path().join("share-1.bin");
        let second_output = directory.path().join("share-2.bin");
        let first_share = issue_share_file(&target_file, &first_output, &operator_keys[0]);
        let second_share = issue_share_file(&target_file, &second_output, &operator_keys[1]);
        let shares = [first_share, second_share];
        for share in &shares {
            let decoded = from_wire_bytes::<DecryptionShare<TestStorageGroup>>(share).unwrap();
            assert_eq!(to_wire_bytes(&decoded), *share);
        }
        let output = directory.path().join("plaintext.bin");
        let share_files = [first_output, second_output];
        decrypt_record_file(&target_file, &share_files, &output, &operator_keys[2]).await;
        let opened = fs_err::read(&output).unwrap();
        assert_eq!(opened, miden_node_persistence::encode(&inputs));
        assert_eq!(miden_node_persistence::decode::<TransactionInputs>(&opened).unwrap(), inputs);

        assert_decrypt_preserves_output(
            &target_file,
            &share_files,
            &output,
            &operator_keys,
            &records[0],
        );

        // Successful recovery replaces a pre-existing output.
        fs_err::write(&output, b"replace on success").unwrap();
        decrypt_record_file(&target_file, &share_files, &output, &operator_keys[2]).await;
        assert_eq!(fs_err::read(&output).unwrap(), miden_node_persistence::encode(&inputs));

        let wrong_epoch = test_operator_keys(10, 3).remove(0);
        assert_issue_error(&target_file, &share_files[0], &wrong_epoch, "key epoch does not match");

        let wrong_setup = test_operator_keys(9, 7).remove(0);
        assert_issue_error(&target_file, &share_files[0], &wrong_setup, "setup does not match");
    }
}
