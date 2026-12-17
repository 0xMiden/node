miden_node_tracing::declare_targets! {
    default: "miden::process",
}

use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::Context;
use clap::Parser;
use miden_node_private_record::{DkgOutputCommitment, EncodedGoldenSealingBundle};
use miden_private_processor::PrivateProcessor;
use miden_protocol::Word;
use miden_protocol::crypto::dsa::ecdsa_k256_keccak::SigningKey;
use miden_protocol::crypto::dsa::eddsa_25519_sha512::KeyExchangeKey;
use miden_protocol::utils::serde::{Deserializable, Serializable};
use tokio::net::TcpListener;
use zeroize::Zeroizing;

/// Process encrypted transaction submissions on an internal interface.
#[derive(Parser)]
#[command(version)]
struct Options {
    #[arg(long, default_value = "127.0.0.1:50055")]
    address: SocketAddr,
    #[command(flatten)]
    message_size: miden_node_utils::clap::GrpcMessageSizeOptions,
    /// Hex commitment of the genesis header.
    #[arg(
        long,
        env = "MIDEN_PROCESSOR_GENESIS_COMMITMENT",
        required_unless_present = "genesis",
        conflicts_with = "genesis"
    )]
    genesis_commitment: Option<String>,
    /// Read the commitment from a trusted local genesis file.
    #[arg(long)]
    genesis: Option<PathBuf>,
    /// Public Golden bundle exported by a DKG participant.
    #[arg(long, env = "MIDEN_PROCESSOR_SEALING_KEY_PATH")]
    sealing_key_path: PathBuf,
    /// Trusted DKG output commitment obtained independently of the bundle.
    #[arg(long, env = "MIDEN_PROCESSOR_SEALING_KEY_COMMITMENT")]
    sealing_key_commitment: DkgOutputCommitment,
    #[arg(
        long = "signing-key.hex",
        env = "MIDEN_PROCESSOR_SIGNING_KEY",
        hide_env_values = true
    )]
    signing_key: String,
    #[arg(
        long = "encryption-key.hex",
        env = "MIDEN_PROCESSOR_ENCRYPTION_KEY",
        hide_env_values = true
    )]
    encryption_key: String,
}

fn secret(value: String) -> anyhow::Result<Zeroizing<[u8; 32]>> {
    let value = Zeroizing::new(value);
    let mut bytes = Zeroizing::new([0; 32]);
    hex::decode_to_slice(value.strip_prefix("0x").unwrap_or(&value), bytes.as_mut())
        .map_err(|_| anyhow::anyhow!("expected a 32-byte hex key"))?;
    Ok(bytes)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let options = Options::parse();
    let _guard = miden_node_tracing::setup_tracing(miden_node_tracing::OpenTelemetry::Disabled)?;
    let (processor, listener) = start(options).await?;
    miden_node_utils::shutdown::run_with_shutdown("private-processor", |shutdown| {
        processor.serve(listener, shutdown.cancelled_owned())
    })
    .await
}

async fn start(options: Options) -> anyhow::Result<(PrivateProcessor, TcpListener)> {
    let signing = secret(options.signing_key)?;
    let encryption = secret(options.encryption_key)?;
    anyhow::ensure!(
        signing.as_ref() != encryption.as_ref(),
        "use distinct signing and encryption keys"
    );
    let signer = SigningKey::read_from_bytes(signing.as_slice())
        .map_err(|_| anyhow::anyhow!("invalid signing key"))?;
    let decrypter = KeyExchangeKey::read_from_bytes(encryption.as_slice())
        .map_err(|_| anyhow::anyhow!("invalid encryption key"))?;
    drop((signing, encryption));
    let genesis = match options.genesis {
        Some(path) => miden_node_utils::genesis::read_genesis_block(&path)?
            .inner()
            .header()
            .commitment(),
        None => Word::try_from(
            options.genesis_commitment.as_deref().context("missing genesis commitment")?,
        )
        .context("invalid genesis commitment")?,
    };
    let encoded = fs_err::read(options.sealing_key_path).context("reading public Golden bundle")?;
    let bundle =
        EncodedGoldenSealingBundle::from_bytes(&encoded)?.decode(options.sealing_key_commitment)?;
    let listener = TcpListener::bind(options.address).await?;
    let public_key = hex::encode(signer.public_key().to_bytes());
    let processor = PrivateProcessor::new(genesis, signer, decrypter, &bundle)
        .await?
        .with_message_size(options.message_size);
    miden_node_tracing::info!(
        "Private processor listening",
        processor.listen = listener.local_addr()?.to_string(),
        processor.public_key = public_key
    );
    Ok((processor, listener))
}

#[cfg(test)]
mod cli_tests;
#[cfg(test)]
mod transport_test_utils;
