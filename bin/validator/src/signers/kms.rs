use anyhow::Context;
use aws_sdk_kms::error::SdkError;
use aws_sdk_kms::operation::sign::SignError;
use aws_sdk_kms::primitives::Blob;
use aws_sdk_kms::types::SigningAlgorithmSpec;
use aws_smithy_http_client::proxy::ProxyConfig;
use aws_smithy_http_client::tls::Provider;
use aws_smithy_http_client::tls::rustls_provider::CryptoMode;
use aws_smithy_http_client::{Builder, ConnectorBuilder};
use miden_protocol::Word;
use miden_protocol::crypto::dsa::ecdsa_k256_keccak::{PublicKey, Signature};
use miden_protocol::crypto::hash::keccak::Keccak256;
use miden_protocol::utils::serde::{DeserializationError, Serializable};

/// Configures the ring-backed AWS client for KMS requests and credential discovery.
async fn kms_client() -> aws_sdk_kms::Client {
    let http_client = Builder::new().build_with_connector_fn(|settings, runtime_components| {
        let mut connector =
            ConnectorBuilder::default().tls_provider(Provider::Rustls(CryptoMode::Ring));
        connector
            .set_connector_settings(settings.cloned())
            .set_sleep_impl(
                runtime_components.and_then(aws_sdk_kms::config::RuntimeComponents::sleep_impl),
            )
            .set_proxy_config(Some(ProxyConfig::from_env()));
        connector.build()
    });
    let config = aws_config::defaults(aws_config::BehaviorVersion::v2026_11_17())
        .http_client(http_client)
        .load()
        .await;
    aws_sdk_kms::Client::new(&config)
}

// KMS SIGNER ERROR
// ================================================================================================

#[derive(Debug, thiserror::Error)]
pub enum KmsSignerError {
    /// The KMS backend errored out.
    #[error("KMS service failure")]
    KmsServiceError(#[source] Box<SdkError<SignError>>),
    /// The KMS backend did not error but returned an empty signature.
    #[error("KMS request returned an empty result")]
    EmptyBlob,
    /// The KMS backend returned a signature with an invalid format.
    #[error("invalid signature format")]
    SignatureFormatError(#[source] DeserializationError),
    /// The KMS backend returned a signature that was not able to be verified.
    #[error("invalid signature")]
    InvalidSignature,
}

// KMS SIGNER
// ================================================================================================

/// Block signer that uses AWS KMS to create signatures.
pub struct KmsSigner {
    key_id: String,
    pub_key: PublicKey,
    client: aws_sdk_kms::Client,
}

impl KmsSigner {
    /// Constructs a new KMS signer and retrieves the corresponding public key from the AWS backend.
    ///
    /// The supplied `key_id` must be a valid AWS KMS key ID in the AWS region corresponding to the
    /// typical `AWS_REGION` env var.
    ///
    /// A policy statement such as the following is required to allow a process on an EC2 instance
    /// to use this signer:
    /// ```json
    /// {
    ///   "Sid": "AllowEc2RoleUseOfKey",
    ///   "Effect": "Allow",
    ///   "Principal": {
    ///     "AWS": "arn:aws:iam::<account_id>:role/<role_name>"
    ///   },
    ///   "Action": [
    ///     "kms:Sign",
    ///     "kms:Verify",
    ///     "kms:DescribeKey"
    ///     "kms:GetPublicKey"
    ///   ],
    ///   "Resource": "*"
    /// },
    /// ```
    pub async fn new(key_id: impl Into<String>) -> anyhow::Result<Self> {
        let client = kms_client().await;
        let key_id = key_id.into();

        // Retrieve DER-encoded SPKI.
        let pub_key_output = client.get_public_key().key_id(key_id.clone()).send().await?;
        let spki_der = pub_key_output.public_key().ok_or(KmsSignerError::EmptyBlob)?.as_ref();

        // Decode the compressed SPKI as a Miden public key.
        let pub_key = PublicKey::from_der(spki_der)?;
        Ok(Self { key_id, pub_key, client })
    }

    pub async fn sign(&self, commitment: Word) -> Result<Signature, KmsSignerError> {
        // The Validator produces Ethereum-style ECDSA (secp256k1) signatures over Keccak-256
        // digests. AWS KMS does not support SHA-3 hashing for ECDSA keys (ECC_SECG_P256K1 being the
        // corresponding AWS key-spec), so we pre-hash the message and pass MessageType::Digest. KMS
        // signs the provided 32-byte digest verbatim.
        let msg = commitment.to_bytes();
        let digest = Keccak256::hash(&msg);

        // Request signature from KMS backend.
        let sign_output = self
            .client
            .sign()
            .key_id(&self.key_id)
            .signing_algorithm(SigningAlgorithmSpec::EcdsaSha256)
            .message_type(aws_sdk_kms::types::MessageType::Digest)
            .message(digest.to_bytes().into())
            .send()
            .await
            .map_err(Box::from)
            .map_err(KmsSignerError::KmsServiceError)?;

        // Decode DER-encoded signature.
        let sig_der = sign_output.signature().ok_or(KmsSignerError::EmptyBlob)?;
        // Recovery id is not used by verify(pk), so 0 is fine.
        let recovery_id = 0;
        let sig = Signature::from_der(sig_der.as_ref(), recovery_id)
            .map_err(KmsSignerError::SignatureFormatError)?;

        // Check the returned signature.
        if sig.verify(commitment, &self.pub_key) {
            Ok(sig)
        } else {
            Err(KmsSignerError::InvalidSignature)
        }
    }

    pub fn public_key(&self) -> PublicKey {
        self.pub_key.clone()
    }
}

// KMS KEY MATERIAL DECRYPTION
// ================================================================================================

/// Recovers key material wrapped with an AWS KMS key by calling `kms:Decrypt`.
///
/// The ciphertext must have been produced by `kms:Encrypt` under a symmetric KMS key. The KMS key
/// ID is embedded in the ciphertext blob, so it does not need to be supplied. The caller's AWS
/// identity requires the `kms:Decrypt` permission on that key, analogous to the policy documented
/// on [`KmsSigner::new`].
///
/// Note that unlike [`KmsSigner`], where the private key never leaves KMS, the decrypted key
/// material is returned to and held by the calling process.
pub async fn decrypt_key_material(ciphertext: Vec<u8>) -> anyhow::Result<Vec<u8>> {
    let client = kms_client().await;

    let output = client
        .decrypt()
        .ciphertext_blob(Blob::new(ciphertext))
        .send()
        .await
        .context("KMS decrypt request failed")?;

    let plaintext = output.plaintext().context("KMS decrypt returned no plaintext")?;
    Ok(plaintext.as_ref().to_vec())
}
