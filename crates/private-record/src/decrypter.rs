use miden_node_proto::domain::encryption::{
    TransactionEncryptionKeyInfo,
    TransactionEncryptionScheme,
};
use miden_node_tracing::spawn::spawn_blocking_in_current_span;
#[cfg(test)]
use miden_protocol::Word;
use miden_protocol::crypto::dsa::eddsa_25519_sha512::{
    KeyExchangeKey,
    PublicKey as EncryptionPublicKey,
};
use miden_protocol::crypto::ies::{SealedMessage, SealingKey, UnsealingKey};
use miden_protocol::utils::serde::{Deserializable, Serializable};
use zeroize::Zeroizing;

/// Decrypts submissions with a locally provisioned X25519 key.
pub struct LocalX25519TransactionInputDecrypter {
    secret_key: KeyExchangeKey,
}

impl LocalX25519TransactionInputDecrypter {
    /// The IES scheme used for transaction input encryption.
    pub const SCHEME: TransactionEncryptionScheme =
        TransactionEncryptionScheme::X25519XChaCha20Poly1305;

    /// Constructs a decrypter from a locally provisioned shared secret.
    pub fn new(secret_key: KeyExchangeKey) -> Self {
        Self { secret_key }
    }

    /// Returns the public key of the shared encryption key.
    pub fn public_key(&self) -> EncryptionPublicKey {
        self.secret_key.public_key()
    }

    /// Returns the sealing key that clients use to encrypt messages to the processor.
    pub fn sealing_key(&self) -> SealingKey {
        SealingKey::X25519XChaCha20Poly1305(self.public_key())
    }

    /// Returns the public metadata for the current encryption key.
    pub fn encryption_key(&self) -> TransactionEncryptionKeyInfo {
        let public_key = self.public_key();
        TransactionEncryptionKeyInfo {
            scheme: Self::SCHEME,
            key_id: public_key.to_commitment().to_bytes()[..4].to_vec(),
            public_key: public_key.to_bytes(),
            next_key: None,
        }
    }

    /// Opens the sealed message and authenticates its associated data.
    pub async fn decrypt_transaction_inputs(
        &self,
        ciphertext: &[u8],
        associated_data: &[u8],
    ) -> anyhow::Result<Zeroizing<Vec<u8>>> {
        use anyhow::Context;

        let message = SealedMessage::read_from_bytes(ciphertext)
            .context("failed to deserialize the sealed message")?;

        let secret_key = self.secret_key.clone();
        let associated_data = associated_data.to_vec();
        spawn_blocking_in_current_span(move || {
            UnsealingKey::X25519XChaCha20Poly1305(secret_key)
                .unseal_bytes_with_associated_data(message, &associated_data)
                .map(Zeroizing::new)
                .context("AEAD authentication failed")
        })
        .await
        .unwrap_or_else(|e| std::panic::resume_unwind(e.into_panic()))
    }
}

/// Submit test inputs through the client sealer and the processor decrypter.
#[cfg(any(test, feature = "testing"))]
pub async fn test_round_trip_inputs(
    id: miden_protocol::transaction::TransactionId,
    inputs: &miden_protocol::transaction::TransactionInputs,
    genesis: miden_protocol::Word,
) -> anyhow::Result<(
    miden_node_proto::generated::submission::SealedTransactionInputs,
    miden_protocol::transaction::TransactionInputs,
)> {
    use miden_node_proto::VerifyWith;
    use miden_node_proto::domain::encryption::{
        TransactionInputsSealer,
        TrustedTransactionEncryptionState,
        transaction_inputs_associated_data,
    };
    use miden_node_proto::generated::submission::{
        TransactionEncryptionKey,
        ValidatorKeyAttestation,
    };
    use miden_protocol::crypto::dsa::ecdsa_k256_keccak::SigningKey;

    let decrypt = LocalX25519TransactionInputDecrypter::new(KeyExchangeKey::new());
    let info = decrypt.encryption_key();
    let signer = SigningKey::new();
    let signature = signer.sign(info.attestation_commitment(genesis));
    let key = TransactionEncryptionKey {
        scheme: info.scheme.as_i32(),
        key_id: info.key_id,
        public_key: info.public_key,
        next_key: None,
        attestations: vec![ValidatorKeyAttestation {
            validator_public_key: Some(signer.public_key().into()),
            signature: Some(signature.into()),
        }],
    }
    .verify_with(TrustedTransactionEncryptionState::new(genesis, &[signer.public_key()]))?;
    let sealed = TransactionInputsSealer::new(key).seal(id, inputs)?;
    let ad = transaction_inputs_associated_data(info.scheme.as_u32(), &sealed.key_id, genesis, id);
    let bytes = decrypt.decrypt_transaction_inputs(&sealed.ciphertext, &ad).await?;
    Ok((sealed, miden_node_persistence::decode(&bytes)?))
}

// TESTS
// =================================================================================================

#[cfg(test)]
mod tests {
    use miden_protocol::utils::serde::Deserializable;
    use rand::rng;

    use super::*;

    fn decrypter_from(secret: &[u8; 32]) -> LocalX25519TransactionInputDecrypter {
        LocalX25519TransactionInputDecrypter::new(KeyExchangeKey::read_from_bytes(secret).unwrap())
    }

    /// Loading the same shared secret must yield the same key metadata and attestation commitment
    /// on every processor instance.
    #[test]
    fn same_secret_yields_same_public_material() {
        let genesis = Word::try_from([1u64, 2, 3, 4]).unwrap();
        let decrypter = decrypter_from(&[7u8; 32]);
        let info_a = decrypter.encryption_key();
        let info_b = decrypter_from(&[7u8; 32]).encryption_key();

        let public_key = decrypter.public_key();
        assert_eq!(info_a.public_key, public_key.to_bytes());
        assert_eq!(info_a.key_id, public_key.to_commitment().to_bytes()[..4]);
        assert_eq!(info_a, info_b);
        assert_eq!(info_a.attestation_commitment(genesis), info_b.attestation_commitment(genesis));
    }

    /// Different secrets must yield different public keys and key ids.
    #[test]
    fn different_secrets_yield_different_public_material() {
        let genesis = Word::try_from([1u64, 2, 3, 4]).unwrap();
        let info_a = decrypter_from(&[7u8; 32]).encryption_key();
        let info_b = decrypter_from(&[8u8; 32]).encryption_key();

        assert_eq!(info_a.scheme, info_b.scheme);
        assert_ne!(info_a.public_key, info_b.public_key);
        assert_ne!(info_a.key_id, info_b.key_id);
        assert_ne!(info_a.attestation_commitment(genesis), info_b.attestation_commitment(genesis));
    }

    /// A message sealed against the decrypter's sealing key must decrypt to the original plaintext,
    /// and decryption must reject a mismatched associated data or a mismatched key.
    #[tokio::test]
    async fn seal_decrypt_roundtrip() {
        let mut rng = rng();
        let decrypter = decrypter_from(&[7u8; 32]);
        let plaintext = b"transaction inputs";
        let associated_data = b"scheme|key_id|chain|tx";

        let sealed = decrypter
            .sealing_key()
            .seal_bytes_with_associated_data(&mut rng, plaintext, associated_data)
            .unwrap()
            .to_bytes();
        let opened = decrypter.decrypt_transaction_inputs(&sealed, associated_data).await.unwrap();
        assert_eq!(opened.as_slice(), plaintext);

        // Mismatched associated data must fail authentication.
        assert!(
            decrypter
                .decrypt_transaction_inputs(&sealed, b"wrong associated data")
                .await
                .is_err()
        );

        // A different shared secret must fail to decrypt.
        let other = decrypter_from(&[8u8; 32]);
        assert!(other.decrypt_transaction_inputs(&sealed, associated_data).await.is_err());

        // Garbage ciphertext must fail to deserialize.
        assert!(
            decrypter
                .decrypt_transaction_inputs(b"not a sealed message", associated_data)
                .await
                .is_err()
        );
    }
}
