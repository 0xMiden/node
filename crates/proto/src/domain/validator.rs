use miden_protobuf::{BuildUnchecked, ConversionError, ConversionResultExt, Verify};
use miden_protocol::Word;
use miden_protocol::crypto::dsa::ecdsa_k256_keccak::{PublicKey, Signature};
use prost::Message;
use proto::miden::validator::v1::{
    StoreValidatedPrivateRecordRequest,
    StoreValidatedPrivateRecordResponse,
};

use crate::{DecodeMessageExt, generated as proto};

impl StoreValidatedPrivateRecordRequest {
    /// Binds the acknowledgement to both the transaction and the signed processor result, including
    /// its network, writer and exact ciphertext.
    pub fn storage_commitment(&self) -> Word {
        let mut bytes = b"MIDEN_VALIDATOR_PRIVATE_RECORD_STORED_V1".to_vec();
        self.encode(&mut bytes).expect("encoding into a Vec cannot fail");
        miden_protocol::Hasher::hash(&bytes)
    }
}

impl StoreValidatedPrivateRecordResponse {
    /// Authenticate the acknowledgement. The caller checks membership in the committed set.
    pub fn verify_storage(self, commitment: Word) -> tonic::Result<PublicKey> {
        let invalid = || tonic::Status::unauthenticated("invalid storage acknowledgement");
        let key = self
            .validator_public_key
            .ok_or_else(invalid)?
            .decode_and_verify()
            .map_err(|_| invalid())?;
        let signature: Signature =
            self.signature.ok_or_else(invalid)?.decode_and_verify().map_err(|_| invalid())?;
        if !signature.verify(commitment, &key) {
            return Err(invalid());
        }
        Ok(key)
    }
}

/// A single validator's response to a `sign_block` request.
#[derive(Debug, Clone)]
pub struct SignBlockResponse {
    pub signature: Signature,
    pub block_commitment: Word,
    pub public_key: PublicKey,
}

impl BuildUnchecked for proto::miden::validator::v1::DecodedSignBlockResponse {
    type Output = SignBlockResponse;
    type Error = ConversionError;

    /// Decode the signature and key without authenticating the response. The caller must match the
    /// commitment to its proposed block and verify the signature against the trusted parent
    /// validator set.
    fn build_unchecked(self) -> Result<Self::Output, Self::Error> {
        Ok(SignBlockResponse {
            signature: self.signature.verify().context("signature")?,
            block_commitment: self.block_commitment,
            public_key: self.public_key.verify().context("public_key")?,
        })
    }
}
