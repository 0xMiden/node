use futures::stream::{FuturesUnordered, StreamExt};
use miden_node_proto::domain::encryption::TrustedTransactionEncryptionState;
use miden_node_proto::errors::{IntoV1Status, IntoV2Status};
use miden_node_proto::generated::miden::node::v2::ErrorReason;
use miden_node_proto::{VerifyWith, generated as proto};
use miden_node_tracing::{debug, instrument};
use tonic::Status;
use tonic::metadata::AsciiMetadataValue;

use super::{HeaderReadError, Request, RpcBackend, RpcService, v2_error};
use crate::server::ValidatorClients;

pub(super) mod cache;

#[derive(Clone, Debug)]
pub enum KeyLookupError {
    Upstream(Status),
    MissingGenesis,
    Header(HeaderReadError),
    NoTrustedKey,
    TimedOut,
}

impl IntoV1Status for KeyLookupError {
    fn into_v1_status(self) -> Status {
        match self {
            Self::MissingGenesis => Status::internal("missing genesis commitment"),
            Self::Header(err) => err.into_v1_status(),
            Self::NoTrustedKey => {
                Status::unavailable("no validator returned a trusted transaction encryption key")
            },
            Self::TimedOut => Status::unavailable("transaction encryption key lookup timed out"),
            Self::Upstream(err) => err,
        }
    }
}

impl IntoV2Status for KeyLookupError {
    fn into_v2_status(self) -> Status {
        match self {
            Self::Header(HeaderReadError::Database(err)) => v2_error::database(&err),
            Self::MissingGenesis | Self::Header(HeaderReadError::Unknown(_)) => {
                v2_error::internal("The node could not verify an encryption key against the chain.")
            },
            Self::NoTrustedKey | Self::TimedOut => v2_error::simple(
                tonic::Code::Unavailable,
                ErrorReason::BackendUnavailable,
                "The node could not obtain a trusted encryption key. Retry after a delay.",
            ),
            Self::Upstream(err) => v2_error::upstream(&err),
        }
        .into_v2_status()
    }
}

#[tonic::async_trait]
impl proto::server::miden_node_v1_node_service::GetTransactionEncryptionKey for RpcService {
    type Error = KeyLookupError;
    type Input = ();
    type Output = proto::submission::TransactionEncryptionKey;

    fn decode(
        _request: proto::miden::node::v1::GetTransactionEncryptionKeyRequest,
    ) -> Result<Self::Input, Self::Error> {
        Ok(())
    }

    fn encode(
        output: Self::Output,
    ) -> Result<proto::miden::node::v1::GetTransactionEncryptionKeyResponse, Self::Error> {
        Ok(proto::miden::node::v1::GetTransactionEncryptionKeyResponse { key: Some(output) })
    }

    #[instrument(name = "get_transaction_encryption_key")]
    async fn handle(
        &self,
        _input: Self::Input,
        metadata: &tonic::metadata::MetadataMap,
        _extensions: &tonic::codegen::http::Extensions,
    ) -> Result<Self::Output, Self::Error> {
        let original_accept_header = metadata.get(http::header::ACCEPT.as_str()).cloned();

        debug!("Getting transaction encryption key");

        let validators =
            match &self.backend {
                RpcBackend::Sequencer { validators, .. } => validators,
                RpcBackend::FullNode { pre_auth: Some(pre_auth), .. } => pre_auth.validators(),
                RpcBackend::FullNode { source_rpc, pre_auth: None } => {
                    let forwarded_request = with_accept((), original_accept_header);
                    return source_rpc
                        .as_ref()
                        .clone()
                        .get_transaction_encryption_key(forwarded_request.map(|()| {
                            proto::miden::node::v1::GetTransactionEncryptionKeyRequest {}
                        }))
                        .await
                        .and_then(|response| {
                            response.into_inner().key.ok_or_else(|| {
                                tonic::Status::internal("missing transaction encryption key")
                            })
                        })
                        .map_err(KeyLookupError::Upstream);
                },
            };
        self.encryption_key_cache
            .get_or_refresh(
                |_| true,
                |_| self.fetch_encryption_key(validators, original_accept_header),
            )
            .await
    }
}

impl RpcService {
    async fn fetch_encryption_key(
        &self,
        validators: &ValidatorClients,
        accept: Option<AsciiMetadataValue>,
    ) -> Result<proto::submission::TransactionEncryptionKey, KeyLookupError> {
        let genesis = self.genesis_commitment.ok_or(KeyLookupError::MissingGenesis)?;
        let processor_key =
            validators.processor.encryption_key().await.map_err(KeyLookupError::Upstream)?;
        let mut requests: FuturesUnordered<_> = validators
            .as_slice()
            .iter()
            .cloned()
            .map(|mut validator| {
                let request = with_accept(
                    proto::miden::validator::v1::EndorseTransactionEncryptionKeyRequest {
                        key: Some(processor_key.clone()),
                    },
                    accept.clone(),
                );
                async move { validator.endorse_transaction_encryption_key(request).await }
            })
            .collect();

        while let Some(response) = requests.next().await {
            let Some(key) = response.ok().and_then(|response| response.into_inner().key) else {
                continue;
            };
            if !same_key_metadata(&processor_key, &key) {
                continue;
            }
            let header = self
                .get_block_header(self.state.committed_tip())
                .await
                .map_err(KeyLookupError::Header)?;
            let trusted =
                TrustedTransactionEncryptionState::new(genesis, header.validator_config().keys());
            if key.clone().verify_with(trusted).is_ok() {
                return Ok(key);
            }
        }
        Err(KeyLookupError::NoTrustedKey)
    }
}

// Validators replace the processor attestation while endorsing the same key and rotation.
fn same_key_metadata(
    processor: &proto::submission::TransactionEncryptionKey,
    endorsed: &proto::submission::TransactionEncryptionKey,
) -> bool {
    let proto::submission::TransactionEncryptionKey {
        scheme,
        key_id,
        public_key,
        next_key,
        attestations: _,
    } = processor;
    *scheme == endorsed.scheme
        && *key_id == endorsed.key_id
        && *public_key == endorsed.public_key
        && *next_key == endorsed.next_key
}

fn with_accept<T>(message: T, accept: Option<AsciiMetadataValue>) -> Request<T> {
    let mut request = Request::new(message);
    if let Some(accept) = accept {
        request.metadata_mut().insert(http::header::ACCEPT.as_str(), accept);
    }
    request
}

#[test]
fn endorsement_may_only_change_attestations() {
    use proto::submission::{
        NextTransactionEncryptionKey,
        TransactionEncryptionKey,
        ValidatorKeyAttestation,
    };
    let next = NextTransactionEncryptionKey {
        scheme: 1,
        key_id: vec![2],
        public_key: vec![3; 32],
        rotation_block_num: 123,
    };
    let processor = TransactionEncryptionKey {
        scheme: 1,
        key_id: vec![1],
        public_key: vec![2; 32],
        attestations: vec![ValidatorKeyAttestation::default()],
        next_key: Some(next.clone()),
    };
    let mut endorsed = processor.clone();
    endorsed.attestations.clear();
    assert!(same_key_metadata(&processor, &endorsed));
    for modified in [
        TransactionEncryptionKey { scheme: 0, ..endorsed.clone() },
        TransactionEncryptionKey { key_id: vec![3], ..endorsed.clone() },
        TransactionEncryptionKey {
            public_key: vec![4; 32],
            ..endorsed.clone()
        },
        TransactionEncryptionKey { next_key: None, ..endorsed.clone() },
    ] {
        assert!(!same_key_metadata(&processor, &modified));
    }
    for modified in [
        NextTransactionEncryptionKey { scheme: 0, ..next.clone() },
        NextTransactionEncryptionKey { key_id: vec![3], ..next.clone() },
        NextTransactionEncryptionKey { public_key: vec![4; 32], ..next.clone() },
        NextTransactionEncryptionKey { rotation_block_num: 124, ..next },
    ] {
        endorsed.next_key = Some(modified);
        assert!(!same_key_metadata(&processor, &endorsed));
    }
}
