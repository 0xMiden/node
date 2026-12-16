use futures::stream::{FuturesUnordered, StreamExt};
use miden_node_proto::clients::ValidatorClient;
use miden_node_proto::domain::encryption::TrustedTransactionEncryptionState;
use miden_node_proto::generated::miden::node::v2::ErrorReason;
use miden_node_proto::{VerifyWith, generated as proto};
use miden_node_tracing::{debug, instrument};
use tonic::metadata::AsciiMetadataValue;

use super::v2_error::{self, Version};
use super::{HeaderReadError, Request, RpcBackend, RpcService};

pub(super) mod cache;

#[derive(Clone, Debug)]
enum KeyLookupError {
    MissingGenesis,
    Header(HeaderReadError),
    NoTrustedKey,
    TimedOut,
}

impl KeyLookupError {
    fn into_status(self, version: Version) -> tonic::Status {
        use tonic::{Code, Status};

        let (code, message) = match self {
            Self::MissingGenesis => (Code::Internal, "missing genesis commitment"),
            Self::Header(err) => {
                return match (version, err) {
                    (Version::V1, err) => err.into_status(version),
                    (Version::V2, HeaderReadError::Database(err)) => v2_error::database(&err),
                    (Version::V2, HeaderReadError::Unknown(_)) => v2_error::internal(
                        "The node could not verify an encryption key against the chain.",
                    ),
                };
            },
            Self::NoTrustedKey => {
                (Code::Unavailable, "no validator returned a trusted transaction encryption key")
            },
            Self::TimedOut => (Code::Unavailable, "transaction encryption key lookup timed out"),
        };
        match (version, code) {
            (Version::V1, _) => Status::new(code, message),
            (Version::V2, Code::Internal) => {
                v2_error::internal("The node could not verify an encryption key against the chain.")
            },
            (Version::V2, _) => v2_error::simple(
                code,
                ErrorReason::BackendUnavailable,
                "The node could not obtain a trusted encryption key. Retry after a delay.",
            ),
        }
    }
}

#[tonic::async_trait]
impl proto::server::miden_node_v1_node_service::GetTransactionEncryptionKey for RpcService {
    type Input = ();
    type Output = proto::submission::TransactionEncryptionKey;

    fn decode(
        _request: proto::miden::node::v1::GetTransactionEncryptionKeyRequest,
    ) -> tonic::Result<Self::Input> {
        Ok(())
    }

    fn encode(
        output: Self::Output,
    ) -> tonic::Result<proto::miden::node::v1::GetTransactionEncryptionKeyResponse> {
        Ok(proto::miden::node::v1::GetTransactionEncryptionKeyResponse { key: Some(output) })
    }

    #[instrument(name = "get_transaction_encryption_key")]
    async fn handle(
        &self,
        _input: Self::Input,
        metadata: &tonic::metadata::MetadataMap,
        _extensions: &tonic::codegen::http::Extensions,
    ) -> tonic::Result<Self::Output> {
        self.handle_get_transaction_encryption_key(_input, metadata, Version::V1).await
    }
}

impl RpcService {
    async fn fetch_encryption_key(
        &self,
        validators: &[ValidatorClient],
        accept: Option<AsciiMetadataValue>,
    ) -> Result<proto::submission::TransactionEncryptionKey, KeyLookupError> {
        let genesis = self.genesis_commitment.ok_or(KeyLookupError::MissingGenesis)?;
        let mut requests: FuturesUnordered<_> = validators
            .iter()
            .cloned()
            .map(|mut validator| {
                let request = with_accept(
                    proto::miden::validator::v1::GetTransactionEncryptionKeyRequest {},
                    accept.clone(),
                );
                async move { validator.get_transaction_encryption_key(request).await }
            })
            .collect();

        while let Some(response) = requests.next().await {
            let Some(key) = response.ok().and_then(|response| response.into_inner().key) else {
                continue;
            };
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

fn with_accept<T>(message: T, accept: Option<AsciiMetadataValue>) -> Request<T> {
    let mut request = Request::new(message);
    if let Some(accept) = accept {
        request.metadata_mut().insert(http::header::ACCEPT.as_str(), accept);
    }
    request
}

impl RpcService {
    pub(super) async fn handle_get_transaction_encryption_key(
        &self,
        _input: (),
        metadata: &tonic::metadata::MetadataMap,
        version: Version,
    ) -> tonic::Result<proto::submission::TransactionEncryptionKey> {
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
                        .map_err(|err| version.upstream(err));
                },
            };
        self.encryption_key_cache
            .get_or_refresh(
                |_| true,
                |_| self.fetch_encryption_key(validators.as_slice(), original_accept_header),
            )
            .await
            .map_err(|err| err.into_status(version))
    }
}
