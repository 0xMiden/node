use miden_node_proto::errors::{IntoV1Status, IntoV2Status};
use miden_node_proto::generated as proto;
use miden_node_proto::generated::miden::node::v2::ErrorReason;
use miden_node_tracing::{debug, instrument};
use tonic::Status;
use tonic::metadata::AsciiMetadataValue;

use super::{Request, RpcBackend, RpcService, v2_error};

pub(super) mod cache;

#[derive(Clone, Debug)]
pub enum KeyLookupError {
    Upstream(Status),
    MissingGenesis,
    NoTrustedKey,
    TimedOut,
}

impl IntoV1Status for KeyLookupError {
    fn into_v1_status(self) -> Status {
        match self {
            Self::MissingGenesis => Status::internal("missing genesis commitment"),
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
            Self::MissingGenesis => {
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
            .get_endorsed(
                || async {
                    validators.processor.encryption_key().await.map_err(KeyLookupError::Upstream)
                },
                |key| async move {
                    let genesis = self.genesis_commitment.ok_or(KeyLookupError::MissingGenesis)?;
                    miden_node_block_producer::endorse_encryption_key(
                        &self.state,
                        validators.as_slice(),
                        key,
                        genesis,
                        original_accept_header,
                    )
                    .await
                    .map(|(wire, _)| wire)
                    .map_err(|_| KeyLookupError::NoTrustedKey)
                },
                |key| {
                    // The cached key has one verified endorsement. Only membership can change.
                    let [attestation] = key.attestations.as_slice() else {
                        return false;
                    };
                    self.state.validator_config().keys().iter().any(|member| {
                        attestation.validator_public_key.as_ref() == Some(&member.into())
                    })
                },
            )
            .await
    }
}

fn with_accept<T>(message: T, accept: Option<AsciiMetadataValue>) -> Request<T> {
    let mut request = Request::new(message);
    if let Some(accept) = accept {
        request.metadata_mut().insert(http::header::ACCEPT.as_str(), accept);
    }
    request
}
