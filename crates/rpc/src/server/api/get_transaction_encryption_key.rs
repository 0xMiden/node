use futures::stream::{FuturesUnordered, StreamExt};
use miden_node_proto::clients::ValidatorClient;
use miden_node_proto::domain::encryption::TrustedTransactionEncryptionState;
use miden_node_proto::{VerifyWith, generated as proto};
use miden_node_tracing::{debug, instrument};
use tonic::metadata::AsciiMetadataValue;

use super::{Request, RpcBackend, RpcService};

pub(super) mod cache;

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
                        });
                },
            };
        self.encryption_key_cache
            .get_or_refresh(
                |_| true,
                |_| self.fetch_encryption_key(validators.as_slice(), original_accept_header),
            )
            .await
    }
}

impl RpcService {
    async fn fetch_encryption_key(
        &self,
        validators: &[ValidatorClient],
        accept: Option<AsciiMetadataValue>,
    ) -> tonic::Result<proto::submission::TransactionEncryptionKey> {
        let genesis = self
            .genesis_commitment
            .ok_or_else(|| tonic::Status::internal("missing genesis commitment"))?;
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
            let header = self.get_block_header(self.state.committed_tip()).await?;
            let trusted =
                TrustedTransactionEncryptionState::new(genesis, header.validator_config().keys());
            if key.clone().verify_with(trusted).is_ok() {
                return Ok(key);
            }
        }
        Err(tonic::Status::unavailable(
            "no validator returned a trusted transaction encryption key",
        ))
    }
}

fn with_accept<T>(message: T, accept: Option<AsciiMetadataValue>) -> Request<T> {
    let mut request = Request::new(message);
    if let Some(accept) = accept {
        request.metadata_mut().insert(http::header::ACCEPT.as_str(), accept);
    }
    request
}
