use cache::{AttestedKey, RotationHistory};
use futures::stream::{FuturesUnordered, StreamExt};
use miden_node_proto::clients::ValidatorClient;
use miden_node_proto::domain::encryption::TrustedTransactionEncryptionState;
use miden_node_proto::{VerifyWith, generated as proto};
use miden_node_tracing::{debug, instrument};
use miden_protocol::Word;
use miden_protocol::block::BlockHeader;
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
        let genesis = self
            .genesis_commitment
            .ok_or_else(|| tonic::Status::internal("missing genesis commitment"))?;
        loop {
            let tip = self.state.committed_tip();
            let header = self.get_block_header(tip).await?;
            let entry = self
                .encryption_key_cache
                .get_or_refresh(
                    |entry| entry.is_current(genesis, &header),
                    |history| {
                        self.fetch_encryption_key(
                            validators.as_slice(),
                            original_accept_header.clone(),
                            genesis,
                            history,
                        )
                    },
                )
                .await?;
            // A waiter may resume after the chain has advanced past the lookup's trust state.
            let latest = self.state.committed_tip();
            let latest_header = if latest == tip {
                header
            } else {
                self.get_block_header(latest).await?
            };
            if entry.is_current(genesis, &latest_header) && latest == self.state.committed_tip() {
                return Ok(entry.response);
            }
        }
    }
}

impl AttestedKey {
    fn is_current(&self, genesis: Word, header: &BlockHeader) -> bool {
        if self
            .response
            .next_key
            .as_ref()
            .is_some_and(|next| header.block_num().as_u32() >= next.rotation_block_num)
        {
            return false;
        }
        self.validators == *header.validator_config()
            || self
                .response
                .clone()
                .verify_with(TrustedTransactionEncryptionState::new(
                    genesis,
                    header.validator_config().keys(),
                ))
                .is_ok()
    }
}

impl RpcService {
    async fn fetch_encryption_key(
        &self,
        validators: &[ValidatorClient],
        accept: Option<AsciiMetadataValue>,
        genesis: Word,
        history: RotationHistory,
    ) -> tonic::Result<AttestedKey> {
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
            loop {
                let height = self.state.committed_tip();
                if !history.permits(&key, height.as_u32()) {
                    break;
                }
                let header = self.get_block_header(height).await?;
                let trusted = TrustedTransactionEncryptionState::new(
                    genesis,
                    header.validator_config().keys(),
                );
                let attested = key.clone().verify_with(trusted).is_ok();
                if height != self.state.committed_tip() {
                    continue;
                }
                if attested {
                    return Ok(AttestedKey {
                        response: key,
                        validators: header.validator_config().clone(),
                    });
                }
                break;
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

#[cfg(test)]
mod tests {
    use proto::server::miden_node_v1_node_service::GetTransactionEncryptionKey;

    use super::*;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn encryption_key_waiter_rechecks_a_refresh_from_before_its_tip() {
        let (rpc, response, validators) =
            crate::tests::encryption_key::service_after_signer_change().await;
        rpc.get_block_header(rpc.state.committed_tip()).await.unwrap();
        let (release, gate) = tokio::sync::oneshot::channel();
        let mut earlier = Box::pin(rpc.encryption_key_cache.get_or_refresh(
            |_| false,
            |_| async {
                gate.await.unwrap();
                Ok(AttestedKey { response, validators })
            },
        ));
        assert!(futures::poll!(&mut earlier).is_pending());
        let metadata = tonic::metadata::MetadataMap::new();
        let extensions = http::Extensions::new();
        let mut waiter = Box::pin(rpc.handle((), &metadata, &extensions));
        assert!(futures::poll!(&mut waiter).is_pending());
        release.send(()).unwrap();
        earlier.await.unwrap();
        assert_eq!(waiter.await.unwrap_err().code(), tonic::Code::Unavailable);
    }
}
