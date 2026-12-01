use std::sync::atomic::Ordering;

use miden_node_proto::generated as grpc;

use super::{SigningPause, StatusResultExt, ValidatorService};

#[tonic::async_trait]
impl grpc::server::miden_validator_v1_validator_service::Status for ValidatorService {
    type Input = ();
    type Output = ();

    async fn full(
        &self,
        _request: tonic::Request<grpc::miden::validator::v1::StatusRequest>,
    ) -> tonic::Result<grpc::miden::validator::v1::StatusResponse> {
        let status = match *self.signing_pause.borrow() {
            Some(SigningPause::Backup) => "BACKUP",
            Some(SigningPause::Recovery) => "RECOVERING",
            None => "OK",
        };

        let (chain_tip, signed_blocks_count) = self
            .db
            .read("signing_progress", |tx| tx.signing_progress())
            .await
            .or_internal("failed to read signing progress")?
            .ok_or_else(|| tonic::Status::internal("validator has no chain tip"))?;
        Ok(grpc::miden::validator::v1::StatusResponse {
            version: env!("CARGO_PKG_VERSION").to_string(),
            status: status.to_string(),
            chain_tip,
            validated_transactions_count: self.validated_transactions_count.load(Ordering::Relaxed),
            signed_blocks_count,
        })
    }

    async fn handle(
        &self,
        _input: Self::Input,
        _metadata: &tonic::metadata::MetadataMap,
        _extensions: &tonic::codegen::http::Extensions,
    ) -> tonic::Result<Self::Output> {
        unimplemented!()
    }

    fn decode(_request: grpc::miden::validator::v1::StatusRequest) -> tonic::Result<Self::Input> {
        unimplemented!()
    }

    fn encode(_output: Self::Output) -> tonic::Result<grpc::miden::validator::v1::StatusResponse> {
        unimplemented!()
    }
}
