use miden_node_proto::domain::sequencer::TransactionInputs;
use miden_node_proto::domain::submission::BatchSubmissionError;
use miden_node_proto::generated::miden::sequencer::{v1, v2};
use miden_node_proto::generated::server::{
    miden_sequencer_v1_sequencer_service as v1_service,
    miden_sequencer_v2_sequencer_service as v2_service,
};
use miden_node_proto::{DecodeExecution, DecodeMessage, generated as proto};
use miden_protocol::MIN_PROOF_SECURITY_LEVEL;
use miden_protocol::batch::{ProposedBatch, ProvenBatch};

use super::SequencerInternalService;
use super::v2_error::Version;

macro_rules! impl_submit_authenticated_tx_batch {
    ($service:ident, $api:ident, $version:expr) => {
        #[tonic::async_trait]
        impl $service::SubmitAuthenticatedTxBatch for SequencerInternalService {
            const DECODE_EXECUTION: DecodeExecution = DecodeExecution::Blocking;

            type Input = (ProvenBatch, ProposedBatch, Vec<TransactionInputs>);
            type Output = proto::blockchain::BlockNumber;

            fn decode(
                request: $api::SubmitAuthenticatedTxBatchRequest,
            ) -> tonic::Result<Self::Input> {
                let request = request
                    .decode_fields()
                    .map_err(|err| $version.invalid("batch", || err.into_status()))?;
                request
                    .batch
                    .verify_submission(MIN_PROOF_SECURITY_LEVEL)
                    .map_err(|err| match err {
                        BatchSubmissionError::InvalidRequest(err) => {
                            $version.invalid("batch", || err.into_status())
                        },
                        BatchSubmissionError::InvalidProof(err) => {
                            $version.invalid_proof(|| err.into_status())
                        },
                    })
            }

            fn encode(
                output: Self::Output,
            ) -> tonic::Result<$api::SubmitAuthenticatedTxBatchResponse> {
                Ok($api::SubmitAuthenticatedTxBatchResponse { block_num: output.block_num })
            }

            async fn handle(
                &self,
                (proof, batch, inputs): Self::Input,
                _metadata: &tonic::metadata::MetadataMap,
                _extensions: &tonic::codegen::http::Extensions,
            ) -> tonic::Result<Self::Output> {
                for tx in batch.transactions() {
                    self.account_admission.check_for_version(tx.account_update(), $version).await?;
                }

                self.block_producer
                    .submit_authenticated_tx_batch(proof, batch, inputs)
                    .await
                    .map(Into::into)
                    .map_err(|err| $version.mempool(err))
            }
        }
    };
}

impl_submit_authenticated_tx_batch!(v1_service, v1, Version::V1);
impl_submit_authenticated_tx_batch!(v2_service, v2, Version::V2);
