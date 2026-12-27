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

use super::{SequencerInternalService, SubmissionError};

macro_rules! impl_submit_authenticated_tx_batch {
    ($service:ident, $api:ident) => {
        #[tonic::async_trait]
        impl $service::SubmitAuthenticatedTxBatch for SequencerInternalService {
            const DECODE_EXECUTION: DecodeExecution = DecodeExecution::Blocking;

            type Error = SubmissionError;
            type Input =
                ((ProvenBatch, ProposedBatch, Vec<TransactionInputs>), miden_protocol::Word);
            type Output = proto::blockchain::BlockNumber;

            fn decode(
                request: $api::SubmitAuthenticatedTxBatchRequest,
            ) -> Result<Self::Input, Self::Error> {
                let request = request
                    .decode_fields()
                    .map_err(|err| SubmissionError::Decode { field: "batch", source: err })?;
                let commitment =
                    super::decode_admission_config(&request.validator_config_commitment)?;
                request
                    .batch
                    .verify_submission(MIN_PROOF_SECURITY_LEVEL)
                    .map(|batch| (batch, commitment))
                    .map_err(|err| match err {
                        BatchSubmissionError::InvalidRequest(source) => {
                            SubmissionError::Decode { field: "batch", source }
                        },
                        BatchSubmissionError::InvalidProof(err) => {
                            SubmissionError::ProofDecode(err)
                        },
                    })
            }

            fn encode(
                output: Self::Output,
            ) -> Result<$api::SubmitAuthenticatedTxBatchResponse, Self::Error> {
                Ok($api::SubmitAuthenticatedTxBatchResponse { block_num: output.block_num })
            }

            async fn handle(
                &self,
                ((proof, batch, inputs), commitment): Self::Input,
                _metadata: &tonic::metadata::MetadataMap,
                _extensions: &tonic::codegen::http::Extensions,
            ) -> Result<Self::Output, Self::Error> {
                for tx in batch.transactions() {
                    self.account_admission.check(tx.account_update()).await?;
                }

                self.block_producer
                    .submit_authenticated_tx_batch(proof, batch, inputs, commitment)
                    .await
                    .map(Into::into)
                    .map_err(SubmissionError::from)
            }
        }
    };
}

impl_submit_authenticated_tx_batch!(v1_service, v1);
impl_submit_authenticated_tx_batch!(v2_service, v2);
