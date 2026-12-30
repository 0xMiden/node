use miden_node_block_producer::ensure_transaction_has_fee;
use miden_node_proto::domain::sequencer::TransactionCandidate;
use miden_node_proto::generated::miden::sequencer::{v1, v2};
use miden_node_proto::generated::server::{
    miden_sequencer_v1_sequencer_service as v1_service,
    miden_sequencer_v2_sequencer_service as v2_service,
};
use miden_node_proto::{DecodeExecution, DecodeMessageExt, generated as proto};
use miden_node_tracing::ErrorReport;

use super::{HeaderReadError, SequencerInternalService, SubmissionError, require_protocol_config};

macro_rules! impl_submit_authenticated_tx {
    ($service:ident, $api:ident) => {
        #[tonic::async_trait]
        impl $service::SubmitAuthenticatedTx for SequencerInternalService {
            const DECODE_EXECUTION: DecodeExecution = DecodeExecution::Blocking;

            type Error = SubmissionError;
            type Input = (TransactionCandidate, miden_protocol::Word);
            type Output = proto::blockchain::BlockNumber;

            fn decode(
                request: $api::SubmitAuthenticatedTxRequest,
            ) -> Result<Self::Input, Self::Error> {
                let commitment = request.validator_config_commitment;
                let request = request.transaction.ok_or_else(|| SubmissionError::Invalid {
                    field: "transaction",
                    message: "missing transaction".into(),
                })?;
                let commitment = super::decode_admission_config(&commitment)?;
                request
                    // SAFETY: Network isolation must restrict this endpoint to trusted full nodes.
                    // The sender supplies proof and store validation. The handler checks the
                    // reference block locally, and the mempool checks conflicts, dependencies, and
                    // expiration.
                    .decode_and_build_unchecked()
                    .map(|tx| (tx, commitment))
                    .map_err(|err| SubmissionError::Invalid {
                        field: "transaction",
                        message: err
                            .as_report_context("invalid authenticated transaction")
                            .to_string(),
                    })
            }

            fn encode(
                output: Self::Output,
            ) -> Result<$api::SubmitAuthenticatedTxResponse, Self::Error> {
                Ok($api::SubmitAuthenticatedTxResponse { block_num: output.block_num })
            }

            async fn handle(
                &self,
                (tx, admission): Self::Input,
                _metadata: &tonic::metadata::MetadataMap,
                _extensions: &tonic::codegen::http::Extensions,
            ) -> Result<Self::Output, Self::Error> {
                self.account_admission
                    .check(tx.raw_proven_transaction().account_update())
                    .await?;

                let (block_num, commitment) = tx.reference_block();
                let (reference_header, protocol_config) = self
                    .state
                    .read(move |view| -> Result<_, miden_node_store::DatabaseError> {
                        let Some(header) = view.select_block_header(block_num)? else {
                            return Ok(None);
                        };
                        let config =
                            require_protocol_config(&view, header.protocol_config_commitment())?;
                        Ok(Some((header, config)))
                    })
                    .await?
                    .ok_or(HeaderReadError::Unknown(block_num))?;

                let onchain = reference_header.commitment();
                if onchain != commitment {
                    return Err(SubmissionError::ReferenceMismatch {
                        block: block_num,
                        commitment,
                        onchain,
                    });
                }

                ensure_transaction_has_fee(
                    tx.raw_proven_transaction(),
                    protocol_config.fee_asset_id(),
                    reference_header.fee_parameters(),
                )?;

                self.block_producer
                    .submit_authenticated_tx(tx, admission)
                    .await
                    .map(Into::into)
                    .map_err(SubmissionError::from)
            }
        }
    };
}

impl_submit_authenticated_tx!(v1_service, v1);
impl_submit_authenticated_tx!(v2_service, v2);
