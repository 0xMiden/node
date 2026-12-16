use miden_node_block_producer::ensure_transaction_has_fee;
use miden_node_proto::domain::sequencer::TransactionCandidate;
use miden_node_proto::generated::miden::sequencer::{v1, v2};
use miden_node_proto::generated::server::{
    miden_sequencer_v1_sequencer_service as v1_service,
    miden_sequencer_v2_sequencer_service as v2_service,
};
use miden_node_proto::{DecodeExecution, DecodeMessageExt, generated as proto};
use miden_node_tracing::ErrorReport;
use tonic::Status;

use super::v2_error::Version;
use super::{
    HeaderReadError,
    SequencerInternalService,
    reference_commitment_mismatch,
    require_protocol_config,
};

macro_rules! impl_submit_authenticated_tx {
    ($service:ident, $api:ident, $version:expr) => {
        #[tonic::async_trait]
        impl $service::SubmitAuthenticatedTx for SequencerInternalService {
            const DECODE_EXECUTION: DecodeExecution = DecodeExecution::Blocking;

            type Input = TransactionCandidate;
            type Output = proto::blockchain::BlockNumber;

            fn decode(request: $api::SubmitAuthenticatedTxRequest) -> tonic::Result<Self::Input> {
                let request = request.transaction.ok_or_else(|| {
                    $version
                        .invalid("transaction", || Status::invalid_argument("missing transaction"))
                })?;
                request
                    // SAFETY: Network isolation must restrict this endpoint to trusted full nodes.
                    // The sender supplies proof and store validation. The handler checks the
                    // reference block locally, and the mempool checks conflicts, dependencies, and
                    // expiration.
                    .decode_and_build_unchecked()
                    .map_err(|err| {
                        $version.invalid("transaction", || {
                            Status::invalid_argument(
                                err.as_report_context("invalid authenticated transaction"),
                            )
                        })
                    })
            }

            fn encode(output: Self::Output) -> tonic::Result<$api::SubmitAuthenticatedTxResponse> {
                Ok($api::SubmitAuthenticatedTxResponse { block_num: output.block_num })
            }

            async fn handle(
                &self,
                tx: Self::Input,
                _metadata: &tonic::metadata::MetadataMap,
                _extensions: &tonic::codegen::http::Extensions,
            ) -> tonic::Result<Self::Output> {
                self.account_admission
                    .check_for_version(tx.raw_proven_transaction().account_update(), $version)
                    .await?;

                let (block_num, commitment) = tx.reference_block();
                let (reference_header, protocol_config) = self
                    .state
                    .read(move |view| {
                        let Some(header) = view.select_block_header(block_num)? else {
                            return Ok(None);
                        };
                        let config =
                            require_protocol_config(&view, header.protocol_config_commitment())?;
                        Ok(Some((header, config)))
                    })
                    .await
                    .map_err(|err| $version.database(&err))?
                    .ok_or_else(|| HeaderReadError::Unknown(block_num).into_status($version))?;

                let onchain = reference_header.commitment();
                if onchain != commitment {
                    return Err(reference_commitment_mismatch(
                        $version, block_num, commitment, onchain,
                    ));
                }

                ensure_transaction_has_fee(
                    tx.raw_proven_transaction(),
                    protocol_config.fee_asset_id(),
                    reference_header.fee_parameters(),
                )
                .map_err(|err| $version.mempool(err))?;

                self.block_producer
                    .submit_authenticated_tx(tx)
                    .await
                    .map(Into::into)
                    .map_err(|err| $version.mempool(err))
            }
        }
    };
}

impl_submit_authenticated_tx!(v1_service, v1, Version::V1);
impl_submit_authenticated_tx!(v2_service, v2, Version::V2);
