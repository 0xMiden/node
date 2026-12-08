use std::sync::Arc;

use futures::{TryStream, stream};
use miden_node_proto::{DecodeMessage, Verify, generated as proto};
use miden_node_store::{DatabaseError, State, TransactionRecord};
use miden_node_tracing::{instrument, miden_span_record};
use miden_node_utils::limiter::QueryParamTransactionIdLimit;
use miden_protocol::block::BlockNumber;
use miden_protocol::transaction::TransactionId;

use super::error_codes::GetTransactionsByIdErrorCode as ErrorCode;
use super::stream_settings::{
    SEND_TIMEOUT,
    TRANSACTION_DB_PAGE_BYTES,
    TRANSACTION_STREAM_BUFFER_SIZE,
};
use super::sync_stream::{self, SyncPage, SyncResponseStream};
use super::{RpcService, check, database_error_to_status};

#[tonic::async_trait]
impl proto::server::miden_node_v2_node_service::GetTransactionsById for RpcService {
    type Input = (BlockNumber, Vec<TransactionId>);
    type Item = TransactionRecord;
    type ItemStream = SyncResponseStream<Self::Item>;

    fn decode(
        request: proto::miden::node::v2::GetTransactionsByIdRequest,
    ) -> tonic::Result<Self::Input> {
        check::<QueryParamTransactionIdLimit>(request.transaction_ids.len())?;
        let request = request
            .decode_fields()
            .map_err(|err| ErrorCode::DeserializationFailed.invalid_argument(err))?;
        let target = request.target_block_num.map(BlockNumber::from).ok_or_else(|| {
            ErrorCode::MissingTarget.invalid_argument("transaction target is required")
        })?;
        let mut ids = request
            .transaction_ids
            .verify()
            .map_err(|err| ErrorCode::DeserializationFailed.invalid_argument(err))?;
        ids.sort_unstable();
        ids.dedup();
        Ok((target, ids))
    }

    fn encode(
        item: Self::Item,
    ) -> tonic::Result<proto::miden::node::v2::GetTransactionsByIdResponse> {
        Ok(proto::miden::node::v2::GetTransactionsByIdResponse {
            transaction: Some(super::transaction_stream::encode(item)?),
        })
    }

    #[instrument(name = "get_transactions_by_id", err)]
    async fn handle(
        &self,
        (target, ids): Self::Input,
        _metadata: &tonic::metadata::MetadataMap,
        _extensions: &tonic::codegen::http::Extensions,
    ) -> tonic::Result<Self::ItemStream> {
        miden_span_record!(
            block.number = target,
            transaction.count = ids.len(),
            transaction.ids = super::trace_sample(&ids),
        );

        sync_stream::start(
            transaction_pages(Arc::clone(&self.state), target, ids),
            TRANSACTION_STREAM_BUFFER_SIZE,
            SEND_TIMEOUT,
        )
        .await
    }
}

/// Streams bounded pages of transaction lookups, opening a new read view for each continuation.
fn transaction_pages(
    state: Arc<State>,
    target: BlockNumber,
    ids: Vec<TransactionId>,
) -> impl TryStream<Ok = SyncPage<TransactionRecord>, Error = tonic::Status> {
    stream::try_unfold(Some((state, ids, None::<TransactionId>)), move |scan| async move {
        let Some((state, ids, cursor)) = scan else {
            return Ok(None);
        };
        let is_first_page = cursor.is_none();
        let query_ids = ids.clone();
        let page = state
            .read(move |view| {
                view.snapshot().check_range_within_tip(&(target..=target))?;
                view.transactions_by_id_page(query_ids, target, cursor, TRANSACTION_DB_PAGE_BYTES)
            })
            .await
            .map_err(|err| match err {
                DatabaseError::RangeBeyondTip(_) => ErrorCode::FutureTarget.invalid_argument(err),
                _ => database_error_to_status(&err),
            })?;
        if is_first_page && page.next.is_none() && page.items.is_empty() {
            return Ok(None);
        }
        let next = page.next.map(|cursor| (state, ids, Some(cursor)));
        Ok(Some((SyncPage::new(page.items)?, next)))
    })
}
