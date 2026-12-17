use std::sync::Arc;

use miden_node_proto::{DecodeMessage, Verify, generated as proto};
use miden_node_store::read::Page;
use miden_node_store::{State, TransactionRecord};
use miden_node_tracing::{instrument, miden_span_record};
use miden_node_utils::limiter::QueryParamTransactionIdLimit;
use miden_protocol::block::BlockNumber;
use miden_protocol::transaction::TransactionId;

use super::stream_settings::{
    SEND_TIMEOUT,
    TRANSACTION_DB_PAGE_BYTES,
    TRANSACTION_STREAM_BUFFER_SIZE,
};
use super::sync_stream::{PageSource, SyncResponseStream, SyncStream};
use super::{RpcService, SyncError};

#[tonic::async_trait]
impl proto::server::miden_node_v2_node_service::GetTransactionsById for RpcService {
    type Error = SyncError;
    type Input = (BlockNumber, Vec<TransactionId>);
    type Item = TransactionRecord;
    type ItemStream = SyncResponseStream<Self::Item>;

    fn decode(
        request: proto::miden::node::v2::GetTransactionsByIdRequest,
    ) -> Result<Self::Input, Self::Error> {
        super::check_limit::<QueryParamTransactionIdLimit>(
            "transaction_ids",
            request.transaction_ids.len(),
        )?;
        let request = request
            .decode_fields()
            .map_err(|_| SyncError::InvalidRequest("transaction_ids"))?;
        let target = request
            .target_block_num
            .map(BlockNumber::from)
            .ok_or(SyncError::MissingTarget)?;
        let mut ids = request
            .transaction_ids
            .verify()
            .map_err(|_| SyncError::InvalidRequest("transaction_ids"))?;
        ids.sort_unstable();
        ids.dedup();
        Ok((target, ids))
    }

    fn encode(
        item: Self::Item,
    ) -> Result<proto::miden::node::v2::GetTransactionsByIdResponse, Self::Error> {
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
    ) -> Result<Self::ItemStream, Self::Error> {
        miden_span_record!(
            block.number = target,
            transaction.count = ids.len(),
            transaction.ids = super::trace_sample(&ids),
        );

        let source = TransactionLookupPageSource {
            state: Arc::clone(&self.state),
            target,
            ids,
        };
        SyncStream::new(source, TRANSACTION_STREAM_BUFFER_SIZE, SEND_TIMEOUT)
            .start()
            .await
    }
}

struct TransactionLookupPageSource {
    state: Arc<State>,
    target: BlockNumber,
    ids: Vec<TransactionId>,
}

impl PageSource for TransactionLookupPageSource {
    type Item = TransactionRecord;
    type Cursor = TransactionId;

    async fn fetch_page(
        &self,
        cursor: Option<Self::Cursor>,
    ) -> Result<Page<Self::Item, Self::Cursor>, SyncError> {
        let target = self.target;
        let query_ids = self.ids.clone();
        self.state
            .read(move |view| {
                view.snapshot().check_range_within_tip(&(target..=target))?;
                view.transactions_by_id_page(query_ids, target, cursor, TRANSACTION_DB_PAGE_BYTES)
            })
            .await
            .map_err(Into::into)
    }
}
