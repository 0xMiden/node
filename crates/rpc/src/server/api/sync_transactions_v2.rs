use std::sync::Arc;

use miden_node_proto::domain::block::SyncRange;
use miden_node_proto::generated as proto;
use miden_node_store::read::Page;
use miden_node_store::{State, TransactionCursor, TransactionRecord};
use miden_node_tracing::{instrument, miden_span_record};
use miden_node_utils::limiter::QueryParamAccountIdLimit;
use miden_protocol::account::AccountId;

use super::stream_settings::{
    SEND_TIMEOUT,
    TRANSACTION_DB_PAGE_BYTES,
    TRANSACTION_STREAM_BUFFER_SIZE,
};
use super::sync_stream::{PageSource, SyncResponseStream, SyncStream};
use super::{RpcService, SyncError};

#[tonic::async_trait]
impl proto::server::miden_node_v2_node_service::SyncTransactions for RpcService {
    type Error = SyncError;
    type Input = (SyncRange, Vec<AccountId>);
    type Item = TransactionRecord;
    type ItemStream = SyncResponseStream<Self::Item>;

    fn decode(
        request: proto::miden::node::v2::SyncTransactionsRequest,
    ) -> Result<Self::Input, Self::Error> {
        super::check_limit::<QueryParamAccountIdLimit>("account_ids", request.account_ids.len())?;
        let range = super::sync_range(request.range)?;
        let mut ids = request
            .account_ids
            .into_iter()
            .map(|account| super::account_id(Some(account), "account_ids"))
            .collect::<Result<Vec<_>, _>>()?;
        ids.sort_unstable();
        ids.dedup();
        Ok((range, ids))
    }

    fn encode(
        item: Self::Item,
    ) -> Result<proto::miden::node::v2::SyncTransactionsResponse, Self::Error> {
        Ok(proto::miden::node::v2::SyncTransactionsResponse {
            transaction: Some(super::transaction_stream::encode(item)?),
        })
    }

    #[instrument(name = "sync_transactions_v2", err)]
    async fn handle(
        &self,
        (target, ids): Self::Input,
        _metadata: &tonic::metadata::MetadataMap,
        _extensions: &tonic::codegen::http::Extensions,
    ) -> Result<Self::ItemStream, Self::Error> {
        miden_span_record!(
            block_range.from = target.from_exclusive,
            block_range.to = target.target,
            account.count = ids.len(),
            account.ids = super::trace_sample(&ids),
        );

        let source = TransactionHistoryPageSource {
            state: Arc::clone(&self.state),
            block_range: target,
            accounts: ids,
        };
        SyncStream::new(source, TRANSACTION_STREAM_BUFFER_SIZE, SEND_TIMEOUT)
            .start()
            .await
    }
}

struct TransactionHistoryPageSource {
    state: Arc<State>,
    block_range: SyncRange,
    accounts: Vec<AccountId>,
}

impl PageSource for TransactionHistoryPageSource {
    type Item = TransactionRecord;
    type Cursor = TransactionCursor;

    async fn fetch_page(
        &self,
        cursor: Option<Self::Cursor>,
    ) -> Result<Page<Self::Item, Self::Cursor>, SyncError> {
        let range = self.block_range.database_range();
        let target = self.block_range.target;
        let query_accounts = if range.is_some() { self.accounts.clone() } else { vec![] };
        self.state
            .read(move |view| {
                let range = range.unwrap_or(target..=target);
                view.snapshot().check_range_within_tip(&range)?;
                view.transaction_records_page(
                    query_accounts,
                    range,
                    cursor,
                    TRANSACTION_DB_PAGE_BYTES,
                )
            })
            .await
            .map_err(Into::into)
    }
}
