use std::sync::Arc;

use futures::{TryStream, stream};
use miden_node_proto::domain::block::SyncRange;
use miden_node_proto::{DecodeMessage, Verify, generated as proto};
use miden_node_store::{DatabaseError, State, TransactionCursor, TransactionRecord};
use miden_node_tracing::{instrument, miden_span_record};
use miden_node_utils::limiter::QueryParamAccountIdLimit;
use miden_protocol::account::AccountId;

use super::error_codes::SyncTransactionsV2ErrorCode as ErrorCode;
use super::stream_settings::{
    SEND_TIMEOUT,
    TRANSACTION_DB_PAGE_BYTES,
    TRANSACTION_STREAM_BUFFER_SIZE,
};
use super::sync_stream::{self, SyncPage, SyncResponseStream};
use super::{RpcService, check, database_error_to_status};

#[tonic::async_trait]
impl proto::server::miden_node_v2_node_service::SyncTransactions for RpcService {
    type Input = (SyncRange, Vec<AccountId>);
    type Item = TransactionRecord;
    type ItemStream = SyncResponseStream<Self::Item>;

    fn decode(
        request: proto::miden::node::v2::SyncTransactionsRequest,
    ) -> tonic::Result<Self::Input> {
        check::<QueryParamAccountIdLimit>(request.account_ids.len())?;
        let request = request
            .decode_fields()
            .map_err(|err| ErrorCode::DeserializationFailed.invalid_argument(err))?;
        let target = request
            .range
            .verify()
            .map_err(|err| ErrorCode::InvalidRange.invalid_argument(err))?;
        let mut ids = request
            .account_ids
            .verify()
            .map_err(|err| ErrorCode::DeserializationFailed.invalid_argument(err))?;
        ids.sort_unstable();
        ids.dedup();
        Ok((target, ids))
    }

    fn encode(item: Self::Item) -> tonic::Result<proto::miden::node::v2::SyncTransactionsResponse> {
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
    ) -> tonic::Result<Self::ItemStream> {
        miden_span_record!(
            block_range.from = target.from_exclusive,
            block_range.to = target.target,
            account.count = ids.len(),
            account.ids = super::trace_sample(&ids),
        );

        sync_stream::start(
            transaction_pages(Arc::clone(&self.state), target, ids),
            TRANSACTION_STREAM_BUFFER_SIZE,
            SEND_TIMEOUT,
        )
        .await
    }
}

/// Streams bounded pages of transaction history, opening a new read view for each continuation.
fn transaction_pages(
    state: Arc<State>,
    block_range: SyncRange,
    accounts: Vec<AccountId>,
) -> impl TryStream<Ok = SyncPage<TransactionRecord>, Error = tonic::Status> {
    stream::try_unfold(Some((state, accounts, None::<TransactionCursor>)), move |scan| async move {
        let Some((state, accounts, cursor)) = scan else {
            return Ok(None);
        };
        let is_first_page = cursor.is_none();
        let range = block_range.database_range();
        let target = block_range.target;
        let query_accounts = if range.is_some() { accounts.clone() } else { vec![] };
        let page = state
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
            .map_err(|err| match err {
                DatabaseError::RangeBeyondTip(_) => ErrorCode::FutureTarget.invalid_argument(err),
                _ => database_error_to_status(&err),
            })?;
        if is_first_page && page.next.is_none() && page.items.is_empty() {
            return Ok(None);
        }
        let next = page.next.map(|cursor| (state, accounts, Some(cursor)));
        Ok(Some((SyncPage::new(page.items)?, next)))
    })
}
