use std::num::NonZeroUsize;
use std::sync::Arc;

use futures::{TryStream, stream};
use miden_node_proto::domain::block::SyncRange;
use miden_node_proto::{DecodeMessage, Verify, generated as proto};
use miden_node_store::{AccountVaultCursor, AccountVaultValue, DatabaseError, State};
use miden_node_tracing::{instrument, miden_span_record};
use miden_protocol::Word;
use miden_protocol::account::AccountId;

use super::error_codes::SyncAccountVaultV2ErrorCode as ErrorCode;
use super::stream_settings::{DB_PAGE_SIZE, SEND_TIMEOUT, STREAM_BUFFER_SIZE};
use super::sync_stream::{self, SyncPage, SyncResponseStream};
use super::{RpcService, database_error_to_status};

type RequestInput = (AccountId, SyncRange);

#[tonic::async_trait]
impl proto::server::miden_node_v2_node_service::SyncAccountVault for RpcService {
    type Input = RequestInput;
    type Item = AccountVaultValue;
    type ItemStream = SyncResponseStream<Self::Item>;

    fn decode(
        request: proto::miden::node::v2::SyncAccountVaultRequest,
    ) -> tonic::Result<Self::Input> {
        let request = request
            .decode_fields()
            .map_err(|err| ErrorCode::DeserializationFailed.invalid_argument(err))?;
        let account_id = request
            .account_id
            .verify()
            .map_err(|err| ErrorCode::DeserializationFailed.invalid_argument(err))?;
        let block_range = request
            .range
            .verify()
            .map_err(|err| ErrorCode::InvalidRange.invalid_argument(err))?;

        Ok((account_id, block_range))
    }

    fn encode(item: Self::Item) -> tonic::Result<proto::miden::node::v2::SyncAccountVaultResponse> {
        let vault_key: Word = item.vault_key.into();
        Ok(proto::miden::node::v2::SyncAccountVaultResponse {
            vault_key: Some(vault_key.into()),
            asset: item.asset.map(Into::into),
            last_updated_at: item.block_num.as_u32(),
        })
    }

    #[instrument(name = "sync_account_vault", err)]
    async fn handle(
        &self,
        (account_id, block_range): Self::Input,
        _metadata: &tonic::metadata::MetadataMap,
        _extensions: &tonic::codegen::http::Extensions,
    ) -> tonic::Result<Self::ItemStream> {
        miden_span_record!(
            account.id = account_id,
            block_range.from = block_range.from_exclusive.map(|block| block.as_u32()),
            block_range.to = block_range.target,
        );

        tracing::debug!("Streaming account vault updates");

        if !account_id.is_public() {
            return Err(ErrorCode::AccountNotPublic
                .invalid_argument(format!("account {account_id} is not public")));
        }

        sync_stream::start(
            vault_pages(Arc::clone(&self.state), account_id, block_range),
            STREAM_BUFFER_SIZE,
            SEND_TIMEOUT,
        )
        .await
    }
}

/// Streams bounded vault pages, opening a new read view for each continuation.
fn vault_pages(
    state: Arc<State>,
    account: AccountId,
    block_range: SyncRange,
) -> impl TryStream<Ok = SyncPage<AccountVaultValue>, Error = tonic::Status> {
    stream::try_unfold(Some((state, None::<AccountVaultCursor>)), move |scan| async move {
        let Some((state, cursor)) = scan else {
            return Ok(None);
        };

        // Even an empty delta must validate its target and retention horizon. Query one bounded
        // target row to reuse the same snapshot validation, then discard it.
        let range = block_range.database_range();
        let is_first_page = cursor.is_none();
        let blocks = range.clone().unwrap_or(block_range.target..=block_range.target);
        let page_size = if range.is_some() {
            DB_PAGE_SIZE
        } else {
            NonZeroUsize::MIN
        };

        let page = state
            .read(move |view| {
                view.snapshot().check_range_within_tip(&blocks)?;
                view.account_vault_updates_page(account, blocks, cursor.as_ref(), page_size)
            })
            .await
            .map_err(|err| match err {
                DatabaseError::RangeBeyondTip(_) => ErrorCode::FutureTarget.invalid_argument(err),
                DatabaseError::RangeBelowRetention(_) => {
                    ErrorCode::HistoryUnavailable.invalid_argument(err)
                },
                _ => database_error_to_status(&err),
            })?;

        // A continuation cursor points to a value already found on the previous read.
        if range.is_none() || (is_first_page && page.next.is_none() && page.items.is_empty()) {
            return Ok(None);
        }

        let next = page.next.map(|cursor| (state, Some(cursor)));
        Ok(Some((SyncPage::new(page.items)?, next)))
    })
}
