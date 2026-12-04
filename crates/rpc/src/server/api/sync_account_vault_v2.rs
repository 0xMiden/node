use std::num::NonZeroUsize;
use std::sync::Arc;

use miden_node_proto::domain::block::SyncRange;
use miden_node_proto::{DecodeMessage, Verify, generated as proto};
use miden_node_store::{AccountVaultCursor, AccountVaultValue, DatabaseError, State};
use miden_node_tracing::{instrument, miden_span_record};
use miden_protocol::Word;
use miden_protocol::account::AccountId;

use super::error_codes::SyncAccountVaultV2ErrorCode as ErrorCode;
use super::stream_settings::{DB_PAGE_SIZE, SEND_TIMEOUT, STREAM_BUFFER_SIZE};
use super::sync_stream::{Paginator, SyncPage, SyncResponseStream, SyncStream};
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

        SyncStream::start(
            VaultPaginator {
                state: Arc::clone(&self.state),
                account_id,
                block_range,
                cursor: None,
                done: false,
            },
            STREAM_BUFFER_SIZE,
            SEND_TIMEOUT,
        )
        .await
    }
}

struct VaultPaginator {
    state: Arc<State>,
    account_id: AccountId,
    block_range: SyncRange,
    cursor: Option<AccountVaultCursor>,
    done: bool,
}

#[tonic::async_trait]
impl Paginator for VaultPaginator {
    type Item = AccountVaultValue;

    async fn load_next_page(&mut self) -> tonic::Result<Option<SyncPage<Self::Item>>> {
        if self.done {
            return Ok(None);
        }
        // Even an empty delta must validate its target and retention horizon. Query one bounded
        // target row to reuse the same snapshot validation, then discard it.
        let range = self.block_range.database_range();
        let is_first_page = self.cursor.is_none();
        let account = self.account_id;
        let blocks = range.clone().unwrap_or(self.block_range.target..=self.block_range.target);
        let cursor = self.cursor.take();
        let page_size = if range.is_some() {
            DB_PAGE_SIZE
        } else {
            NonZeroUsize::MIN
        };
        let page = self
            .state
            .read(move |view| {
                let blocks = view.snapshot().scope_range(blocks)?;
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
        if range.is_none() {
            self.done = true;
            return Ok(None);
        }
        self.done = page.next_cursor.is_none();
        self.cursor = page.next_cursor;
        // A continuation cursor points to a value already found on the previous read.
        if is_first_page && self.done && page.values.is_empty() {
            return Ok(None);
        }
        SyncPage::new(page.values).map(Some)
    }
}
