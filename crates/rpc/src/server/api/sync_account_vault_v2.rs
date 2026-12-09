use std::sync::Arc;

use miden_node_proto::domain::block::SyncRange;
use miden_node_proto::{DecodeMessage, Verify, generated as proto};
use miden_node_store::read::Page;
use miden_node_store::{AccountVaultCursor, AccountVaultValue, DatabaseError, State};
use miden_node_tracing::{instrument, miden_span_record};
use miden_protocol::Word;
use miden_protocol::account::AccountId;

use super::error_codes::SyncAccountVaultV2ErrorCode as ErrorCode;
use super::stream_settings::{DB_PAGE_SIZE, SEND_TIMEOUT, STREAM_BUFFER_SIZE};
use super::sync_stream::{PageSource, SyncResponseStream, SyncStream};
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

        let source = VaultPageSource {
            state: Arc::clone(&self.state),
            account_id,
            block_range,
        };
        SyncStream::new(source, STREAM_BUFFER_SIZE, SEND_TIMEOUT).start().await
    }
}

/// Reads the public account's vault changes at the requested target.
struct VaultPageSource {
    state: Arc<State>,
    account_id: AccountId,
    block_range: SyncRange,
}

impl PageSource for VaultPageSource {
    type Item = AccountVaultValue;
    type Cursor = AccountVaultCursor;

    async fn fetch_page(
        &self,
        cursor: Option<Self::Cursor>,
    ) -> tonic::Result<Page<Self::Item, Self::Cursor>> {
        let account = self.account_id;
        let range = self.block_range;
        self.state
            .read(move |view| {
                let Some(blocks) = range.database_range() else {
                    // Equal bounds skip the page query. Returning an empty result for a future or
                    // pruned target would tell the client it was already in sync.
                    view.snapshot().check_range_within_tip(&(range.target..=range.target))?;
                    view.check_account_history_target(range.target)?;
                    return Ok(Page { items: Vec::new(), next: None });
                };
                view.snapshot().check_range_within_tip(&blocks)?;
                view.account_vault_updates_page(account, blocks, cursor.as_ref(), DB_PAGE_SIZE)
            })
            .await
            .map_err(|err| match err {
                DatabaseError::RangeBeyondTip(_) => ErrorCode::FutureTarget.invalid_argument(err),
                DatabaseError::RangeBelowRetention(_) => {
                    ErrorCode::HistoryUnavailable.invalid_argument(err)
                },
                _ => database_error_to_status(&err),
            })
    }
}
