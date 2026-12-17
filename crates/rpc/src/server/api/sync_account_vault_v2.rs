use std::sync::Arc;

use miden_node_proto::domain::block::SyncRange;
use miden_node_proto::generated as proto;
use miden_node_store::read::Page;
use miden_node_store::{AccountVaultCursor, AccountVaultValue, State};
use miden_node_tracing::{instrument, miden_span_record};
use miden_protocol::Word;
use miden_protocol::account::AccountId;

use super::stream_settings::{DB_PAGE_SIZE, SEND_TIMEOUT, STREAM_BUFFER_SIZE};
use super::sync_stream::{PageSource, SyncResponseStream, SyncStream};
use super::{RpcService, SyncError};

type RequestInput = (AccountId, SyncRange);

#[tonic::async_trait]
impl proto::server::miden_node_v2_node_service::SyncAccountVault for RpcService {
    type Error = SyncError;
    type Input = RequestInput;
    type Item = AccountVaultValue;
    type ItemStream = SyncResponseStream<Self::Item>;

    fn decode(
        request: proto::miden::node::v2::SyncAccountVaultRequest,
    ) -> Result<Self::Input, Self::Error> {
        let account_id = super::account_id(request.account_id, "account_id")?;
        let range = super::sync_range(request.range)?;
        Ok((account_id, range))
    }

    fn encode(
        item: Self::Item,
    ) -> Result<proto::miden::node::v2::SyncAccountVaultResponse, Self::Error> {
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
    ) -> Result<Self::ItemStream, Self::Error> {
        miden_span_record!(
            account.id = account_id,
            block_range.from = block_range.from_exclusive.map(|block| block.as_u32()),
            block_range.to = block_range.target,
        );

        tracing::debug!("Streaming account vault updates");

        if !account_id.is_public() {
            return Err(SyncError::AccountNotPublic(account_id));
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
    ) -> Result<Page<Self::Item, Self::Cursor>, SyncError> {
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
            .map_err(Into::into)
    }
}
