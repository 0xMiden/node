use std::sync::Arc;

use miden_node_proto::domain::block::SyncRange;
use miden_node_proto::generated as proto;
use miden_node_store::read::Page;
use miden_node_store::{State, StorageMapCursor, StorageMapValue};
use miden_node_tracing::{instrument, miden_span_record};
use miden_protocol::account::AccountId;
use proto::miden::node::v2::sync_account_storage_maps_response::{Change, EntryUpdate};

use super::stream_settings::{DB_PAGE_SIZE, SEND_TIMEOUT, STREAM_BUFFER_SIZE};
use super::sync_stream::{PageSource, SyncResponseStream, SyncStream};
use super::{RpcService, SyncError};

type RequestInput = (AccountId, SyncRange);

#[tonic::async_trait]
impl proto::server::miden_node_v2_node_service::SyncAccountStorageMaps for RpcService {
    type Error = SyncError;
    type Input = RequestInput;
    type Item = StorageMapValue;
    type ItemStream = SyncResponseStream<Self::Item>;

    fn decode(
        request: proto::miden::node::v2::SyncAccountStorageMapsRequest,
    ) -> Result<Self::Input, Self::Error> {
        let account_id = super::account_id(request.account_id, "account_id")?;
        let range = super::sync_range(request.range)?;
        Ok((account_id, range))
    }

    fn encode(
        item: Self::Item,
    ) -> Result<proto::miden::node::v2::SyncAccountStorageMapsResponse, Self::Error> {
        Ok(proto::miden::node::v2::SyncAccountStorageMapsResponse {
            slot_name: item.slot_name.to_string(),
            change: Some(Change::EntryUpdate(EntryUpdate {
                key: Some(item.key.as_word().into()),
                value: Some(item.value.into()),
            })),
            last_updated_at: item.block_num.as_u32(),
        })
    }

    #[instrument(name = "sync_account_storage_maps_v2", err)]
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

        tracing::debug!("Streaming account storage-map updates");

        if !account_id.is_public() {
            return Err(SyncError::AccountNotPublic(account_id));
        }

        let source = StorageMapPageSource {
            state: Arc::clone(&self.state),
            account_id,
            block_range,
        };
        SyncStream::new(source, STREAM_BUFFER_SIZE, SEND_TIMEOUT).start().await
    }
}

/// Reads the public account's storage-map changes at the requested target.
struct StorageMapPageSource {
    state: Arc<State>,
    account_id: AccountId,
    block_range: SyncRange,
}

impl PageSource for StorageMapPageSource {
    type Item = StorageMapValue;
    type Cursor = StorageMapCursor;

    async fn fetch_page(
        &self,
        cursor: Option<Self::Cursor>,
    ) -> Result<Page<Self::Item, Self::Cursor>, SyncError> {
        let account = self.account_id;
        let range = self.block_range;
        self.state
            .read(move |view| {
                let Some(blocks) = range.database_range() else {
                    // An empty delta still requires a committed target with retained history.
                    view.snapshot().check_range_within_tip(&(range.target..=range.target))?;
                    view.check_account_history_target(range.target)?;
                    return Ok(Page { items: Vec::new(), next: None });
                };
                view.snapshot().check_range_within_tip(&blocks)?;
                view.account_storage_map_updates_page(
                    account,
                    blocks,
                    cursor.as_ref(),
                    DB_PAGE_SIZE,
                )
            })
            .await
            .map_err(Into::into)
    }
}

#[cfg(test)]
mod tests {
    use miden_node_proto::generated as proto;
    use miden_node_proto::prost::Message;
    use miden_node_store::StorageMapValue;
    use miden_protocol::account::{StorageMapKey, StorageSlotName};
    use miden_protocol::block::BlockNumber;
    use miden_protocol::{Felt, Word};
    use proto::server::miden_node_v2_node_service::SyncAccountStorageMaps;

    #[test]
    fn maximum_storage_update_fits_transport_limit() {
        let slot_name = StorageSlotName::new(format!("a::{}", "b".repeat(252))).unwrap();
        assert!(StorageSlotName::new(format!("a::{}", "b".repeat(253))).is_err());
        let word = Word::from([Felt::MAX; 4]);
        let item = super::RpcService::encode(StorageMapValue {
            block_num: BlockNumber::from(u32::MAX),
            slot_name,
            key: StorageMapKey::new(word),
            value: word,
        })
        .unwrap();
        assert!(item.encoded_len() < 4 * 1024 * 1024);
    }
}
