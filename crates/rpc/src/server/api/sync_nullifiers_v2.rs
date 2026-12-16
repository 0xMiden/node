use std::sync::Arc;

use miden_node_proto::domain::block::SyncRange;
use miden_node_proto::generated as proto;
use miden_node_proto::generated::miden::node::v2::ErrorReason;
use miden_node_store::read::Page;
use miden_node_store::{NullifierCursor, NullifierInfo, State};
use miden_node_tracing::{instrument, miden_span_record};
use miden_node_utils::limiter::QueryParamNullifierPrefixLimit;

use super::stream_settings::{DB_PAGE_SIZE, SEND_TIMEOUT, STREAM_BUFFER_SIZE};
use super::sync_stream::{PageSource, SyncResponseStream, SyncStream};
use super::{RpcService, v2_error};

#[tonic::async_trait]
impl proto::server::miden_node_v2_node_service::SyncNullifiers for RpcService {
    type Input = (SyncRange, Vec<u16>);
    type Item = NullifierInfo;
    type ItemStream = SyncResponseStream<Self::Item>;

    fn decode(
        request: proto::miden::node::v2::SyncNullifiersRequest,
    ) -> tonic::Result<Self::Input> {
        v2_error::check::<QueryParamNullifierPrefixLimit>("prefixes", request.prefixes.len())?;
        let target = v2_error::sync_range(request.range)?;
        if request.prefix_len != 16 {
            return Err(v2_error::status(
                tonic::Code::InvalidArgument,
                ErrorReason::InvalidPrefixLength,
                "Specify 16-bit nullifier prefixes.",
                [
                    ("prefixLength", request.prefix_len.to_string()),
                    ("expectedPrefixLength", "16".into()),
                ],
                None,
            ));
        }
        let mut prefixes = request
            .prefixes
            .into_iter()
            .map(|prefix| u16::try_from(prefix).map_err(|_| v2_error::invalid_request("prefixes")))
            .collect::<tonic::Result<Vec<_>>>()?;
        prefixes.sort_unstable();
        prefixes.dedup();
        Ok((target, prefixes))
    }

    fn encode(item: Self::Item) -> tonic::Result<proto::miden::node::v2::SyncNullifiersResponse> {
        Ok(proto::miden::node::v2::SyncNullifiersResponse {
            nullifier: Some(item.nullifier.as_word().into()),
            last_updated_at: item.block_num.as_u32(),
        })
    }

    #[instrument(name = "sync_nullifiers_v2", err)]
    async fn handle(
        &self,
        (target, prefixes): Self::Input,
        _metadata: &tonic::metadata::MetadataMap,
        _extensions: &tonic::codegen::http::Extensions,
    ) -> tonic::Result<Self::ItemStream> {
        miden_span_record!(
            block_range.from = target.from_exclusive,
            block_range.to = target.target,
            nullifier.prefix.count = prefixes.len(),
            nullifier.prefixes = super::trace_sample(&prefixes) #[nonstandard],
        );

        let source = NullifierPageSource {
            state: Arc::clone(&self.state),
            block_range: target,
            prefixes,
        };
        SyncStream::new(source, STREAM_BUFFER_SIZE, SEND_TIMEOUT).start().await
    }
}

struct NullifierPageSource {
    state: Arc<State>,
    block_range: SyncRange,
    prefixes: Vec<u16>,
}

impl PageSource for NullifierPageSource {
    type Item = NullifierInfo;
    type Cursor = NullifierCursor;

    async fn fetch_page(
        &self,
        cursor: Option<Self::Cursor>,
    ) -> tonic::Result<Page<Self::Item, Self::Cursor>> {
        let range = self.block_range.database_range();
        let target = self.block_range.target;
        let query_prefixes = if range.is_some() { self.prefixes.clone() } else { vec![] };
        self.state
            .read(move |view| {
                let range = range.unwrap_or(target..=target);
                view.snapshot().check_range_within_tip(&range)?;
                view.nullifier_updates_page(query_prefixes, range, cursor, DB_PAGE_SIZE)
            })
            .await
            .map_err(|err| v2_error::database(&err))
    }
}
