use std::sync::Arc;

use miden_node_proto::domain::block::SyncRange;
use miden_node_proto::generated as proto;
use miden_node_store::read::Page;
use miden_node_store::{NoteSyncCursor, NoteSyncError, State};
use miden_node_tracing::{instrument, miden_span_record};
use miden_node_utils::limiter::QueryParamNoteTagLimit;
use miden_protocol::block::BlockNumber;
use proto::miden::node::v2::sync_notes_response::Item;
use proto::miden::node::v2::{NoteBlockStart, SyncNotesResponse};

use super::stream_settings::{DB_PAGE_SIZE, SEND_TIMEOUT, STREAM_BUFFER_SIZE};
use super::sync_notes::note_sync_record_to_proto;
use super::sync_stream::{PageSource, SyncResponseStream, SyncStream};
use super::{RpcService, SyncError};

#[tonic::async_trait]
impl proto::server::miden_node_v2_node_service::SyncNotes for RpcService {
    type Error = SyncError;
    type Input = (SyncRange, Vec<u32>);
    type Item = SyncNotesResponse;
    type ItemStream = SyncResponseStream<Self::Item>;

    fn decode(
        request: proto::miden::node::v2::SyncNotesRequest,
    ) -> Result<Self::Input, Self::Error> {
        super::check_limit::<QueryParamNoteTagLimit>("note_tags", request.note_tags.len())?;
        let range = super::sync_range(request.range)?;
        let mut tags = request.note_tags;
        tags.sort_unstable();
        tags.dedup();
        Ok((range, tags))
    }

    fn encode(item: Self::Item) -> Result<SyncNotesResponse, Self::Error> {
        Ok(item)
    }

    #[instrument(name = "sync_notes_v2", err)]
    async fn handle(
        &self,
        (range, tags): Self::Input,
        _metadata: &tonic::metadata::MetadataMap,
        _extensions: &tonic::codegen::http::Extensions,
    ) -> Result<Self::ItemStream, Self::Error> {
        miden_span_record!(
            block_range.from = range.from_exclusive,
            block_range.to = range.target,
            note.tag.count = tags.len(),
            note.tags = super::trace_sample(&tags),
        );

        let source = NotePageSource {
            state: Arc::clone(&self.state),
            block_range: range,
            tags,
        };
        SyncStream::new(source, STREAM_BUFFER_SIZE, SEND_TIMEOUT).start().await
    }
}

/// Resumes the store scan and suppresses repeated block frames when a page splits a block.
struct NotePageCursor {
    position: NoteSyncCursor,
    last_block: Option<BlockNumber>,
}

struct NotePageSource {
    state: Arc<State>,
    block_range: SyncRange,
    tags: Vec<u32>,
}

impl PageSource for NotePageSource {
    type Item = SyncNotesResponse;
    type Cursor = NotePageCursor;

    async fn fetch_page(
        &self,
        cursor: Option<Self::Cursor>,
    ) -> Result<Page<Self::Item, Self::Cursor>, SyncError> {
        let (cursor, mut last_block) =
            cursor.map_or((None, None), |cursor| (Some(cursor.position), cursor.last_block));
        let range = self.block_range.database_range();
        let target = self.block_range.target;
        let query_tags = if range.is_some() { self.tags.clone() } else { vec![] };
        self.state
            .read(move |view| {
                let blocks = range.unwrap_or(target..=target);
                view.snapshot().check_range_within_tip(&blocks)?;
                let checkpoint =
                    target.as_u32().checked_add(1).ok_or(NoteSyncError::TargetOverflow)?;
                let page = view.note_sync_page(query_tags, blocks, cursor, DB_PAGE_SIZE)?;
                let mut frames = Vec::new();
                for note in page.items {
                    let block = note.block_num;
                    if last_block != Some(block) {
                        let header = view.select_block_header(block)?.ok_or_else(|| {
                            miden_node_store::DatabaseError::DataCorrupted(format!(
                                "block header {block} is missing for a stored note"
                            ))
                        })?;
                        let proof = view.blockchain().open_at(block, checkpoint.into())?;
                        frames.push(SyncNotesResponse {
                            item: Some(Item::Block(NoteBlockStart {
                                block_header: Some(header.into()),
                                mmr_path: Some(proof.merkle_path().clone().into()),
                            })),
                        });
                        last_block = Some(block);
                    }
                    let details_commitment = note.details_commitment;
                    let record = note_sync_record_to_proto(note);
                    frames.push(SyncNotesResponse {
                        item: Some(Item::Note(proto::miden::node::v2::NoteSyncRecord::from_v1(
                            record,
                            details_commitment,
                        ))),
                    });
                }
                Ok::<_, NoteSyncError>(Page {
                    items: frames,
                    next: page.next.map(|position| NotePageCursor { position, last_block }),
                })
            })
            .await
            .map_err(Into::into)
    }
}

#[cfg(test)]
mod tests {
    use miden_node_proto::errors::IntoV2Status;
    use miden_node_store::{DatabaseError, NoteSyncError};
    use miden_protocol::crypto::merkle::mmr::MmrError;

    use super::SyncError;

    /// A block header missing from the store is a node fault, so the client must not be told to
    /// change its request.
    #[test]
    fn missing_block_header_is_an_internal_error() {
        let err = NoteSyncError::DatabaseError(DatabaseError::DataCorrupted(
            "block header 1 is missing for a stored note".into(),
        ));
        let status = SyncError::from(err).into_v2_status();
        assert_eq!(status.code(), tonic::Code::Internal);
        crate::tests::error_info(&status, "INTERNAL_ERROR");
    }

    #[test]
    fn mmr_opening_failure_is_an_internal_error() {
        let err = NoteSyncError::MmrError(MmrError::PositionNotFound(1));
        let status = SyncError::from(err).into_v2_status();
        assert_eq!(status.code(), tonic::Code::Internal);
        crate::tests::error_info(&status, "INTERNAL_ERROR");
    }
}
