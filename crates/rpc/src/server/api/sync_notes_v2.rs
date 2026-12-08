use std::sync::Arc;

use futures::{TryStream, stream};
use miden_node_proto::domain::block::SyncRange;
use miden_node_proto::{DecodeMessage, Verify, generated as proto};
use miden_node_store::{NoteSyncCursor, NoteSyncError, State};
use miden_node_tracing::{instrument, miden_span_record};
use miden_node_utils::limiter::QueryParamNoteTagLimit;
use proto::miden::node::v2::sync_notes_response::Item;
use proto::miden::node::v2::{NoteBlockStart, SyncNotesResponse};
use tonic::Status;

use super::error_codes::{SyncNotesV2ErrorCode as ErrorCode, internal_error};
use super::stream_settings::{DB_PAGE_SIZE, SEND_TIMEOUT, STREAM_BUFFER_SIZE};
use super::sync_notes::note_sync_record_to_proto;
use super::sync_stream::{self, SyncPage, SyncResponseStream};
use super::{RpcService, check, database_error_to_status};

#[tonic::async_trait]
impl proto::server::miden_node_v2_node_service::SyncNotes for RpcService {
    type Input = (SyncRange, Vec<u32>);
    type Item = SyncNotesResponse;
    type ItemStream = SyncResponseStream<Self::Item>;

    fn decode(request: proto::miden::node::v2::SyncNotesRequest) -> tonic::Result<Self::Input> {
        check::<QueryParamNoteTagLimit>(request.note_tags.len())?;
        let request = request
            .decode_fields()
            .map_err(|err| ErrorCode::DeserializationFailed.invalid_argument(err))?;
        let range = request
            .range
            .verify()
            .map_err(|err| ErrorCode::InvalidRange.invalid_argument(err))?;
        let mut tags = request.note_tags.into_inner();
        tags.sort_unstable();
        tags.dedup();
        Ok((range, tags))
    }

    fn encode(item: Self::Item) -> tonic::Result<SyncNotesResponse> {
        Ok(item)
    }

    #[instrument(name = "sync_notes_v2", err)]
    async fn handle(
        &self,
        (range, tags): Self::Input,
        _metadata: &tonic::metadata::MetadataMap,
        _extensions: &tonic::codegen::http::Extensions,
    ) -> tonic::Result<Self::ItemStream> {
        miden_span_record!(
            block_range.from = range.from_exclusive,
            block_range.to = range.target,
            note.tag.count = tags.len(),
            note.tags = super::trace_sample(&tags),
        );

        sync_stream::start(
            note_pages(Arc::clone(&self.state), range, tags),
            STREAM_BUFFER_SIZE,
            SEND_TIMEOUT,
        )
        .await
    }
}

/// Streams bounded pages of notes, opening a new read view for each continuation.
fn note_pages(
    state: Arc<State>,
    block_range: SyncRange,
    tags: Vec<u32>,
) -> impl TryStream<Ok = SyncPage<SyncNotesResponse>, Error = tonic::Status> {
    stream::try_unfold(Some((state, tags, None::<NoteSyncCursor>, None)), move |scan| async move {
        let Some((state, tags, cursor, mut last_block)) = scan else {
            return Ok(None);
        };
        let is_first_page = cursor.is_none();
        let range = block_range.database_range();
        let target = block_range.target;
        let query_tags = if range.is_some() { tags.clone() } else { vec![] };
        let (frames, next_cursor, last_block) = state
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
                    frames.push(SyncNotesResponse {
                        item: Some(Item::Note(note_sync_record_to_proto(note).into())),
                    });
                }
                Ok::<_, NoteSyncError>((frames, page.next, last_block))
            })
            .await
            .map_err(note_stream_error_to_status)?;
        if is_first_page && next_cursor.is_none() && frames.is_empty() {
            return Ok(None);
        }
        let next = next_cursor.map(|cursor| (state, tags, Some(cursor), last_block));
        Ok(Some((SyncPage::new(frames)?, next)))
    })
}

/// Maps a note page failure to the status the client receives.
///
/// Notes are never pruned, so a missing block header or MMR opening for a block at or below the
/// target is a fault in the node and not something the client can correct.
fn note_stream_error_to_status(err: NoteSyncError) -> Status {
    let message = err.to_string();
    match err {
        NoteSyncError::RangeBeyondTip(_)
        | NoteSyncError::DatabaseError(miden_node_store::DatabaseError::RangeBeyondTip(_)) => {
            ErrorCode::FutureTarget.invalid_argument(message)
        },
        NoteSyncError::TargetOverflow => ErrorCode::InvalidRange.invalid_argument(message),
        NoteSyncError::DatabaseError(err) => database_error_to_status(&err),
        _ => internal_error(message),
    }
}

#[cfg(test)]
mod tests {
    use miden_node_store::{DatabaseError, NoteSyncError};
    use miden_protocol::crypto::merkle::mmr::MmrError;

    use super::note_stream_error_to_status;

    /// A block header missing from the store is a node fault, so the client must not be told to
    /// change its request.
    #[test]
    fn missing_block_header_is_an_internal_error() {
        let status = note_stream_error_to_status(NoteSyncError::DatabaseError(
            DatabaseError::DataCorrupted("block header 1 is missing for a stored note".into()),
        ));

        assert_eq!(status.code(), tonic::Code::Internal);
        assert_eq!(status.details(), &[0]);
    }

    #[test]
    fn mmr_opening_failure_is_an_internal_error() {
        let status =
            note_stream_error_to_status(NoteSyncError::MmrError(MmrError::PositionNotFound(1)));

        assert_eq!(status.code(), tonic::Code::Internal);
        assert_eq!(status.details(), &[0]);
    }
}
