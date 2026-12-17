use miden_protobuf::{ConversionError, Verify};
use miden_protocol::Word;
use miden_protocol::note::NoteScript;

use crate::generated as proto;

impl Verify for proto::miden::node::v1::DecodedGetNoteScriptByRootResponse {
    type Verified = Option<NoteScript>;
    type Error = ConversionError;

    fn verify(self) -> Result<Self::Verified, Self::Error> {
        self.script.verify()
    }
}

impl Verify for proto::miden::node::v2::DecodedGetNoteScriptByRootResponse {
    type Verified = Option<NoteScript>;
    type Error = ConversionError;

    fn verify(self) -> Result<Self::Verified, Self::Error> {
        self.script.verify()
    }
}

impl proto::miden::node::v2::NoteSyncRecord {
    /// Adds the details commitment needed to authenticate the compact metadata against the note ID.
    pub fn from_v1(
        record: proto::miden::node::v1::NoteSyncRecord,
        details_commitment: Word,
    ) -> Self {
        use proto::miden::node::{v1, v2};

        Self {
            inclusion_proof: record.inclusion_proof,
            details_commitment: Some(details_commitment.into()),
            metadata: record.metadata.map(|meta| v2::NoteSyncMetadata {
                sender: meta.sender,
                version: meta.version,
                note_type: meta.note_type,
                tag: meta.tag,
                attachments: meta
                    .attachments
                    .into_iter()
                    .map(|entry| v2::NoteSyncAttachment {
                        scheme: entry.scheme,
                        payload: entry.payload.map(|payload| match payload {
                            v1::note_sync_attachment::Payload::Value(word) => {
                                v2::note_sync_attachment::Payload::Value(word)
                            },
                            v1::note_sync_attachment::Payload::Commitment(word) => {
                                v2::note_sync_attachment::Payload::Commitment(word)
                            },
                        }),
                    })
                    .collect(),
            }),
        }
    }
}
