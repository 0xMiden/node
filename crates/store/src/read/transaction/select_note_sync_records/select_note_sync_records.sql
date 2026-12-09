-- Returns the requested notes committed in the transaction inclusion block.
-- Looking up note IDs avoids scanning every note committed in that block.
SELECT committed_at, batch_index, note_index, note_id, note_type, sender, tag, attachment,
       inclusion_path, details_commitment
FROM notes INDEXED BY idx_notes_note_id
WHERE committed_at = ?1 AND note_id IN (SELECT value FROM rarray(?2))
