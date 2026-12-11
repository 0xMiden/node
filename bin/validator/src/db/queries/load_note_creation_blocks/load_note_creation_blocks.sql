SELECT note_id, MIN(block_num)
FROM block_notes
WHERE note_id IN rarray(?1)
  AND block_num <= ?2
GROUP BY note_id;
