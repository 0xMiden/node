-- Returns the chunk of transactions starting at the `(block_num, transaction_index)` cursor.
--
-- The cursor supplies the lower range bound. The caller checks the requested range before selection.
-- The index follows the page order within each account, so the `LIMIT` stops each account's scan
-- early. The planner otherwise prefers the v1 index ordered by transaction ID.
SELECT transaction_id, block_num, size_in_bytes, transaction_index
FROM transactions INDEXED BY idx_transactions_account_position
WHERE block_num <= ?1
  AND account_id IN (SELECT value FROM rarray(?2))
  AND (block_num, transaction_index) >= (?4, ?5)
ORDER BY block_num ASC, transaction_index ASC
LIMIT ?3
