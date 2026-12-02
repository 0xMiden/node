SELECT transaction_id, committed_in_block, confirmed_at
FROM requests
WHERE transaction_id IS NOT NULL
ORDER BY sequence DESC
LIMIT 1;
