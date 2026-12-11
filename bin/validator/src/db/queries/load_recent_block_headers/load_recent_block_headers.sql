SELECT block_header
FROM blocks
WHERE block_num <= ?1
ORDER BY block_num DESC
LIMIT ?2;
