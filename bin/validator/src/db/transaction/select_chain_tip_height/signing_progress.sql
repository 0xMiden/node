SELECT block_num, (SELECT signed_non_genesis_heights FROM signing_progress)
FROM blocks
ORDER BY block_num DESC
LIMIT 1;
