SELECT block_num
FROM validator_transitions
WHERE block_num > ?1 AND block_num <= ?2
ORDER BY block_num
LIMIT 1
