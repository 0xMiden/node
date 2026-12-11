SELECT block_num, block_header
FROM blocks
WHERE block_num IN rarray(?1);
