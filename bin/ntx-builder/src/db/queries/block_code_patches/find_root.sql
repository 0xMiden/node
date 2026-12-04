SELECT block_num
FROM block_code_patches
WHERE code_tree_root = ?1
ORDER BY block_num DESC
LIMIT 1
