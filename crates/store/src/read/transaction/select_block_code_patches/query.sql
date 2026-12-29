SELECT block_num, code_tree_root, patch
FROM block_code_patches
WHERE block_num BETWEEN ?1 AND ?2
ORDER BY block_num
LIMIT ?3
