SELECT 1 FROM validated_transaction_metadata
WHERE transaction_id = ?1 AND ref_block_num = ?2 AND ref_block_commitment = ?3
  AND account_id = ?4 AND expiration_block_num = ?5 AND record_hash = ?6;
