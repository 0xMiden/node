-- Loads validation metadata for the requested transaction ids.
SELECT id, account_id, ref_block_num, ref_block_commitment, expiration_block_num
FROM validated_transactions
WHERE id IN rarray(?1);
