SELECT DISTINCT
    transaction_id,
    account_id,
    ref_block_num,
    ref_block_commitment,
    expiration_block_num
FROM validated_transaction_metadata
WHERE transaction_id IN rarray(?1);
