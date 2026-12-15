-- Loads validation metadata variants for the requested transaction ids.
SELECT
    vt.id,
    m.account_id,
    m.ref_block_num,
    m.ref_block_commitment,
    m.expiration_block_num
FROM validated_transactions vt
LEFT JOIN validated_transaction_metadata m
    ON m.transaction_id = vt.id
WHERE vt.id IN rarray(?1);
