-- Records an exact validated metadata variant for a transaction id, ignoring exact duplicates.
INSERT INTO validated_transaction_metadata (
    transaction_id,
    ref_block_num,
    ref_block_commitment,
    account_id,
    expiration_block_num,
    record_hash
)
VALUES (?1, ?2, ?3, ?4, ?5, ?6)
ON CONFLICT DO NOTHING;
