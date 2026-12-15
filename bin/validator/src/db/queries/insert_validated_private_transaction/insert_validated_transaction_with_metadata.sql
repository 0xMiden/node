-- Inserts a validated transaction with block-validation metadata, updating metadata when an
-- existing transaction is re-validated with a new reference block or expiration.
INSERT INTO validated_transactions (
    id,
    validator_id,
    chain_id,
    key_epoch,
    setup_context_id,
    format_version,
    cipher_nonce,
    encrypted_record,
    encrypted_record_key,
    account_id,
    ref_block_num,
    ref_block_commitment,
    expiration_block_num
)
VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
ON CONFLICT(id) DO UPDATE SET
    account_id = excluded.account_id,
    ref_block_num = excluded.ref_block_num,
    ref_block_commitment = excluded.ref_block_commitment,
    expiration_block_num = excluded.expiration_block_num;
