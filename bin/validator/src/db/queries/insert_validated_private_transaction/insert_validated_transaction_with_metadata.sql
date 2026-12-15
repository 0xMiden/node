-- Inserts a validated transaction with block-validation metadata. On conflict, replaces both the
-- encrypted record and metadata when the incoming transaction populates legacy NULL metadata,
-- switches reference block, or extends expiration without regressing an existing renewal.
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
    validator_id = excluded.validator_id,
    chain_id = excluded.chain_id,
    key_epoch = excluded.key_epoch,
    setup_context_id = excluded.setup_context_id,
    format_version = excluded.format_version,
    cipher_nonce = excluded.cipher_nonce,
    encrypted_record = excluded.encrypted_record,
    encrypted_record_key = excluded.encrypted_record_key,
    account_id = excluded.account_id,
    ref_block_num = excluded.ref_block_num,
    ref_block_commitment = excluded.ref_block_commitment,
    expiration_block_num = excluded.expiration_block_num
WHERE
    validated_transactions.expiration_block_num IS NULL
    OR validated_transactions.ref_block_num != excluded.ref_block_num
    OR validated_transactions.ref_block_commitment != excluded.ref_block_commitment
    OR excluded.expiration_block_num > validated_transactions.expiration_block_num;
