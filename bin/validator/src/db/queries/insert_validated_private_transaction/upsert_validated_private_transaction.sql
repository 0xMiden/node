-- Inserts a new validated transaction record or updates an unlinked record on renewal.
-- Any transaction already linked in `block_transactions` (pending or confirmed) keeps its
-- original encrypted forensic record unchanged.
INSERT INTO validated_transactions (
    id,
    validator_id,
    chain_id,
    key_epoch,
    setup_context_id,
    format_version,
    cipher_nonce,
    encrypted_record,
    encrypted_record_key
)
VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
ON CONFLICT (id) DO UPDATE SET
    validator_id = excluded.validator_id,
    chain_id = excluded.chain_id,
    key_epoch = excluded.key_epoch,
    setup_context_id = excluded.setup_context_id,
    format_version = excluded.format_version,
    cipher_nonce = excluded.cipher_nonce,
    encrypted_record = excluded.encrypted_record,
    encrypted_record_key = excluded.encrypted_record_key
WHERE NOT EXISTS (
    SELECT 1 FROM block_transactions WHERE transaction_id = excluded.id
);
