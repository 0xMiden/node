-- Returns the encrypted private records sealed under the given storage key epoch.
SELECT
    chain_id,
    key_epoch,
    id,
    validator_id,
    setup_context_id,
    format_version,
    cipher_nonce,
    encrypted_record,
    encrypted_record_key,
    record_hash
FROM validated_transactions
WHERE key_epoch = ?1
ORDER BY id, record_hash;
