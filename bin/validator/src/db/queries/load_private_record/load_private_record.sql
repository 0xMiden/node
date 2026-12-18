-- Returns the encrypted private record of the given transaction.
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
WHERE id = ?1 AND record_hash = ?2;
