-- Updates a validated transaction's encrypted record and block-validation metadata in place.
UPDATE validated_transactions
SET
    validator_id = ?2,
    chain_id = ?3,
    key_epoch = ?4,
    setup_context_id = ?5,
    format_version = ?6,
    cipher_nonce = ?7,
    encrypted_record = ?8,
    encrypted_record_key = ?9,
    account_id = ?10,
    ref_block_num = ?11,
    ref_block_commitment = ?12,
    expiration_block_num = ?13
WHERE id = ?1;
