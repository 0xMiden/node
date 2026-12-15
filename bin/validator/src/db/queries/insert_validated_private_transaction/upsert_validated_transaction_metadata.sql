-- Upserts a validation metadata variant for an already-recorded transaction id, preserving the
-- greatest expiration height seen for the same (transaction_id, ref_block_num, ref_block_commitment).
INSERT INTO validated_transaction_metadata (
    transaction_id,
    ref_block_num,
    ref_block_commitment,
    account_id,
    expiration_block_num
)
VALUES (?1, ?2, ?3, ?4, ?5)
ON CONFLICT (transaction_id, ref_block_num, ref_block_commitment) DO UPDATE SET
    expiration_block_num = MAX(
        validated_transaction_metadata.expiration_block_num,
        excluded.expiration_block_num
    );
