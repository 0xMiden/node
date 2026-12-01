UPDATE signing_progress
SET last_signed_height = ?1,
    signed_non_genesis_heights = signed_non_genesis_heights + 1
WHERE last_signed_height < ?1;
