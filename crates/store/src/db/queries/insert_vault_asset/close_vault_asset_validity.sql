-- Closes the previous version of a vault asset and returns whether it held an asset.
--
-- Only the open-ended row (`valid_until` at the sentinel) can be the previous version, so matching
-- on it both selects that row and makes the update idempotent.
UPDATE account_vault_assets INDEXED BY idx_account_vault_assets_latest_by_account_key
SET valid_until = ?1
WHERE account_id = ?2
  AND vault_key = ?3
  AND valid_until = 9223372036854775807
RETURNING asset IS NOT NULL
