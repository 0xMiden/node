SELECT COUNT(*), COUNT(attempt_id), COALESCE(SUM(amount), 0), MIN(accepted_at)
FROM requests
WHERE transaction_id IS NULL;
