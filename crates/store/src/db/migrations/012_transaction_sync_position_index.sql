-- Orders each account's transactions by block and execution position within the block. This
-- supports v2 transaction sync pages and their partial-block cursors.
CREATE INDEX idx_transactions_account_position
    ON transactions(account_id, block_num, transaction_index);
