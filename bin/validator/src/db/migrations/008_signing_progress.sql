-- Signing the same height again counts once, even if catch-up replaced the signed block.
CREATE TABLE signing_progress (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    last_signed_height INTEGER NOT NULL,
    signed_non_genesis_heights INTEGER NOT NULL CHECK (signed_non_genesis_heights >= 0)
);

-- Before catch-up was available every stored height, including genesis, was locally signed.
INSERT INTO signing_progress
SELECT 1, COALESCE(MAX(block_num), 0), COALESCE(MAX(block_num), 0) FROM blocks;
