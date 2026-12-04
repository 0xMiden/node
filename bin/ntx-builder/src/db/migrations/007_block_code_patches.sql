CREATE TABLE block_code_patches (
    block_num      BIGINT NOT NULL CHECK (block_num BETWEEN 0 AND 0xFFFFFFFF),
    code_tree_root BLOB   NOT NULL CHECK (length(code_tree_root) = 32),
    patch          BLOB   NOT NULL,

    PRIMARY KEY (block_num)
) WITHOUT ROWID;

CREATE INDEX block_code_patches_by_root ON block_code_patches (code_tree_root, block_num DESC);
