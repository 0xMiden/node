-- Heights of committed headers that change the validator configuration for the following block.
CREATE TABLE validator_transitions (
    block_num INTEGER PRIMARY KEY REFERENCES block_headers(block_num)
);
