CREATE TABLE validated_transactions (
    -- Rowid-backed local insertion order used by the private administration API.
    insertion_sequence    INTEGER PRIMARY KEY AUTOINCREMENT,
    -- Independent replays of a transaction can produce different encrypted records.
    id                    BLOB NOT NULL,
    record_hash           BLOB NOT NULL CHECK (length(record_hash) = 32),
    -- Signing public key of the private processor that produced this record.
    validator_id          BLOB NOT NULL,
    -- Genesis commitment of the network that produced the transaction.
    chain_id              BLOB NOT NULL,
    -- Operator-chosen epoch of the Golden storage key.
    key_epoch             BLOB NOT NULL,
    -- Identifier of the Golden DKG setup needed to combine shares.
    setup_context_id      BLOB NOT NULL,
    -- Version 1 stores protobuf transaction effects encrypted with XChaCha20-Poly1305.
    -- The validator rejects unsupported versions when it reads a record.
    format_version        BIGINT NOT NULL,
    -- XChaCha20-Poly1305 nonce.
    cipher_nonce          BLOB NOT NULL,
    -- Authenticated encryption of the validated transaction effects.
    encrypted_record      BLOB NOT NULL,
    -- Golden EHTDH1 encryption of the key for encrypted_record.
    encrypted_record_key  BLOB NOT NULL,
    UNIQUE (id, record_hash),
    CHECK (length(id) = 32),
    CHECK (length(validator_id) = 33),
    CHECK (length(chain_id) = 32),
    CHECK (length(key_epoch) = 32),
    CHECK (length(setup_context_id) = 32),
    CHECK (format_version BETWEEN 1 AND 0xFFFFFFFF),
    CHECK (length(cipher_nonce) = 24),
    CHECK (length(encrypted_record) >= 16),
    CHECK (length(encrypted_record_key) > 0)
);

CREATE INDEX idx_validated_transactions_key_epoch
ON validated_transactions(key_epoch);

CREATE INDEX idx_validated_transactions_setup_context_id
ON validated_transactions(setup_context_id);

-- Track which ciphertexts passed admission for each reference block and expiration.
CREATE TABLE validated_transaction_metadata (
    transaction_id       BLOB   NOT NULL,
    ref_block_num        BIGINT NOT NULL CHECK (ref_block_num BETWEEN 0 AND 0xFFFFFFFF),
    ref_block_commitment BLOB   NOT NULL CHECK (length(ref_block_commitment) = 32),
    account_id           BLOB   NOT NULL CHECK (length(account_id) = 15),
    expiration_block_num BIGINT NOT NULL CHECK (expiration_block_num BETWEEN 0 AND 0xFFFFFFFF),
    -- Each renewal can carry fresh ciphertext. Keep its digest for exact retries.
    record_hash          BLOB   NOT NULL CHECK (length(record_hash) = 32),
    PRIMARY KEY (transaction_id, ref_block_num, ref_block_commitment, expiration_block_num, record_hash),
    FOREIGN KEY (transaction_id, record_hash) REFERENCES validated_transactions(id, record_hash) ON DELETE CASCADE
) WITHOUT ROWID;

CREATE TABLE blocks (
    block_num      BIGINT PRIMARY KEY,
    block_header   BLOB NOT NULL,
    block_data     BLOB NOT NULL,
    proving_inputs BLOB
) WITHOUT ROWID;

CREATE INDEX idx_blocks_proving_inputs
ON blocks(block_num) WHERE proving_inputs IS NOT NULL;

-- Recovered blocks can include transactions this validator has yet to validate locally.
CREATE TABLE block_transactions (
    block_num      BIGINT NOT NULL REFERENCES blocks(block_num) ON DELETE CASCADE,
    block_tx_index BIGINT NOT NULL,
    transaction_id BLOB NOT NULL UNIQUE,
    PRIMARY KEY (block_num, block_tx_index)
) WITHOUT ROWID;

CREATE TABLE block_notes (
    block_num BIGINT NOT NULL REFERENCES blocks(block_num) ON DELETE CASCADE,
    note_id   BLOB   NOT NULL CHECK (length(note_id) = 32),
    PRIMARY KEY (note_id, block_num)
) WITHOUT ROWID;

CREATE INDEX idx_block_notes_block_num ON block_notes(block_num);

CREATE TABLE protocol_configs (
    commitment      BLOB NOT NULL CHECK (length(commitment) = 32),
    block_number    BIGINT NOT NULL CHECK (block_number BETWEEN 0 AND 0xFFFFFFFF),
    protocol_config BLOB NOT NULL,
    PRIMARY KEY (commitment, block_number)
) WITHOUT ROWID;

CREATE UNIQUE INDEX protocol_configs_block_number ON protocol_configs (block_number);

CREATE TABLE pending_validator_quorum (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    quorum    INTEGER NOT NULL CHECK (quorum BETWEEN 1 AND 65535)
) STRICT;

-- Signing the same height again counts once, even if catch-up replaced the signed block.
CREATE TABLE signing_progress (
    singleton                  INTEGER PRIMARY KEY CHECK (singleton = 1),
    last_signed_height         INTEGER NOT NULL,
    signed_non_genesis_heights INTEGER NOT NULL CHECK (signed_non_genesis_heights >= 0)
);

INSERT INTO signing_progress (singleton, last_signed_height, signed_non_genesis_heights)
VALUES (1, 0, 0);
