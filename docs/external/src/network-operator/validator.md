---
title: "Validator"
sidebar_position: 5
---

# Validator

The validator provides independent verification of Miden blocks before they can be committed. On official networks, it
is operated by a separate entity from the network operator. Network operators configure their sequencer to use the
official validator endpoint rather than running their own validator for that network.

For unofficial or private networks, this separation matters less and the validator can be run as an internal service. It
should not be exposed publicly.

A validator stores the blocks it signs and can fetch missed blocks from a full node. These backups can help recover
committed block data if the sequencer or full-node replicas lose data. A block imported during catch-up can supply
signatures for recovery. At least one backup must also have retained the proving inputs for that block. While streaming
a backup, the validator continues accepting proven transactions. Block signing, catch-up, and changes to the pending
validator quorum resume after the stream closes.

The validator is also a temporary training-wheels layer while the proof and VM systems mature. It receives the private
inputs needed to independently check proposed blocks, which gives the network another place to detect bugs before a
block is committed. Those inputs arrive encrypted against the shared transaction encryption key, so the validator is the
only component that can read them, and submissions that are not encrypted are rejected.

## Storage and Snapshots

Validator storage includes signed blocks and their proving inputs for [sequencer recovery](/network-operator/recovery).
Set `--proving-input-retention-blocks` to cover the number of recent blocks you need for recovery. Older inputs are
pruned even if their blocks still need a proof.

Before relying on these backups for failover, coordinate with the sequencer operator to verify that they meet the
[recovery prerequisites](/network-operator/recovery#prerequisites). Retaining a signed block does not guarantee that its
proving inputs are available; recovery requires usable inputs for each block that still needs a proof.

For backups while the validator is running, take a consistent volume snapshot of the complete data directory, including
the database and its write-ahead log (WAL). Keep the signing and storage keys available as well; restoring the data
directory alone is not sufficient to restart the validator.

The validator saves a code registry checkpoint alongside its database to speed up restarts. Every hour it saves a new
checkpoint if the confirmed code has changed. At startup it replays changes since the checkpoint and checks the result
against the confirmed block header. If the checkpoint is missing, damaged, or from a different chain, the validator
rebuilds the registry from signed blocks starting at genesis. This can take longer and requires no proving inputs.

For storage compatibility and migration procedures, see
[Upgrades and Migrations](/network-operator/upgrades-and-migrations).

## Changing the chain's validator quorum

You can change how many validator signatures are required per block. Operators can register the change at different
times. The transition block needs enough signatures to satisfy the quorum in its parent header.

Changing the signature count leaves the storage key alone. If validators are joining or leaving,
[reshare the storage key](#reshare-the-storage-key) while the old threshold is still available.

Set `VALIDATOR_ADMIN_URL` to your running validator's [private admin URL](#administration-api), or pass `--admin-url` to
the command. Save its quorum settings to `change.json`.

```bash
export VALIDATOR_ADMIN_URL=http://127.0.0.1:50102
miden-validator validator-config status > change.json
```

Review the active quorum and any existing pending change. Set `pending` to the agreed quorum, between one and the number
of validators. This example changes the quorum from three to two.

```json
{ "active": 3, "pending": 2 }
```

Each participating operator should review the same file and register it on their validator.

```bash
miden-validator validator-config register change.json
```

A successful registration survives a restart. Your validator will continue signing blocks with the active configuration.
If registration returns a conflict, run `status` again. The active quorum may have changed, or a different change may be
pending. Once enough validators have registered the change, the sequencer operator can
[register it on the sequencer](./sequencer.md#changing-the-chains-validator-quorum).

The latest non-genesis block can be replaced, including after catch-up. While it contains the transition, `status` keeps
the previous quorum under `active` and the registered change under `pending`. Signing or importing a valid child
confirms the transition, moves its quorum to `active`, and clears any change registered against the previous quorum.
Check with the sequencer to confirm the transition block was committed. Register any subsequent change after the new
quorum appears under `active`.

### Cancel a pending change

On each validator where you registered the change, cancel it with the same file.

```bash
miden-validator validator-config cancel change.json
```

Success confirms that the validator cancelled the change in the file. If the validator has already signed the
transition, cancellation returns a conflict. The sequencer can replace that block with one retaining the previous
quorum, after which you can retry cancellation. If the validator has signed a child of the transition, `cancel` reports
that the quorum is already active.

For other conflicts, run `status` to see which change, if any, is pending.

## Storage Key Setup

The distributed key generation (DKG) ceremony creates the keys that protect stored transaction effects. Every validator
participates. Each operator receives a private bundle with its own decryption share and the public setup shared by all
participants.

Validators compare ceremony transcript commitments and abort on a mismatch, including when a participant sends
conflicting contributions to different peers (equivocation).

Completion requires every configured validator. Any participant can prevent completion by withholding messages or
sending conflicting contributions. Run the ceremony with validators you trust to cooperate; it cannot exclude a faulty
participant and continue with a smaller set.

The threshold determines how many validators must cooperate to decrypt stored data, not how many must join the ceremony.
A threshold of `t` lets any `t` validators decrypt a stored record; fewer validators cannot.

Use this procedure once to generate a new storage key. To keep access to existing records when membership changes,
[reshare the storage key](#reshare-the-storage-key) instead. Run the same validator release on all participants. Older
ceremony clients cannot exchange the proofs required by Golden 0.5.

Before starting, all operators must agree on the participating validators, threshold, and storage-key epoch. Exchange
validator public keys through a trusted channel. The ceremony uses these keys to authenticate peers and does not require
a genesis block. For initial network setup, use the same validator keys as the network's genesis configuration.

Generate a persistent Iroh endpoint identity for each validator:

```bash
miden-validator privacy dkg generate-endpoint --output-file endpoint.secret
```

Keep the endpoint secret private and share the printed public endpoint ID with the other operators. Reuse the endpoint
secret across ceremonies.

Run the following command for each validator using its own signing key. Repeat `--peer` once per other validator, with
that validator's public key followed by its endpoint ID. Do not include the local validator. This example opts into n0's
public Iroh relays and address discovery, so no peer socket addresses are needed. The public relays are intended for
development and testing; do not rely on them for guaranteed production availability.

```bash
miden-validator privacy dkg participate \
  --endpoint-secret endpoint.secret \
  --enable-public-relay \
  --peer <other-validator-public-key> <other-validator-endpoint-id> \
  --peer <another-validator-public-key> <another-validator-endpoint-id> \
  --threshold 2 \
  --epoch <32-byte-hex-epoch> \
  --signing-key.kms-id <validator-kms-key-id> \
  --output-file storage-key.bundle
```

For a local or private network with direct UDP connectivity, omit `--enable-public-relay`. Set a local listening address
with `--bind-address <IP:PORT>` and supply each peer as `--peer <PUBLIC_KEY> <ENDPOINT_ID>@<IP:PORT>`. For example,
local participants can listen on `127.0.0.1:9001` and `127.0.0.1:9002`. This mode uses no public relay or address
discovery and works without internet access. IPv6 peer addresses use brackets, such as `<ENDPOINT_ID>@[::1]:9002`.

Validators can start at different times; the ceremony waits for all participants to join. The entire ceremony must
finish within `--timeout`, which defaults to `30m`. For a single validator, omit `--peer` and use `--threshold 1`.

Once every validator confirms it has saved its bundle, the command prints the DKG output commitment to standard output.
Save this 64-digit hexadecimal value separately from the bundle. You will need it to verify a public sealing bundle at
startup. Each operator bundle belongs to one validator and must remain private.

A failed or timed-out ceremony cannot resume. Do not use any bundles from that attempt. Restart the ceremony with all
participants and new output paths, reusing the endpoint secrets.

## Reshare the storage key

Run `privacy dkg reshare` before retiring validators. It gives the incoming set fresh shares of the same joint key. The
new threshold applies to recovery of both earlier and future records. Resharing does not copy records between databases.
Before a validator leaves, retain its database or [export the records](#recover-a-record-offline) you need from it.

Coordinate the storage ceremony separately from the signing quorum change. Verify both lists of signing public keys
through a trusted channel against the accepted storage ceremony and the intended validator change. The command
authenticates the configured peers but does not read the chain or activate a quorum. Choose a fresh 32-byte epoch and
agree on the new decryption threshold.

One current operator exports the public state from the accepted bundle and distributes `previous.public` over the
trusted channel. Never send a private bundle to another operator.

```bash
miden-validator privacy dkg export-public --bundle-file storage-key.bundle --output-file previous.public
```

Include every old validator in `--old-validator`, even those who will be offline. At least the old threshold must
participate. Every member of `--new-validator` must participate, including continuing validators. Give each operator the
same rosters and a `--peer` entry for each other online participant. New operators first
[generate an endpoint identity](#storage-key-setup).

Suppose A, B and C hold a two-of-three key. B is offline and the incoming set is C, D and E. With the public keys in `A`
through `E` and direct endpoint addresses in `A_ENDPOINT` and its counterparts, C runs the following command.

```bash
miden-validator privacy dkg reshare \
  --previous-public previous.public \
  --old-validator "$A" --old-validator "$B" --old-validator "$C" \
  --new-validator "$C" --new-validator "$D" --new-validator "$E" \
  --threshold 2 --epoch "$NEW_EPOCH_HEX" \
  --endpoint-secret endpoint.secret --bind-address "$LOCAL_UDP_ADDRESS" \
  --peer "$A" "$A_ENDPOINT" --peer "$D" "$D_ENDPOINT" --peer "$E" "$E_ENDPOINT" \
  --signing-key.kms-id "$VALIDATOR_KMS_KEY_ID" \
  --old-bundle storage-key.bundle --output-file next.bundle
```

A, D and E use their own local settings and replace their own peer entry with C's. A contributes its old bundle locally
and omits `--output-file`. D and E omit `--old-bundle`. Each old participant checks the public state and its assigned
share against its local bundle.

Wait for every operator to report success. If anyone fails or times out, keep the old bundles and discard all new
outputs. Retry with fresh paths. A file alone does not prove completion.

Compare the public state fingerprints printed by all incoming validators through the trusted channel. Stop if they
differ. Keep the agreed fingerprint separately from the bundles. Compare it with the fingerprint printed by
`export-public` before the next rotation. A history commitment detects corruption but cannot authenticate a replacement
file by itself.

Each incoming validator also prints the DKG output commitment for the new epoch. If you use public sealing, save this
commitment separately and [export a new sealing bundle](#start) from `next.bundle`. Use the new commitment to verify
that bundle at startup. The public state fingerprint is for the next rotation.

At the agreed handover, start each incoming validator with its new public sealing bundle or its own
`--storage-key.file next.bundle`. Keep your private `next.bundle` for recovery even if you use public sealing.

Verify that the new set can recover a record sealed before the handover. In the example above, D and E each issue a
share for a record exported by A. D can then [decrypt it offline](#recover-a-record-offline) using both shares and D's
own `next.bundle`.

Once the transition is final and recovery is verified, securely retire all old shares, including backups and offline
copies. The command never deletes them. Anyone who retains an old threshold of shares can still recover the joint
secret.

## Start

Choose exactly one bundle for the validator. If you need the [administration API](#administration-api), pass the private
operator bundle from the ceremony with `--storage-key-path` (also called `--storage-key.file`) or set
`MIDEN_VALIDATOR_STORAGE_KEY_FILE`. For a text-only secret store, base64-encode the bundle for upload and decode it back
to the original bytes before loading it.

A validator with the administration API disabled can seal records using a public bundle. On the machine that holds the
private operator bundle, export the public setup to a new file after the ceremony succeeds.

```bash
miden-validator privacy export-sealing-key \
  --storage-key-path /secure/storage-key.bundle \
  --output sealing-key.bundle
```

The export command prints the bundle's commitment and refuses to replace an existing file. Compare the printed value
with the commitment you saved from the successful ceremony. If they differ, stop and check which operator bundle you
exported. Copy only `sealing-key.bundle` to the validator. Keep the private bundle safe for issuing decryption shares.

Unset `MIDEN_VALIDATOR_STORAGE_KEY_FILE` and `MIDEN_ADMIN_LISTEN` before starting with the public bundle. Supply the
commitment saved from the ceremony through `--sealing-key-commitment` or `MIDEN_VALIDATOR_SEALING_KEY_COMMITMENT`.
Provision this value independently of the file. Startup rejects a missing or mismatched commitment. If that happens,
verify the ceremony and epoch before retrying.

```bash
miden-validator start \
  --recovery.url https://your-full-node.example:57291 \
  --listen 0.0.0.0:50101 \
  --data-directory validator-data \
  --sealing-key-path sealing-key.bundle \
  --sealing-key-commitment <trusted-commitment-hex> \
  --signing-key.kms-id <validator-kms-key-id> \
  --encryption-key.kms-ciphertext <encryption-key-ciphertext-base64>
```

A signing key is required — the validator has no default key. Pass either a hex-encoded secret (`--signing-key.hex`) or
a KMS key ID (`--signing-key.kms-id`). For local development, `miden-validator keygen` generates a fresh key-pair;
production deployments should use KMS-backed signing.

In addition to its signing key, every validator holds the shared transaction encryption key, configured with
`--encryption-key.hex` or `MIDEN_VALIDATOR_ENCRYPTION_KEY` (`keygen` generates one alongside the signing key-pair).
Unlike the signing key, this value must be identical across every validator in the set.

Production deployments should not pass the secret in plaintext. Instead, wrap it with a symmetric AWS KMS key
(`aws kms encrypt`) and pass the resulting base64 ciphertext blob unchanged via `--encryption-key.kms-ciphertext` or
`MIDEN_VALIDATOR_ENCRYPTION_KEY_KMS_CIPHERTEXT`. The validator recovers the key material at startup with `kms:Decrypt`,
so its AWS identity needs that permission on the wrapping key. Note that, unlike KMS-backed signing, the decrypted
encryption key is held in validator memory: AWS KMS cannot perform X25519 key agreement itself, so envelope encryption
is the supported provisioning path.

Each validator must run inside its trusted execution environment. If transaction proving uses a remote prover, that
prover also receives the plaintext inputs and must run inside the same trusted boundary.

After validation, the validator stores the transaction ID, its public block-validation metadata (`account_id`, reference
block number and commitment, and expiration block number), and the threshold-encrypted record. It does not store the
client ciphertext.

Use `miden-validator start --help` for the complete current option list.

## Catch up after missing blocks

Validator startup requires `--recovery.url` or `MIDEN_VALIDATOR_RECOVERY_URL`. The endpoint can be offline at startup.
Use a trusted full node on the same network. It supplies the committed branch when more than one block has enough
signatures. The validator verifies each block against its parent and the quorum active at that height.

A signing request that reveals a missing parent starts catch-up. The validator reports `RECOVERING`, returns
`UNAVAILABLE` for signing, and continues accepting proven transactions. If the full node advances during catch-up, the
validator keeps importing blocks until it reaches the latest advertised tip. A block it missed can contain transactions
it never received. Signing a new proposal still requires all its transactions to have been validated locally.

If catch-up is interrupted, check the recovery endpoint and the validator log. Verified blocks survive restart, and a
later signing request can resume catch-up. The recovered tip stays replaceable until the validator signs or imports its
child. Bootstrap works with the endpoint offline.

## Administration API

Use the private JSON API to [register a pending quorum change](#changing-the-chains-validator-quorum), inspect stored
transactions, and request decryption shares. The listener is disabled by default. To enable it, use the private operator
bundle and add the listener address to the start command. The validator rejects `--sealing-key-path` when an admin
address is configured.

```bash
--storage-key-path /secure/storage-key.bundle --admin-address 127.0.0.1:50102
```

The listener also accepts `--admin.listen` or `MIDEN_ADMIN_LISTEN`. The API does not authenticate requests. Enforce
authentication and authorization externally, and prevent direct access to this listener. Keep it on an isolated operator
network behind an authenticated proxy or gateway. The listener serves HTTP; terminate TLS at the proxy for remote
access.

| Method   | Path                                              | Request                                               | Result                                                                                                       |
| -------- | ------------------------------------------------- | ----------------------------------------------------- | ------------------------------------------------------------------------------------------------------------ |
| `GET`    | `/admin/v1/validator-config`                      | None                                                  | The active and pending validator quorums.                                                                    |
| `PUT`    | `/admin/v1/validator-config/pending`              | JSON object with `active` and `pending` quorum values | `204` on registration, `409` if `active` differs from the confirmed quorum or a different change is pending. |
| `DELETE` | `/admin/v1/validator-config/pending`              | Same JSON object used for registration                | `204` when the matching change is cancelled, `409` on a conflict.                                            |
| `GET`    | `/admin/v1/transactions`                          | Query parameters                                      | One page of committed transactions and a `pagination` object.                                                |
| `GET`    | `/admin/v1/transactions/{transaction_id}`         | None                                                  | The stored record of one validated transaction, or `404` if this validator did not validate it.              |
| `POST`   | `/admin/v1/decryption-share`                      | `{"ciphertext":"<hex>","decryption_context":"<hex>"}` | `{"decryption_share":"<hex>"}`                                                                               |
| `POST`   | `/admin/v1/transactions/{transaction_id}/decrypt` | `{"decryption_shares":["<hex>"]}`                     | `{"plaintext":"<hex>"}`                                                                                      |

Byte values in transaction and decryption requests are hexadecimal strings without a `0x` prefix. Errors from request
handlers have the form `{"error":"<message>"}`: invalid parameter values return `400`, and internal failures return
`500`. Requests rejected before reaching a handler return a plain-text error body. These include malformed query
parameters or malformed JSON (`400`), a JSON body with the wrong shape (`422`), and a missing or unsupported JSON
content type (`415`).

### List Transactions

The listing returns the transactions that a signed block includes, in the order of the chain: by block number, then by
index within the block. A validated transaction that is not in a signed block is not listed. A transaction that a block
included before the validator database recorded block positions is also not listed. Use the single-transaction endpoint
to read those records.

| Parameter         | Default     | Description                                                                                       |
| ----------------- | ----------- | ------------------------------------------------------------------------------------------------- |
| `block_from`      | First block | First block to list, inclusive.                                                                   |
| `tx_index_from`   | `0`         | First index to list within `block_from`. Requires `block_from`.                                   |
| `block_to`        | None        | Last block to list, inclusive.                                                                    |
| `limit`           | `100`       | Maximum number of transactions in the page. At most `1000`, or `100` with `include_records=true`. |
| `include_records` | `false`     | Adds the stored record to each transaction.                                                       |

Each transaction has `transaction_id`, `block_num`, `block_tx_index`, `key_epoch`, and `setup_context_id`. With
`include_records=true`, it also has a `record` object with `final_ciphertext`, `cipher_nonce`, `encrypted_record_key`,
and `decryption_context`.

The `pagination` object has `chain_tip`, `block_num`, and `block_tx_index`. `chain_tip` is the highest block that this
validator has signed. The transactions, optional records, and chain tip in each response describe the same database
snapshot. `block_num` and `block_tx_index` are the position of the last transaction in the page. To read the next page,
repeat the request with `block_from` set to `block_num` and `tx_index_from` set to `block_tx_index + 1`. Both values are
`null` when the page is empty, which ends the sweep.

```bash
curl 'http://127.0.0.1:50102/admin/v1/transactions?block_from=1&limit=2'
```

```json
{
  "transactions": [
    {
      "transaction_id": "<hex>",
      "block_num": 1,
      "block_tx_index": 0,
      "key_epoch": "<hex>",
      "setup_context_id": "<hex>"
    },
    {
      "transaction_id": "<hex>",
      "block_num": 1,
      "block_tx_index": 1,
      "key_epoch": "<hex>",
      "setup_context_id": "<hex>"
    }
  ],
  "pagination": { "chain_tip": 12, "block_num": 1, "block_tx_index": 1 }
}
```

The block at `chain_tip` can still be replaced, and the replacement can include other transactions. To read only final
transactions, set `block_to` below `chain_tip`, or read the tip block again from index `0` after the tip advances.

### Get a Transaction

The response has `transaction_id`, `final_ciphertext`, `cipher_nonce`, `encrypted_record_key`, and `decryption_context`
for one validated transaction. The `transaction_id` in the path is 64 hexadecimal characters. This endpoint also serves
a transaction that is not in a signed block.

### Issue a Decryption Share

Read the stored record from one validator. Send its `encrypted_record_key` as `ciphertext` and its original
`decryption_context` to distinct validators in the current set. Use the same record for every request because each share
is bound to its ciphertext. Validators that missed the transaction can contribute shares.

After resharing, leave the original epoch in the context. Request fresh shares from validators using the new bundles,
even for older records. The endpoint returns `400` for a malformed context, an epoch the bundle does not recognize, or a
ciphertext that does not match the context.

### Decrypt a Stored Record

Decryption recovers the authenticated bytes stored for a validated transaction.
[Request shares](#issue-a-decryption-share) for one validator's copy of the record. If the current decryption threshold
is `t`, submit exactly `t` shares from distinct validators. Do not mix shares from different ceremonies or different
copies of the transaction.

Send the collected shares to the validator from which you retrieved the record. Its active bundle must match the share
issuers' setup and recognize the record's original epoch and setup. If the owner has left, use
[offline recovery](#recover-a-record-offline) with an exported record. Create `decrypt-request.json` with the
hexadecimal shares:

```json
{ "decryption_shares": ["<first-share-hex>", "<second-share-hex>"] }
```

The example assumes a threshold of two. Replace the transaction ID and use your authenticated admin endpoint:

```bash
curl --fail-with-body --silent --show-error \
  --header 'Content-Type: application/json' \
  --data-binary @decrypt-request.json \
  "${VALIDATOR_ADMIN_URL}/admin/v1/transactions/${TRANSACTION_ID}/decrypt" \
  --output decrypted-record.json
```

A `200` response contains `{"plaintext":"<hex>"}`. Decode the hexadecimal string to obtain a Protobuf-encoded
`TransactionEffects` message. Success verifies the shares and authenticates the decrypted bytes. The stored record
remains unchanged and the validator issues no additional share. Protect the response as private transaction data.

A `400` response means the identifier or shares are invalid, the share count differs from the current threshold, or the
active bundle does not recognize the record's original epoch and setup. Check that all participants used the same record
and bundles from the same ceremony. A `404` means the receiving validator has no such record. Check the transaction ID
and record owner. A `500` indicates a database, configuration, or stored-record failure. Consult the validator's logs
before retrying. No plaintext is returned on failure.

### Recover a Record Offline

Offline recovery lets the current validators decrypt an exported record even if its owner has left. After resharing, the
record keeps its original epoch and setup. Use the new decryption threshold even for records sealed before the handover.

For both `issue-share` and `decrypt`, use your own current private operator bundle (`next.bundle` in the
[resharing example](#reshare-the-storage-key)). Neither the public sealing bundle nor `previous.public` works with
`--storage-key.file`.

If you already have `record.bin`, use it unchanged. Otherwise, export it from the original validator's database. Set
`TRANSACTION_ID` to the 64-digit hexadecimal transaction ID and `VALIDATOR_ID` to the original validator's `0x`-prefixed
signing public key.

```bash
miden-validator privacy record export \
  --data-directory /var/lib/miden/validator \
  --transaction-id "$TRANSACTION_ID" --validator-id "$VALIDATOR_ID" \
  --output record.bin
```

Distribute the same `record.bin` to each participating operator. Each operator issues a share and sends only `share.bin`
to the operator who will decrypt the record.

```bash
miden-validator privacy record issue-share \
  --record record.bin --storage-key.file /secure/next.bundle --output share.bin
```

As the receiving operator, save each incoming `share.bin` under a distinct name before receiving the next file. For a
threshold of `t`, pass exactly `t` share files from distinct validators to `decrypt`. This example uses `share-1.bin`
and `share-2.bin` for a threshold of two.

```bash
miden-validator privacy record decrypt \
  --record record.bin --share share-1.bin --share share-2.bin \
  --storage-key.file /secure/next.bundle --output plaintext.bin
```

Share files contain raw canonical share bytes. The HTTP API returns those bytes as hexadecimal strings. A successful
decrypt command writes the authenticated, Protobuf-encoded `TransactionEffects` message to `plaintext.bin`. Only the
file owner can read or write it. The command keeps plaintext off the terminal. Keep storage-key bundles and recovered
plaintext in access-controlled locations.

Successful recovery replaces the output file with the complete plaintext. Any failure, including malformed files,
mismatched keys, invalid shares, authentication failures, and filesystem errors, leaves an existing output file
untouched and creates none if it did not exist.
