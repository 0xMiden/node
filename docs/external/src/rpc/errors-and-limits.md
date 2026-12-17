---
title: "Errors and Limits"
sidebar_position: 3
---

# Errors and Limits

The Miden RPC API uses standard gRPC status codes. For a failed call, use the code for the broad failure class and the
message for developer diagnostics. V2 also supplies a stable reason and recovery context.

## V2 error details

Public v2 application errors include a serialized `google.rpc.Status` in the binary gRPC status details
(`grpc-status-details-bin`). Decode that protobuf from your client's status details. Its code and message match the gRPC
status. Unpack the `google.rpc.ErrorInfo` in `details` and branch on `(domain, reason)`. The domain is
`miden.node.v2.NodeService`. Use the metadata map for request-specific values. Numeric values in the map are decimal
strings. A `google.rpc.BadRequest` detail can identify an invalid field.

The v2 schema defines an `ErrorReason` enum for generated clients. Match the reason using the enum value's protobuf
name.

Use the gRPC code and message when your transport or client library supplies a plain status, or when you receive an
unrecognized domain or reason. Infrastructure errors, including connection failures and deadlines, can arrive without an
`ErrorInfo`. Clients can display the message for diagnosis and should use structured values for program logic.

### Request and account errors

| gRPC status           | Reason                       | Metadata keys                          | Recovery                                                                           |
| --------------------- | ---------------------------- | -------------------------------------- | ---------------------------------------------------------------------------------- |
| `INVALID_ARGUMENT`    | `INVALID_REQUEST`            | `field`                                | Correct the missing or invalid field and resubmit.                                 |
| `INVALID_ARGUMENT`    | `MISSING_TARGET`             |                                        | Specify the required target block height.                                          |
| `INVALID_ARGUMENT`    | `INVALID_RANGE`              | `fromBlock`, `targetBlock`             | Supply bounds in ascending order.                                                  |
| `INVALID_ARGUMENT`    | `INVALID_PREFIX_LENGTH`      | `prefixLength`, `expectedPrefixLength` | Use 16-bit nullifier prefixes.                                                     |
| `OUT_OF_RANGE`        | `REQUEST_LIMIT_EXCEEDED`     | `field`, `limit`, `actualCount`        | Split the request into smaller batches.                                            |
| `OUT_OF_RANGE`        | `RESPONSE_LIMIT_EXCEEDED`    |                                        | Narrow the request.                                                                |
| `OUT_OF_RANGE`        | `FUTURE_TARGET`              | `targetBlock`, `chainTip`              | Wait for the selected tip to reach the target, or use a node that can serve it.    |
| `OUT_OF_RANGE`        | `HISTORY_UNAVAILABLE`        | `targetBlock`, `oldestRetainedBlock`   | Authenticate a newer target and retry.                                             |
| `FAILED_PRECONDITION` | `ACCOUNT_NOT_PUBLIC`         | `accountId`                            | Use a public account with this method.                                             |
| `NOT_FOUND`           | `ACCOUNT_NOT_FOUND`          | `accountId`, `targetBlock`             | Check the account and target. The target can be empty if unavailable.              |
| `NOT_FOUND`           | `ACCOUNTS_NOT_FOUND`         |                                        | Check the requested accounts.                                                      |
| `NOT_FOUND`           | `STORAGE_SLOT_NOT_FOUND`     | `accountId`, `slotName`, `targetBlock` | Check the storage layout at the target.                                            |
| `INVALID_ARGUMENT`    | `STORAGE_SLOT_NOT_MAP`       | `accountId`, `slotName`, `targetBlock` | Request a slot that contains a storage map.                                        |
| `RESOURCE_EXHAUSTED`  | `ACCOUNT_TOO_LARGE`          | `entryCount`, `limit`                  | Use the streaming account synchronization endpoints.                               |
| `NOT_FOUND`           | `CODE_TREE_ROOT_UNAVAILABLE` | `codeTreeRoot`                         | Use a newer authenticated root or a node that retains this root.                   |
| `NOT_FOUND`           | `NETWORK_NOTE_NOT_FOUND`     |                                        | The network transaction builder no longer tracks the note or has never tracked it. |

### Submission and admission errors

| gRPC status           | Reason                                                            | Metadata keys                        | Recovery                                                                                    |
| --------------------- | ----------------------------------------------------------------- | ------------------------------------ | ------------------------------------------------------------------------------------------- |
| `INVALID_ARGUMENT`    | `GENESIS_REQUIRED`                                                |                                      | Include the network's genesis commitment in the `Accept` header.                            |
| `FAILED_PRECONDITION` | `GENESIS_MISMATCH`                                                |                                      | Use the genesis commitment of the network served by the node.                               |
| `INVALID_ARGUMENT`    | `INVALID_ACCEPT_HEADER`, `UNSUPPORTED_ACCEPT_MEDIA_TYPE`          |                                      | Use a valid `Accept` header with a supported Miden media type.                              |
| `PERMISSION_DENIED`   | `SUBMISSION_NOT_AUTHORIZED`                                       |                                      | Check that the account is authorized to submit.                                             |
| `NOT_FOUND`           | `REFERENCE_BLOCK_NOT_FOUND`                                       | `referenceBlock`                     | Use a reference block available on the node.                                                |
| `INVALID_ARGUMENT`    | `REFERENCE_COMMITMENT_MISMATCH`                                   | `referenceBlock`                     | Use the reference block commitment for this chain.                                          |
| `FAILED_PRECONDITION` | `TRANSACTION_ENCRYPTION_KEY_UNAVAILABLE`                          |                                      | Fetch the current key with `GetTransactionEncryptionKey` and seal the inputs again.         |
| `FAILED_PRECONDITION` | `TRANSACTION_EXPIRED`                                             | `expirationBlock`, `expirationLimit` | Build a new submission with a later expiration.                                             |
| `ABORTED`             | `TRANSACTION_STATE_CONFLICT`, `TRANSACTION_AUTHENTICATION_FAILED` |                                      | Refresh state before building a new submission.                                             |
| `ABORTED`             | `TRANSACTION_ALREADY_PENDING`                                     |                                      | Check for inclusion before retrying.                                                        |
| `ABORTED`             | `ACCOUNT_COMMITMENT_MISMATCH`                                     | `accountId`, `currentCommitment`     | Compare the current commitment against the account states expected from recent submissions. |
| `RESOURCE_EXHAUSTED`  | `MEMPOOL_CAPACITY_EXCEEDED`                                       |                                      | Retry after a delay.                                                                        |
| `INVALID_ARGUMENT`    | `MISSING_FEE`, `INVALID_FEE_ASSET`, `INFLIGHT_FEE_NOTE`           |                                      | Correct the fee note or its asset. Use committed fee notes.                                 |
| `INVALID_ARGUMENT`    | `INVALID_SEALED_INPUTS`                                           | `inputIndex` for invalid key IDs     | Send nonempty ciphertext and copy the key ID from the encryption key.                       |
| `INVALID_ARGUMENT`    | `INVALID_PROOF`                                                   |                                      | Provide a valid proof for the submission.                                                   |

Key IDs must contain 1 to 64 bytes. The node checks every key ID before checking for empty ciphertext. If any ID is
invalid, `INVALID_SEALED_INPUTS` includes the zero-based `inputIndex` of the first invalid ID (`0` for a single
transaction). The node omits `inputIndex` when a single transaction has no sealed inputs or when all IDs are valid and a
ciphertext is empty.

For `ACCOUNT_COMMITMENT_MISMATCH`, both metadata values are hexadecimal. The commitment can include pending
transactions. After a submission timeout, compare it with the commitments you expected after your recent transactions.

A pass-through transaction leaves the commitment unchanged. If its ID is already pending, the sequencer can return
`TRANSACTION_ALREADY_PENDING`. For a batch, this means at least one submitted transaction is pending. The batch itself
was rejected. Pending transactions can still be evicted.

A retry reaches the account commitment check only after the node authenticates the transaction against committed state.
If a nullifier is already spent, both single and batch submissions can return `TRANSACTION_STATE_CONFLICT` without a
commitment. Another transaction could have spent the same note. Use `GetTransactionsById` to confirm which transactions
were included.

Validators can return the same rejection code for invalid sealed inputs and other validation failures. The public API
can report an opaque rejection as `UPSTREAM_REQUEST_REJECTED` without forwarding validator diagnostics. Use the
associated gRPC code to handle the failure.

### Streaming and backend errors

| gRPC status                        | Reason                             | Metadata keys                             | Recovery                                                    |
| ---------------------------------- | ---------------------------------- | ----------------------------------------- | ----------------------------------------------------------- |
| `OUT_OF_RANGE`                     | `SUBSCRIPTION_START_TOO_FAR_AHEAD` | `startBlock`, `chainTip`, `maxStartBlock` | Start within the node's subscription lookahead.             |
| `RESOURCE_EXHAUSTED`               | `SUBSCRIBER_TOO_SLOW`              |                                           | Reconnect from the first missing block.                     |
| `DEADLINE_EXCEEDED`                | `STREAM_SEND_TIMEOUT`              |                                           | Resume synchronization when the client can consume updates. |
| `UNAVAILABLE`                      | `SERVER_SHUTTING_DOWN`             |                                           | Reconnect to resume.                                        |
| `ABORTED`                          | `STREAM_ABORTED`                   |                                           | Reconnect if the client still needs updates.                |
| `UNAVAILABLE`, `DEADLINE_EXCEEDED` | `BACKEND_UNAVAILABLE`              |                                           | Retry after a delay.                                        |
| `INTERNAL`                         | `INTERNAL_ERROR`                   |                                           | Diagnose the node failure.                                  |

An error can follow valid messages. Treat the stream as incomplete. Vault and storage-map clients can preserve completed
blocks using [block-level resumption](./public-api.md#resuming-vault-and-storage-map-scans). A terminal
`HISTORY_UNAVAILABLE` requires a newer authenticated target. Retry the full request for other incomplete finite streams.

## V1 error details

Some methods encode a method-specific error enum in addition to the conventional gRPC error code. This error enum is
encoded in the gRPC status `details` field, allowing clients to branch on more detailed error conditions.

When present, the detail payload contains the method-specific error code as a single raw byte. This byte can be
interpreted as per the per-method tables below.

```text
if status.details is not empty:
    error_code = status.details[0]
    # Interpret error_code using the failed method's table.
else:
    # Fall back to the gRPC status code and message.
```

Only method-specific failures with documented additional codes set the details byte. Other errors, including request
limits, unsupported content negotiation, missing genesis data, and failed proof checks, can return gRPC statuses without
a Miden error detail code. The error message remains applicable in all cases. Do not match on the error message because
it can change.

If you are missing specific error information that could be useful, please open an issue in the
[Node Repository](https://github.com/0xMiden/node).

## Method-Specific Error Codes

The following codes apply to methods on `miden.node.v1.NodeService`. Code `0` identifies an internal failure with the
`INTERNAL` gRPC status. This code applies to all methods in the table, `GetBlockByNumber`, and `GetBlockHeaderByNumber`.

| Method                                       | Error                   | Value | gRPC status        |
| -------------------------------------------- | ----------------------- | ----- | ------------------ |
| **`GetAccount`**                             | `DeserializationFailed` | `1`   | `INVALID_ARGUMENT` |
|                                              | `AccountNotFound`       | `2`   | `INVALID_ARGUMENT` |
|                                              | `AccountNotPublic`      | `3`   | `INVALID_ARGUMENT` |
|                                              | `UnknownBlock`          | `4`   | `INVALID_ARGUMENT` |
|                                              | `BlockPruned`           | `5`   | `INVALID_ARGUMENT` |
|                                              | `StorageSlotNotFound`   | `6`   | `INVALID_ARGUMENT` |
|                                              | `StorageSlotNotMap`     | `7`   | `INVALID_ARGUMENT` |
|                                              |                         |       |                    |
| **`GetNotesById`**                           | `DeserializationFailed` | `1`   | `INVALID_ARGUMENT` |
|                                              |                         |       |                    |
| **`GetNoteScriptByRoot`**                    | `DeserializationFailed` | `1`   | `INVALID_ARGUMENT` |
|                                              |                         |       |                    |
| **`SyncNotes`**                              | `InvalidBlockRange`     | `1`   | `INVALID_ARGUMENT` |
|                                              | `FutureBlock`           | `2`   | `INVALID_ARGUMENT` |
|                                              | `DeserializationFailed` | `3`   | `INVALID_ARGUMENT` |
|                                              |                         |       |                    |
| **`SyncNullifiers`**                         | `InvalidBlockRange`     | `1`   | `INVALID_ARGUMENT` |
|                                              | `InvalidPrefixLength`   | `2`   | `INVALID_ARGUMENT` |
|                                              | `DeserializationFailed` | `3`   | `INVALID_ARGUMENT` |
|                                              | `FutureBlock`           | `4`   | `INVALID_ARGUMENT` |
|                                              |                         |       |                    |
| **`SyncAccountVault`**                       | `InvalidBlockRange`     | `1`   | `INVALID_ARGUMENT` |
|                                              | `DeserializationFailed` | `2`   | `INVALID_ARGUMENT` |
|                                              | `AccountNotPublic`      | `3`   | `INVALID_ARGUMENT` |
|                                              | `FutureBlock`           | `4`   | `INVALID_ARGUMENT` |
|                                              |                         |       |                    |
| **`SyncAccountStorageMaps`**                 | `InvalidBlockRange`     | `1`   | `INVALID_ARGUMENT` |
|                                              | `DeserializationFailed` | `2`   | `INVALID_ARGUMENT` |
|                                              | `AccountNotPublic`      | `4`   | `INVALID_ARGUMENT` |
|                                              | `FutureBlock`           | `5`   | `INVALID_ARGUMENT` |
|                                              |                         |       |                    |
| **`SyncTransactions`**                       | `InvalidBlockRange`     | `1`   | `INVALID_ARGUMENT` |
|                                              | `DeserializationFailed` | `2`   | `INVALID_ARGUMENT` |
|                                              | `FutureBlock`           | `5`   | `INVALID_ARGUMENT` |
|                                              |                         |       |                    |
| **`SyncChainMmr`**                           | `FutureBlock`           | `2`   | `INVALID_ARGUMENT` |
|                                              |                         |       |                    |
| **`SubmitProvenTx` / `SubmitProvenTxBatch`** | `Internal`              | `0`   | `INTERNAL`         |
|                                              | `Expired`               | `1`   | `INVALID_ARGUMENT` |
|                                              | `StateConflict`         | `2`   | `INVALID_ARGUMENT` |
|                                              | `CapacityExceeded`      | `3`   | `INVALID_ARGUMENT` |
|                                              | `MissingFee`            | `4`   | `INVALID_ARGUMENT` |
|                                              | `InvalidFeeAsset`       | `6`   | `INVALID_ARGUMENT` |
|                                              | `AuthenticationFailed`  | `8`   | `INVALID_ARGUMENT` |

`InvalidBlockRange` means that the start of the range exceeds its end. For `SyncAccountVault` and
`SyncAccountStorageMaps`, it also means that `block_to` is more than 50 blocks behind the chain tip, because the node
does not keep the account history for older blocks. `SyncNotes`, `SyncNullifiers`, `SyncAccountVault`,
`SyncAccountStorageMaps`, and `SyncTransactions` return `FutureBlock` when the range extends beyond the chain tip.
`SyncChainMmr` returns `FutureBlock` when the client height exceeds the requested chain tip. `SyncNullifiers` returns
`DeserializationFailed` for a prefix that exceeds 16 bits.

`GetAccount` returns `StorageSlotNotFound` when a storage map request names a slot that the account does not have at the
requested block. It returns `StorageSlotNotMap` when the named slot is a value slot.

Unused values remain reserved. Clients must accept unknown detail codes and fall back to the gRPC status code.

## V1 transaction submission errors

`SubmitProvenTx` and `SubmitProvenTxBatch` share the submission codes in the table above. These codes identify failures
during submission validation or in the sequencer's mempool.

`Expired` means the transaction or batch has expired, or will expire too soon for the sequencer to consider accepting
it.

`StateConflict` means the transaction conflicts with the chain or mempool state. It can represent spent nullifiers,
duplicate output notes, missing unauthenticated input notes, or an account initial commitment mismatch. Use the status
message for diagnostics.

`CapacityExceeded` means the mempool capacity has been exhausted and is under load.

`AuthenticationFailed` means the transaction failed authentication against the chain state. For example, an input
nullifier already exists. The status message includes the cause.

`MissingFee` means that a standalone transaction submitted through `SubmitProvenTx` does not contain an output note with
the `TX_FEE` script when the reference block's verification base fee is nonzero. A transaction can omit the fee note
when that base fee is zero. Each fee note must contain exactly one native asset, as specified by the reference block's
protocol configuration, even when fees are zero. `InvalidFeeAsset` means that a fee note does not meet this asset
requirement. The internal `SubmitAuthenticatedTx` endpoint applies the same checks. Transactions within user-submitted
batches are exempt because those batches handle their own fee collection. These checks do not establish that the fee
amount is sufficient. A fee note can contain a zero-valued native asset when the required fee is zero.

### Encrypted input errors

Rejections caused by the sealed transaction inputs happen before the mempool, so they carry no Miden detail code and
fall into the ordinary-gRPC-status bucket described above:

- `INVALID_ARGUMENT` when the sealed inputs are absent, empty, or fail to authenticate. Failing to authenticate is
  deliberately indistinguishable between a wrong key, tampered ciphertext, a blob sealed for a different transaction or
  network, and corrupt framing.
- `FAILED_PRECONDITION` when the inputs were sealed against a key the validator does not hold. This is the one case a
  client can act on: re-fetch `GetTransactionEncryptionKey` and seal again. Treat it as non-retryable without
  re-sealing, and back off rather than retrying in a tight loop, since official endpoints may rate limit requests at the
  infrastructure level.

## SyncAccount errors

Use the streaming account synchronization endpoints for accounts above the size limit. If the target history is
unavailable, authenticate a newer target and retry.

The `account_entries` limit advertised by `GetLimits` specifies the maximum storage size supported by `SyncAccount`.
Accounts whose combined count of storage slots, storage map entries, and vault assets at the target block exceeds this
limit return `ACCOUNT_TOO_LARGE` (`RESOURCE_EXHAUSTED`). See
[`SyncAccount`](./public-api.md#complete-account-synchronization) for request and response details.

## Historical account and chain reads

V2 `GetAccountInfos` accepts up to 49 distinct IDs and `GetAccountWitnesses` up to 1000. Account witnesses require at
least one ID. Headers and entry witnesses require public accounts. Use the authenticated block height for account reads.
For `GetAccountInfos` and `GetAccountWitnesses`, zero or an omitted height selects genesis. An absent public account
produces the per-ID `not_found` result from `GetAccountInfos`. An invalid or private ID in a header request fails the
whole batch.

`GetAccountVaultWitnesses` accepts up to 64 asset IDs. `GetAccountStorageWitnesses` accepts up to 64 keys in total
across the requested map slots. The `storage_maps` limit bounds the number of slots. Oversized lists return
`OUT_OF_RANGE`. Unknown slots, value slots and duplicate slot names fail the request.

V2 `SyncChainMmr` returns `INVALID_RANGE` (`INVALID_ARGUMENT`) for an explicit target below the starting height. It
returns `FUTURE_TARGET` (`OUT_OF_RANGE`) when the explicit target is above the selected finality tip or when the target
is omitted and the tip is behind the client. If the node has pruned account state at the authenticated height, select a
newer authenticated block and repeat all account reads there.

## Finite synchronization stream limits

V2 exposes limits by bare method name in `GetLimits`. `SyncNullifiers` treats prefix values above 65535 as malformed
input. For the maximum number of prefixes, see `GetLimits.endpoints["SyncNullifiers"].parameters["nullifier_prefix"]`.

Limits on account IDs, note tags, and nullifier prefixes remain 1000 per request. `GetTransactionsById` accepts at most
1000 IDs under `GetLimits.endpoints["GetTransactionsById"].parameters["transaction_id"]`. `GetAccountInfos` accepts at
most 49 accounts under `GetLimits.endpoints["GetAccountInfos"].parameters["account_id"]`. This keeps responses with full
storage headers and procedure roots within the 4 MiB message limit. Limits apply to the raw lists before decoding and
deduplication and return `OUT_OF_RANGE`. Streaming does not relax per-message receive limits.

## Request Limits

Use `GetLimits` to discover method-specific request limits before sending large sync requests. Methods such as
`GetAccount`, `SyncNotes`, `SyncNullifiers`, and `GetNotesById` may reject requests that exceed the configured limit.
Split larger requests into smaller batches.

The limits are returned in `json` format as follows:

```json
{
  "endpoints": {
    "GetAccount": { "parameters": { "storage_map_key": 64, "storage_maps": 255, "vault_asset": 64 } },
    "GetNotesById": { "parameters": { "note_id": 100 } },
    "SyncNotes": { "parameters": { "note_tag": 1000 } },
    "SyncNullifiers": { "parameters": { "nullifier_prefix": 1000 } },
    "SyncTransactions": { "parameters": { "account_id": 1000 } }
  }
}
```

`GetAccount` advertises separate limits for requested vault assets (`vault_asset`), total storage map keys across slots
(`storage_map_key`), and explicitly requested storage map slots (`storage_maps`). The vault limit counts asset IDs whose
inclusion or absence is proved, regardless of the total number of assets in the account. When splitting vault queries,
set the same `block_num` for each batch so all proofs refer to the same account state.

A selective vault query may return proofs for the requested assets or the complete vault within the full-vault entry
limit. Clients must verify a complete vault's root against the account header before deriving the requested witnesses,
including proofs for assets absent from the vault.

## Historical State Retention

`GetAccount` can return the state of a public account as of a specific past block. The node keeps this history only for
the most recent `50` blocks: vault assets, storage map values, and account code that can no longer affect any block
inside that window are pruned as new blocks are applied. The window is a compile-time constant of the store
(`HISTORICAL_BLOCK_RETENTION`) rather than a runtime option, and it is measured in blocks, so its wall-clock duration
depends on the network's block time.

Requesting a block that has fallen outside the window fails with `INVALID_ARGUMENT` and the `BlockPruned` detail code
(`5`). Use the detail code rather than matching on the error message. The effective boundary may also lag the chain tip
by a few blocks while in-flight reads still pin older snapshots, so treat the window as approximate rather than exact.

Flows that execute against a captured reference block, such as collecting several signatures before submitting a
transaction, must complete within this window or re-anchor to a newer block.

## Content Negotiation

The RPC server checks the `Accept` header for Miden-specific media parameters:

```text
application/vnd.miden; genesis=<genesis-commitment>
```

The `genesis` parameter is optional for read requests. Write requests, including `SubmitProvenTx` and
`SubmitProvenTxBatch`, require it so the client explicitly targets the intended network.

The RPC API is versioned by its protobuf package, currently `miden.node.v1` and `miden.node.v2`. Legacy clients may
still include a `version` parameter in the `Accept` header; the server ignores its value.
