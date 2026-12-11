---
title: "Errors and Limits"
sidebar_position: 3
---

# Errors and Limits

The Miden RPC API uses standard gRPC status codes. Individual methods may also return structured details defined by the
protobuf schema or encoded by the server implementation.

## Structured Error Details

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

## Transaction Submission Errors

`SubmitProvenTx` and `SubmitProvenTxBatch` share the submission codes in the table above. These codes identify failures
during submission validation or in the sequencer's mempool.

`Expired` means the transaction or batch has expired, or will expire too soon for the sequencer to consider accepting
it.

`StateConflict` means the transaction conflicts with the chain or mempool state. It can represent spent nullifiers,
duplicate output notes, missing unauthenticated input notes, or an account initial commitment mismatch. Use the status
message for the specific conflict, and use the detail byte when a client needs stable branching between broad submission
failure classes.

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
limit return `AccountTooLarge` (`RESOURCE_EXHAUSTED`). See
[`SyncAccount`](./public-api.md#complete-account-synchronization) for request and response details.

## Historical account and chain reads

V2 `GetAccountInfos` accepts up to 50 distinct IDs and `GetAccountWitnesses` up to 1000. Account witnesses require at
least one ID. Headers and entry witnesses require public accounts. All account reads require an explicit height, with
zero selecting genesis. Only an absent public account produces the per-ID `not_found` result from `GetAccountInfos`. A
missing height, invalid ID or private ID in a header request fails the whole batch.

`GetAccountVaultWitnesses` accepts up to 64 asset IDs. `GetAccountStorageWitnesses` accepts up to 64 keys in total
across the requested map slots. The `storage_maps` limit bounds the number of slots. Oversized lists return
`OUT_OF_RANGE`. Unknown slots, value slots and duplicate slot names fail the request.

V2 `SyncChainMmr` returns `INVALID_ARGUMENT` for a target below the starting height and `OUT_OF_RANGE` for a target
above the requested finality tip. If the node has pruned account state at the authenticated height, select a newer
authenticated block and repeat all account reads there.

Historical account reads report request and height failures as `INVALID_ARGUMENT` with the following detail codes. Code
`4` is the pruned-history case described above.

| Method                       | Codes with `INVALID_ARGUMENT`                                                                                                                                                 |
| ---------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `GetAccountInfos`            | `1` malformed input, `2` missing height, `3` future height, `4` unavailable history, `6` private ID                                                                           |
| `GetAccountWitnesses`        | `1` malformed input, `2` missing height, `3` future height, `4` unavailable history                                                                                           |
| `GetAccountVaultWitnesses`   | `1` malformed input, `2` missing height, `3` future height, `4` unavailable history, `6` private ID, `7` account not found                                                    |
| `GetAccountStorageWitnesses` | `1` malformed input or repeated slot, `2` missing height, `3` future height, `4` unavailable history, `6` private ID, `7` account not found, `8` unknown slot, `9` value slot |

## Finite synchronization stream errors

The following methods belong to `miden.node.v2.NodeService`. On v2, look up each method by its bare name in `GetLimits`.
Each API version advertises its own methods. `SyncNullifiers` treats prefix values above 65535 as malformed input. For
the maximum number of prefixes per request, see `GetLimits.endpoints["SyncNullifiers"].parameters["nullifier_prefix"]`.

| Method                                       | Codes with `INVALID_ARGUMENT`                                                                                |
| -------------------------------------------- | ------------------------------------------------------------------------------------------------------------ |
| `SyncNullifiers`                             | `1` malformed input or missing range, `2` invalid bounds, `3` future target, `6` prefix length other than 16 |
| `SyncAccountVault`, `SyncAccountStorageMaps` | `1` malformed input, `2` invalid range, `3` future target, `4` unavailable history, `6` non-public account   |
| `SyncNotes`, `SyncTransactions`              | `1` malformed input, `2` invalid range, `3` future target                                                    |
| `GetTransactionsById`                        | `1` malformed input, `2` missing target, `3` future target                                                   |

Limits on account IDs, note tags, and nullifier prefixes remain 1000 per request. `GetTransactionsById` accepts at most
1000 IDs under `GetLimits.endpoints["GetTransactionsById"].parameters["transaction_id"]`. `GetAccountInfos` accepts at
most 50 accounts under `GetLimits.endpoints["GetAccountInfos"].parameters["account_id"]`, so that a response of full
storage headers fits in one message. Limits apply to the raw lists before decoding and deduplication and return
`OUT_OF_RANGE`. Streaming does not relax per-message receive limits.

A stalled producer send returns `DEADLINE_EXCEEDED`. Database or encoding failures use `INTERNAL` with detail `0`.
Errors can arrive after valid messages; a terminal error means that stream did not complete. Do not interpret a partial
response as an OK empty suffix or negative transaction lookup. Vault and storage-map clients can preserve completed
block prefixes using [block-level resumption](./public-api.md#resuming-vault-and-storage-map-scans). For these two
endpoints, `INVALID_ARGUMENT` with detail `4` requires a newer authenticated target when the old target has left
retained history. Other `INVALID_ARGUMENT` codes are not instructions to advance a checkpoint. Connection interruptions
and stalled-reader timeouts can retry the retained target; internal failures require diagnosis. Other incomplete streams
must be retried in full.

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
