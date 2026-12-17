---
title: "gRPC API"
sidebar_position: 0
---

# gRPC API

Miden nodes expose a public gRPC API for querying chain state, synchronizing local state, submitting proven
transactions, and subscribing to committed blocks and block proofs.

Both public services share one address. Use `miden.node.v2.NodeService` for account headers and proofs and finite
synchronization streams. V1 retains the paginated sync methods, `GetAccount`, and account registration. Both versions
support transaction submission and block and proof subscriptions. Write requests require the network genesis commitment.

The API uses standard gRPC status codes. Some methods also include additional Miden-specific error codes in status
details for stable client-side handling.

See [Official Network URLs](/official-network-urls) for public RPC endpoints on official networks.

## Schema

The safest way to inspect the schema for a deployed network is through gRPC reflection:

```bash
grpcurl rpc.testnet.miden.io:443 describe miden.node.v1.NodeService
```

For a local development network without TLS, use `-plaintext`:

```bash
grpcurl -plaintext localhost:57291 describe miden.node.v1.NodeService
grpcurl -plaintext localhost:57291 describe miden.node.v2.NodeService
```

For Rust developers, we also ship a Rust crate
[miden_node_proto_build](https://docs.rs/miden-node-proto-build/latest/miden_node_proto_build/) which exposes the gRPC
schemas as file descriptor sets, which can be used to generate the gRPC bindings using [tonic](https://docs.rs/tonic).

The source schema files are also available in the [Miden node repository](https://github.com/0xMiden/node), in the
`proto/` directory. If you use the repository source instead of reflection, check out the release tag that matches the
network or client version you are targeting. Branches such as `next` describe repository state, not necessarily the
schema deployed on an official network.

## Protocol Support

The RPC server supports:

- gRPC over HTTP/2.
- gRPC-Web.
- gRPC reflection for discovery tools such as `grpcurl`.

## Endpoint Groups

| Group                      | Methods                                                                                                                                                                   |
| -------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Status and limits          | `Status`, `GetLimits`                                                                                                                                                     |
| State queries              | `GetAccount`, `GetBlockByNumber`, `GetBlockHeaderByNumber`, `GetNotesById`, `GetNoteScriptByRoot`                                                                         |
| Transaction submission     | `GetTransactionEncryptionKey`, `SubmitProvenTx`, `SubmitProvenTxBatch`                                                                                                    |
| Account registration       | `RegisterAccount`, `IsAccountAllowed`, `IsInvitationCodeValid`                                                                                                            |
| State synchronization (v1) | `SyncChainMmr`, `SyncTransactions`, `SyncNotes`, `SyncNullifiers`, `SyncAccountVault`, `SyncAccountStorageMaps`                                                           |
| Account reads (v2)         | `GetAccountInfos`, `GetAccountWitnesses`, `GetAccountVaultWitnesses`, `GetAccountStorageWitnesses`                                                                        |
| State synchronization (v2) | `SyncChainMmr`, `SyncCodeRegistry`, `SyncAccount`, `SyncNotes`, `SyncNullifiers`, `SyncAccountVault`, `SyncAccountStorageMaps`, `GetTransactionsById`, `SyncTransactions` |
| Block streaming            | `BlockSubscription`, `ProofSubscription`                                                                                                                                  |
| Network note debugging     | `GetNetworkNoteStatus`                                                                                                                                                    |

See [Public RPC](/rpc/public-api) for endpoint summaries, [Subscriptions](/rpc/subscriptions) for stream semantics, and
[Errors and Limits](/rpc/errors-and-limits) for request limits, content negotiation, and method-specific error codes.
