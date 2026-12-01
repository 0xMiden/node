---
title: "RPC"
sidebar_position: 6
---

# RPC

A full node serves the public `miden.node.v1.NodeService` service from its local replicated state. Use it as a private
or dedicated RPC endpoint for applications, indexers, explorers, and other infrastructure that should not depend
directly on official public RPC capacity.

## Local Queries

Read queries are served from the full node's local state. This includes account, block, note, and sync methods.

Two endpoints are exceptions because they depend on state that is not replicated. The network-note debugging endpoint,
`GetNetworkNoteStatus`, depends on NTX builder state, so full nodes forward it to the configured upstream RPC source.

### Transaction encryption keys

Clients use `GetTransactionEncryptionKey` to seal transaction inputs. Full nodes without validator connections forward
this lookup to their upstream RPC. Sequencers and validator-connected full nodes cache the signed response for 60
seconds by default. The first request after expiry queries the configured validators concurrently. One reachable
validator with an eligible, trusted attestation is sufficient. Set `--rpc.transaction-encryption-key-refresh-interval`
or `MIDEN_NODE_RPC_TRANSACTION_ENCRYPTION_KEY_REFRESH_INTERVAL` to change the interval. Use `0s` to refresh on every
request.

When the committed tip reaches an announced rotation height, the RPC needs a validator to serve the announced key as
current. If a refresh returns `UNAVAILABLE`, check validator connectivity and confirm that the validators serve the
expected key for this network and height. The next request retries. If the RPC was idle across multiple rotations and
every validator has already retired the announced replacement, confirm the current key with the validator operators
before restarting the affected RPC process. Its first lookup then verifies a new attestation against the local chain.

## Account Registration

Full nodes forward `RegisterAccount`, `IsAccountAllowed`, and `IsInvitationCodeValid` requests to their configured
upstream RPC source. The sequencer stores the registration. Full nodes do not maintain a local allowlist. This also
applies when pre-authenticated transaction submission is configured.

## Transaction Submission

Full nodes do not sequence transactions. `SubmitProvenTx` and `SubmitProvenTxBatch` are forwarded to the configured
upstream RPC source. If the upstream source is another full node, the request is forwarded again until it reaches the
sequencer.

This lets clients submit through a nearby full node while preserving the sequencer as the only block-producing node.

## Health Check

The full node exposes the standard gRPC health protocol at `grpc.health.v1.Health/Check`. Use this endpoint to probe
readiness from load balancers, orchestrators, or monitoring infrastructure.

The endpoint reports `NOT_SERVING` while the node is syncing and its local state is too far behind the chain tip. It
transitions to `SERVING` once it has caught up sufficiently to serve accurate read queries.

## Scaling Throughput

Full nodes sync from their upstream source using:

- `BlockSubscription` for committed signed blocks.
- `ProofSubscription` for block proofs.

You can daisy-chain full nodes and fan out downstream nodes to scale read throughput.

```text
                             ┌── Full node
Official RPC ── Full node ───┼── Full node
                             └── Full node
```

Each downstream full node subscribes to blocks and proofs from its upstream source, stores local state, and serves its
own read RPC traffic. This can reduce load on the sequencer or official public RPC endpoint.

See the [RPC subscriptions guide](../rpc/subscriptions) for stream semantics and reconnect behavior.
