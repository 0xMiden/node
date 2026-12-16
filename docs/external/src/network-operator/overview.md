---
title: "Overview"
sidebar_position: 1
---

# Overview

This guide covers the infrastructure operated by the network operator and the validator dependency it coordinates with.
These services advance the network, build network transactions, produce proofs, expose RPC capacity, and monitor the
deployment.

A Miden network is organized around a single sequencer node. The sequencer owns canonical network progression and
coordinates with the validator and trusted internal services. Public traffic should be routed through load balancers in
front of full nodes and prover workers; non-public services such as the validator and network transaction builder should
not be exposed directly.

## Example Architecture

![Miden network operator architecture](../img/operator_architecture.svg)

The public entry points are the gRPC RPC API and the gRPC prover API. Each entry point has its own load balancer: RPC
requests fan out to full nodes, while prover requests fan out to prover workers.

Full nodes sit between public RPC clients and the sequencer. They sync blocks and proofs from the sequencer, serve
queries from local state, provide block and proof subscriptions, and forward submitted transactions upstream until they
reach the sequencer.

The network monitor observes the deployment from the outside. It can check RPC freshness, validator status, prover
status, explorer and faucet availability, note transport, and end-to-end network transaction behavior.

## Hybrid TLS at proxies

Configure each load balancer or reverse proxy that terminates TLS to prefer `X25519MLKEM768` with TLS 1.3. Keep `X25519`
available for older clients. If the proxy opens a second TLS connection upstream, configure that connection separately.
A plaintext backend connection has no TLS protection.

To check a gRPC listener, set `host` to its DNS name and run this command with OpenSSL 3.5 or later. Adjust the port if
needed.

```sh
host=rpc.example.com
openssl s_client -connect "$host:443" -servername "$host" -verify_hostname "$host" \
  -verify_return_error -alpn h2 -tls1_3 -groups X25519MLKEM768 -brief </dev/null
```

Check that certificate verification succeeds and the negotiated group is `X25519MLKEM768`. If the handshake fails, check
the listener's certificate chain and supported groups. Repeat with `-groups X25519` to test fallback.

The probe confirms what the listener supports. To verify live traffic, check the negotiated group in the TLS logs on
each hop after clients reconnect. A connection using `X25519` alone has classical protection only.

## Rate Limiting

The node does not rate limit requests or cap concurrent block and proof subscriptions. RPC deployments scale
horizontally behind a load balancer, so per-node limits would apply per instance rather than per deployment and would
not provide meaningful protection. Impose rate limits at the infrastructure layer instead on the load balancer or
reverse proxy fronting the public entry points. Subscriptions are long-lived streams that a request rate limit does not
bound, so also limit the number of concurrent streams each client can hold open.

The node still protects itself against malformed or oversized requests through per-request limits: request timeouts,
capped message sizes, and per-method parameter limits (see the RPC guide's Errors and Limits page). Slow subscription
consumers are disconnected by the node itself and can reconnect immediately.

## Components and Roles

### Sequencer

The sequencer runs `miden-node sequencer`. It is the centralized block producer for the network. It accepts submitted
transactions through RPC, batches transactions, proposes blocks, coordinates block signing with the validator, and
publishes the resulting block stream for full nodes to sync from.

Only the network operator should run a sequencer for an official network. Node runners should run full nodes.

### Full Nodes

Full nodes run `miden-node full`. They replicate the chain from an upstream RPC source and serve the public RPC API from
local state. A deployment can run multiple full nodes behind an RPC load balancer to scale query throughput and isolate
the sequencer from public traffic.

Full nodes also support block and proof subscriptions. These streams are useful for indexers, explorers, monitoring
systems, and downstream full-node fan out.

### Private processor

The [private processor](./validator.md#run-the-private-processor) runs `miden-private-processor` on a trusted host. It
decrypts transaction inputs and replays each transaction. The sequencer and pre-authenticated full nodes send the
resulting signed, encrypted records to validators.

### Validator

The validator runs `miden-validator`. It independently verifies proposed blocks before they can be committed and signs
the blocks it accepts. On official networks, it is operated by a separate entity from the network operator. For
unofficial or private networks, this separation matters less and the validator can be run as an internal service.

The validator is not a consensus participant in a decentralized validator set. It is part of the current network
architecture's block verification and recovery path.

### Network Transaction Builder

The network transaction builder runs `miden-ntx-builder`. It follows committed blocks, tracks network notes, constructs
network transactions, proves them through a remote transaction prover, and submits them through an RPC node.

This service is internal. RPC nodes use it to answer network-note status queries, and it uses the same upstream RPC path
as other transaction submitters when sending proven transactions.

### Remote Provers

Remote provers run `miden-remote-prover`. They move expensive proof generation onto dedicated workers. A prover instance
is configured for one proof kind: transaction, batch, or block.

The prover API can be exposed through a separate load balancer when external clients need proof generation capacity.
Sequencer and NTX builder deployments can also use internal prover pools for batch, block, and network-transaction
proofs.

### Network Monitor

The network monitor runs `miden-network-monitor`. It is an observer and test client for network health. It is not
required for block production, but it gives operators a single place to check whether RPC, validator, prover, faucet,
explorer, note transport, and network-transaction flows are behaving as expected.

### Funding Service

The funding service runs `miden-funding-service`. It sends the chain's native asset to any account which asks for it,
which lets infrastructure pay transaction fees on a network without a public faucet. It is not required for block
production. The service owns one wallet account, pre-funded at genesis, and gives operators a single account to keep
funded.
