# Miden validator

`miden-validator` is a Miden node binary that validates network activity before blocks are committed. It is part of the
Miden node repository; see the [repository README](https://github.com/0xMiden/node#readme) for the overall project
layout.

## Role

The validator checks the private processor's signed transaction results against local chain state. It persists the
encrypted effects for threshold recovery and checks proposed blocks before signing them. The processor alone holds the
submission decryption key. See the [operator guide](../../docs/external/src/network-operator/validator.md#start) for
startup options and key distribution.

The genesis block is built by the separate [`miden-genesis`](../genesis/README.md) binary. It is not signed; it commits
to the validator set that must sign every subsequent block. Each validator seeds its database from it with the
`bootstrap` command, as do the node and other services that need trusted genesis state.

## Operation

The validator expects to operate as an internal service within a Miden network's infrastructure and exposes a gRPC API
for use by trusted internal nodes.

It supports local development keys and KMS-backed signing for deployments that need external key management.

For database upgrades and live snapshots, see
[Storage and Snapshots](../../docs/external/src/network-operator/validator.md#storage-and-snapshots).

## Peer-to-peer DKG

Validators compare ceremony transcript commitments and abort on a mismatch, including when a participant sends
conflicting contributions to different peers (equivocation).

Completion requires every configured validator. Any participant can prevent completion by withholding messages or
sending conflicting contributions. Run the ceremony with validators you trust to cooperate; it cannot exclude a faulty
participant and continue with a smaller set.

Supply each peer to `miden-validator privacy dkg participate` as `--peer <PUBLIC_KEY> <ENDPOINT_ID>[@<IP:PORT>]`. The
socket address is required unless `--enable-public-relay` is set. By default, peers connect directly without public
relays or address discovery. Use `--bind-address <IP:PORT>` to select the local UDP listening address. A nonzero port is
required without public relays when any peer has a smaller endpoint ID, because those peers connect to you. Loopback
addresses allow a local ceremony without internet access.

Use `--enable-public-relay` on each participant to opt into n0's public Iroh relays and address discovery. Peer socket
addresses then become optional: `--peer <PUBLIC_KEY> <ENDPOINT_ID>` is sufficient. Direct connections remain available,
with encrypted relay transport as a fallback. The public relays are intended for development and testing, not guaranteed
production availability.

Each participant supplies its persistent identity with `--endpoint-secret <FILE>`. Regardless of the connection route,
each endpoint must authenticate with its configured validator public key. Obtain these keys from a trusted source. All
participants must configure the same validator set.

For HTTP and offline private-record recovery, see the
[validator operator guide](../../docs/external/src/network-operator/validator.md#decrypt-a-stored-record).

## Storage key rotation

Upgrade all operators together before running a ceremony. See the
[rotation procedure](../../docs/external/src/network-operator/validator.md#reshare-the-storage-key) for instructions.

Rust callers should keep the complete bundle with `EncodedGoldenOperatorKey::to_bytes` and load it with `from_bytes`
followed by `decode`. The `into_parts` method now returns a result. Initial DKG bundles yield the original four fields.
For a rotated key, the error contains the intact bundle because the four fields cannot preserve its history. Callers
matching `GoldenOperatorKeyError` must handle `InvalidHistory` and reject that bundle.

## License

This project is [MIT licensed](../../LICENSE).
