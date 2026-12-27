# Miden benchmark

A binary for measuring transaction throughput on a Miden node by submitting locally-generated proven transactions over
RPC and reporting submission ack rate, block inclusion rate, and end-to-end latency.

## Overview

End-to-end benchmarking is split into two phases because of proof generation is expensive and shouldn't be on the
critical path of the throughput measurement:

1. **`create-proofs`**: Generates a faucet, N wallets, and `2 * N` proven transactions (one mint and one consume per
   wallet). By default each proof is produced locally with `LocalTransactionProver`; pass `--remote-prover-url` to
   offload proving to a remote prover (see [Using a remote prover](#using-a-remote-prover)). Each proof is bound to the
   chain state of the target node at the moment of generation (genesis commitment, reference block, initial account
   commitments, input note nullifiers). The bundle is written to `./benchmark-proofs/` as serialized blobs.
2. **`run-benchmark`**: Loads the bundle from disk and submits it to the node's RPC. Mints are submitted sequentially
   (each mutates the shared faucet, so order matters) and consumes are submitted with bounded concurrency. After
   submission, the run waits a few blocks and scans them to compute inclusion rate, inclusion TPS, and submit/inclusion
   latency percentiles.

Each proof takes seconds of real proving, so generating a bundle once and re-running submissions against it is the right
way to iterate on the node's mempool / block-producer / store throughput. See
[Re-using proofs](#re-using-proofs-across-runs) below.

## Building

```sh
make install-benchmark
```

## Usage

### Measure code registry startup and updates

```sh
miden-benchmark code-registry --patches 256 --procedures-per-patch 16 --procedure-size 64
```

The benchmark builds a temporary SQLite database from synthetic code patches. It reports the checkpoint size and the
time to apply a patch while an earlier snapshot remains in use. The startup measurements cover replay from genesis,
replay from a stale checkpoint, and loading a checkpoint at the tip. Startup timings include any checkpoint refresh.

### Generate proven transactions

```sh
miden-benchmark create-proofs \
  --rpc-url http://127.0.0.1:57291 \
  --num-transactions 100
```

The benchmark obtains the active protocol configuration from RPC and verifies it against the reference block before it
generates transactions.

Writes the bundle to `./benchmark-proofs/`:

- `mint_txs.bin`, `mint_tx_inputs.bin`
- `consume_txs.bin`, `consume_tx_inputs.bin`

### Submit them

```sh
miden-benchmark run-benchmark \
  --rpc-url                      http://127.0.0.1:57291 \
  --validator-signing-public-key <HEX> \
  --concurrency                  32 \
  --wait-blocks                  3
```

The signing public key is the `0x`-prefixed key printed by `miden-validator pubkey` for the validator that signs
transaction encryption key attestations. The benchmark will not submit transactions unless it can verify the advertised
encryption key.

Mints go in sequentially, then consumes with the requested concurrency, then the run waits `--wait-blocks` blocks before
scanning for inclusion. Per-phase ack rate, RPC latency percentiles, inclusion rate, and inclusion TPS are printed at
the end.

### Using a remote prover

Pass `--remote-prover-url` to `create-proofs` to offload STARK proving to a remote prover instead of producing proofs
locally:

```sh
miden-benchmark create-proofs \
  --rpc-url           http://127.0.0.1:57291 \
  --num-transactions  100 \
  --remote-prover-url http://prover.example.com:50051
```

The benchmark paces proving requests so that an autoscaling prover fleet has time to spin up additional workers before
being saturated:

- Dispatch starts at **1 req/s** and bumps by 1 req/s every **3 minutes**, up to **10 req/s**, and then holds at 10
  req/s for the rest of the run.
- Up to **64** proving requests may be in flight at once (independent of the rate cap).
- A retryable gRPC error from the prover (`ResourceExhausted`, `Unavailable`, `DeadlineExceeded`, or any transport-level
  failure) **freezes the ramp** at the current step for the rest of the run, and the failing request is retried with
  exponential backoff (500ms x 2\*\*n, capped at 30s, up to 10 attempts).
- If the prover URL is unreachable or a non-retryable error is returned, `create-proofs` exits with a non-zero status
  after the retry budget is exhausted.

Mint executions remain sequential (each mint mutates the shared faucet, so ordering matters), but proving runs
concurrently under the rate limiter. Consume executions are also serial today, with concurrent proving.

## Re-using proofs across runs

A `ProvenTransaction` is pinned to the chain state it was generated against:

- the node's genesis commitment,
- the reference block header,
- the initial account commitment of the account being modified,
- the input note nullifiers.

Once a tx is included in a block, the node's state advances nullifiers are recorded and account commitments change.
Re-submitting the same proven tx is rejected because the chain has moved past the state the proof was built against.

**Useful tip: clone the node's data directory before each benchmark run.** If you snapshot the data directory while the
node is stopped, then _clone_ the snapshot every time before bringing the node back up, the proofs in
`./benchmark-proofs/` stay valid indefinitely. Each run is:

1. Stop the node.
2. Replace the node's working data directory with a fresh copy of the snapshot.
3. Start the node.
4. `miden-benchmark run-benchmark`.

## Starting the node

The benchmark needs a running Miden node with a reachable RPC endpoint. The node runs as a single `miden-node sequencer`
process (store + block-producer + public RPC combined); the validator and ntx-builder are separate processes, and the
ntx-builder requires a transaction prover.

### Option A: one-shot script (easiest)

`scripts/bench-local.sh` bootstraps a validator, node and NTX builder. It starts them alongside the private processor
and a local transaction prover, runs `create-proofs` then `run-benchmark`, and tears everything down on exit. It expects
the binaries on `$PATH` and the validator's operator bundle from a completed storage key ceremony. For a disposable
local benchmark, use the insecure test bundle below. Keep it off production networks.

```sh
make install-node install-validator install-private-processor install-ntx-builder install-remote-prover install-benchmark install-genesis

export MIDEN_VALIDATOR_STORAGE_KEY_FILE="$PWD/scripts/testdata/insecure-storage-key/validator-1/storage-key.bundle"
scripts/bench-local.sh                       # 5 tx pairs, local prover
N_TXS=20 scripts/bench-local.sh              # 20 tx pairs
USE_REMOTE_PROVER=1 scripts/bench-local.sh   # offload create-proofs to the remote prover
```

The script submits one transaction at a time so it works with a single replay slot. Increase `CONCURRENCY` only when the
private processor has enough slots for the requested load.

Logs and data land under `./bench-local-run/`.

The script creates the native USDCx faucet and funding account before genesis. It uses a zero verification base fee
because the benchmark accounts have no native assets.

### Option B: docker-compose

The repo's `docker-compose.yml` wires up all node components plus telemetry, and bootstraps genesis automatically the
first time it comes up. From the repo root:

```sh
make local-network-build   # build the node/validator/ntx-builder/prover images
make local-network-up      # bootstrap (first run) and start the stack; RPC at http://127.0.0.1:57291
```

- Follow logs with `make local-network-logs`.
- Stop the stack (preserving volumes) with `make local-network-down`.
- Stop and wipe volumes (forces a fresh genesis next time) with `make local-network-delete`.

### Option C: running the binaries directly

Install the binaries:

```sh
make install-node install-validator install-private-processor install-ntx-builder install-remote-prover
```

Prepare the native faucet and public funding account files with nonzero nonces. The benchmark requires a zero-fee
network.

Generate separate signing keys for the validator and processor. Only the validator public key goes into genesis. For
this local benchmark, supply a fresh 32-byte hex secret as `MIDEN_PROCESSOR_ENCRYPTION_KEY` and put the processor
signing secret in `MIDEN_PROCESSOR_SIGNING_KEY`.

```sh
DATA=./node-data

miden-validator keygen   # run once per signing key

miden-genesis build \
  --genesis-block-directory "$DATA/genesis" \
  --accounts-directory      "$DATA/accounts" \
  --native-faucet           /path/to/native-faucet.mac \
  --funding-account         /path/to/funding-account.mac \
  --verification-base-fee   0 \
  --timestamp               "$(date +%s)" \
  --validator.key           "<validator-key-hex>"

miden-validator bootstrap \
  --data-directory "$DATA/validator" \
  --genesis        "$DATA/genesis/genesis.dat"

miden-node bootstrap \
  --data-directory "$DATA/node" \
  --genesis        "$DATA/genesis/genesis.dat"

miden-ntx-builder bootstrap \
  --data-directory "$DATA/ntx-builder" \
  --genesis        "$DATA/genesis/genesis.dat"
```

Start each component. The example runs them in the background and captures logs under `./logs/`. For an interactive run,
drop the trailing `&` and put each command in its own terminal.

Pass the validator's completed bundle with `--storage-key.file`; it need not be inside the data directory.

```sh
mkdir -p logs
DATA=./node-data

miden-validator privacy export-sealing-key --storage-key-path "<storage-key-bundle-file>" \
  --output "$DATA/sealing.bundle"
nohup miden-private-processor --genesis "$DATA/genesis/genesis.dat" \
  --sealing-key-path "$DATA/sealing.bundle" --sealing-key-commitment "<trusted-commitment-hex>" \
  > logs/processor.log 2>&1 &

nohup miden-validator start \
  --recovery.url       http://127.0.0.1:57291 \
  --listen             127.0.0.1:50101 \
  --data-directory     "$DATA/validator" \
  --storage-key.file    "<storage-key-bundle-file>" \
  --signing-key.hex    "<signing-key-hex>" \
  --private-processor-public-key "<processor-public-key-hex>" \
  > logs/validator.log 2>&1 &

miden-node fee-collector create --data-directory "$DATA/node"
miden-node fee-collector deploy \
  --data-directory "$DATA/node" \
  --private-processor-url http://127.0.0.1:50055 \
  --validator.url http://127.0.0.1:50101

# The ntx-builder needs a transaction prover, so start one regardless.
nohup miden-remote-prover \
  --port     50051 \
  --kind     transaction \
  --capacity 32 \
  --timeout  300s \
  > logs/remote-prover.log 2>&1 &

# The node runs store + block-producer + RPC in a single sequencer process.
# Send collected fees to an arbitrary non-existent account ID for now.
BATCH_BUILDER_WALLET_ACCOUNT_ID=0xcc0000000000dd010000ee000000ff
nohup miden-node sequencer \
  --data-directory                            "$DATA/node" \
  --rpc.listen                                127.0.0.1:57291 \
  --private-processor-url http://127.0.0.1:50055 \
  --validator.url                             http://127.0.0.1:50101 \
  --ntx-builder.url                           http://127.0.0.1:50301 \
  --batch.builder.wallet-account-id           "$BATCH_BUILDER_WALLET_ACCOUNT_ID" \
  --batch.max-txs                             1024 \
  --block.max-batches                         64 \
  --block.interval                            2s \
  --batch.interval                            100ms \
  --batch.workers                             16 \
  --mempool.tx-capacity                       1000000 \
  --rpc.grpc.timeout                          24h \
  > logs/node.log 2>&1 &

nohup miden-ntx-builder start \
  --listen         127.0.0.1:50301 \
  --rpc.url        http://127.0.0.1:57291 \
  --rpc.timeout    300s \
  --tx-prover.url  http://127.0.0.1:50051 \
  --data-directory "$DATA/ntx-builder" \
  > logs/ntx-builder.log 2>&1 &
```

#### Stopping the node

```sh
pkill -f miden-ntx-builder
pkill -f 'miden-node sequencer'
pkill -f miden-remote-prover
pkill -f miden-validator
pkill -f miden-private-processor
```

## Lifting the TPS ceiling

At default settings the block-producer caps end-to-end inclusion at **~21 tx/s**, well below the protocol's hard limit.

### The layered ceiling

| Cap                              | Default | Protocol max | Knob                    |
| -------------------------------- | ------- | ------------ | ----------------------- |
| Transactions per batch           | 8       | 1024         | `--batch.max-txs`       |
| Batches per block                | 8       | 64           | `--block.max-batches`   |
| Block interval                   | 3 s     | n/a          | `--block.interval`      |
| Batch interval                   | 1 s     | n/a          | `--batch.interval`      |
| Concurrent batch-builder workers | 2       | n/a          | `--batch.workers`       |
| Inflight mempool transactions    | ~1280   | n/a          | `--mempool.tx-capacity` |

Block throughput ceiling = `max_batches_per_block x max_txs_per_batch / block.interval`.

- Defaults: `8 x 8 / 3 s ~= 21 tx/s`.
- Protocol max with a 1 s block: `64 x 1024 / 1 s = 65 536 tx/s`.

Protocol caps are enforced at startup (in `bin/node/src/commands/block_producer.rs`) and require a protocol-level change
to lift. Everything else is operator configuration.

### The batch-builder worker pool (`--batch.workers`)

`--batch.workers` (env `MIDEN_NODE_BATCH_WORKERS`) sets how many batches the block-producer keeps proving in parallel.
Each worker proves one batch at a time with the local prover. Precompile proof generation is disabled. The default
worker count is **2**. Increase the worker count to process more batches at the same time. Use the number of physical
CPU cores on the block-producer host as a starting point. Measure throughput before you increase the count further.

## License

This project is [MIT licensed](../../LICENSE).
