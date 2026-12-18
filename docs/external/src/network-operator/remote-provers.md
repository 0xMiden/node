---
title: "Remote Provers"
sidebar_position: 7
---

# Remote Provers

Remote provers offload expensive transaction, batch, or block proof generation to dedicated machines. Each
`miden-remote-prover` instance is configured for one proof type.

## Start

Run one prover instance per proof kind:

```bash
miden-remote-prover --kind transaction --port 50051
miden-remote-prover --kind batch --port 50052
miden-remote-prover --kind block --port 50053
```

Connect services to the relevant prover URLs:

| Consumer                         | Option               |
| -------------------------------- | -------------------- |
| Sequencer block proving          | `--block-prover.url` |
| Sequencer batch proving          | `--batch-prover.url` |
| Sequencer fee collection proving | `--fee-prover.url`   |
| NTX builder transaction proving  | `--tx-prover.url`    |

The sequencer proves batches locally with precompile proof generation disabled unless `--batch-prover.url` or
`MIDEN_NODE_BATCH_PROVER_URL` is set. Configure a batch prover independently of the block prover. See the
[sequencer guide](./sequencer.md#batch-proving) for configuration and failure behavior.

The sequencer also proves each batch's fee collection transaction locally unless `--fee-prover.url` or
`MIDEN_NODE_FEE_PROVER_URL` points to a `transaction` prover. Unlike batch proving, it falls back to a local proof when
the remote prover fails. See the [sequencer guide](./sequencer.md#fee-collection-proving) for details.

Remote provers are internal services. Put load balancing, service discovery, and admission control outside the prover
binary when a deployment needs them.
