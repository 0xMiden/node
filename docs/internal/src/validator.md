# Validator and private processor

The node sends each proven transaction and its sealed inputs to a private processor. Only the processor
holds the X25519 submission secret. It checks the proof and replays the transaction before signing an
encrypted record of its effects. This service runs as an ordinary process and requires a trusted host.

## Key distribution

The processor signs public key metadata bound to the network genesis. A validator checks that signature
against its configured processor keys before endorsing the same metadata with its own signing key.
Clients still verify a validator attestation against their trusted chain configuration.

## Replay and published code

The processor resolves procedures in memory. The node sends a confirmed snapshot on startup and pushes
code patches on commit. A proposed block has a separate overlay that applies only to transactions that
reference its commitment. On a code miss, the node sends a full snapshot only if the processor reports
a different confirmed root. The sequencer refreshes the pending overlay even when the confirmed roots
match. The node retries once. The processor never asks the node for individual procedures.

## Admission and block signing

The processor encrypts canonical Protobuf `TransactionEffects` under a fresh content key. Golden EHTDH1
protects that key under the public key from the validators' DKG. The effects include account changes
and notes but omit the execution witness. The record's `validator_id` field identifies its writer by
the processor's compressed public key.

The processor signature binds the genesis commitment and transaction ID to hashes of the canonical
transaction and record bytes. The node distributes the same signed result to every validator. A quorum
must accept the whole batch. Validators return their public keys over trusted internal RPCs.
The node counts each member of the current validator set once, even when several endpoints reach the
same validator. This acknowledgement covers acceptance of the metadata and record hash. It requires
no signing call and stays off chain. Each validator checks the signature and Golden setup before consulting
its database. It authenticates the reference block locally and measures expiration against its confirmed tip.

Each replay uses fresh randomness. Before contacting validators, the node saves the first signed
result in `miden-processor-results.sqlite3`. It checks the signature on fresh and cached records. The
journal distinguishes proven transactions by processor key, Golden epoch and setup. Concurrent
submissions and retries on the same node reuse those bytes after successful replay. The journal
contains no submission inputs. The next write removes expired entries. Retrying through another node
or losing the journal can still cause a ciphertext conflict.

An exact record and metadata retry at a validator can succeed after expiration. Different ciphertext for the same
metadata conflicts. A renewal adds a metadata row with its own record hash and keeps the original
ciphertext so existing decryption shares remain usable.

Before signing a proposed block, validators check the parent and the transactions against local chain
state and admission metadata. A block backup pauses signing while transaction admission continues.
