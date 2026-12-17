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
code patches on commit. When the snapshot exceeds the transfer limit, the node resumes from the
processor's confirmed root and sends one block patch at a time.

A proposed block has a separate overlay that applies only to transactions that reference its
commitment. On a code miss the node restores confirmed code if the processor reports a different
root. Concurrent misses share that transfer. The sequencer refreshes the pending overlay even
when the confirmed roots match. The node retries once. The processor never asks for individual
procedures.

## Admission and block signing

The processor encrypts canonical Protobuf `TransactionEffects` under a fresh content key. Golden EHTDH1
protects that key under the public key from the validators' DKG. The effects include account changes
and notes but omit the execution witness. The record's `validator_id` field identifies its writer by
the processor's compressed public key.

The processor signs the genesis commitment, transaction ID, full DKG output commitment and hashes
of the canonical transaction and record bytes. Validators compare the signed DKG commitment with
their local setup and public key set. The node distributes the same signed result to every validator. A quorum
must accept the whole batch. Validators return their public keys over trusted internal RPCs.
The node counts each member of the current validator set once, even when several endpoints reach the
same validator. This acknowledgement covers acceptance of the metadata and record hash. It requires
no signing call and stays off chain. Each validator checks the signature and Golden setup before consulting
its database. It authenticates the reference block locally and measures expiration against its confirmed tip.

Every replay uses fresh randomness. A validator stores each distinct encrypted record under the
transaction ID and the hash of its canonical bytes. Two nodes can retry through different validators
and reach quorum without sharing a journal. Transaction counts and block checks ignore duplicate
metadata. A validator can acknowledge an exact retry after expiration. New ciphertexts and renewals
must pass the chain checks again. Previously issued shares still identify the original ciphertext.

Before signing a proposed block, validators check the parent and the transactions against local chain
state and admission metadata. A block backup pauses signing while transaction admission continues.
