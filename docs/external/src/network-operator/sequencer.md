---
title: "Sequencer"
sidebar_position: 4
---

# Sequencer

The sequencer is centralized network infrastructure operated by the network operator. It runs `miden-node sequencer`,
produces blocks, serves public RPC, and connects to the validator and network transaction builder.

## Fee Collection

The sequencer uses a dedicated immutable fee collector account to send transaction fees to the batch builder's wallet
account. The fee collector transforms the fees into a single P2ID note targeting the wallet account.

This process will need to change when we support fees paid in non-native tokens. For now, it provides a simple way to
collect fees while avoiding race conditions on the receiving wallet account.

The fee collector account must be created and deployed before the sequencer can start. Use
`miden-node fee-collector create` to create the account and `miden-node fee-collector deploy` to deploy it. Deployment
requires a running [private processor](./validator.md#run-the-private-processor) and enough validators to sign the
block. Set `--private-processor-url` for deployment and the sequencer. Full nodes need this option only when configured
for pre-authenticated submission. You can also set `MIDEN_NODE_PRIVATE_PROCESSOR_URL`.

The collector account is fairly low-risk. It only needs to exist and is immutable once deployed. Keep the generated
signing key to authorize transactions. A new collector can be trivially created and redeployed so backup isn't a strong
requirement.

## Start

```bash
miden-node sequencer \
  --rpc.listen 0.0.0.0:57291 \
  --data-directory node-data \
  --private-processor-url http://private-processor:50055 \
  --validator.url http://validator-1:50101 \
  --validator.url http://validator-2:50101 \
  --validator.url http://validator-3:50101 \
  --ntx-builder.url http://ntx-builder:50301 \
  --batch.builder.wallet-account-id <wallet-account-id> \
  --rpc.network-tx-auth-header-value <network-tx-auth-secret>
```

Only the public RPC listener should be externally reachable. The processor, validator, NTX builder, and prover URLs are
trusted internal services.

The wallet account receives batch-building fees. The sequencer needs only its ID, not its signing key. The sequencer
loads its deployed collection account from the account file. The wallet's P2ID notes remain unspent until a separate
service collects them.

The network transaction auth value is a shared secret used to authorize network transaction submissions. It must match
the NTX builder's `--rpc.auth-header-value`; otherwise, the sequencer rejects network transactions from the builder.

## Batch Proving

Batch proofs run locally by default. To move that work to a dedicated machine, start a
[remote prover](./remote-provers.md) configured for `batch` proofs and add this option when starting the sequencer:

```bash
--batch-prover.url http://batch-prover:50052
```

The corresponding environment variable is `MIDEN_NODE_BATCH_PROVER_URL`. Batch and block proving are configured
independently; `--block-prover.url` selects only the block prover. `--batch.workers` limits concurrent batch jobs for
both local and remote proving.

Remote batch requests have a three-minute timeout per attempt and retry transient connection failures with backoff. The
sequencer checks that the response matches the requested batch and verifies its proof before accepting it. A failed
remote request follows the normal batch rollback policy and never falls back to local proving. Repeated failed batch
attempts count toward the transaction failure limit. Check the batch-prover connection logs and `prove_batch` spans to
confirm the endpoint is reachable and remote jobs succeed.

## RPC Source

The sequencer implements the full RPC API and can act as an RPC source. This is useful for networks without full nodes,
for routing excess RPC load to the sequencer when it has spare capacity, or as a fallback if the available full node
capacity fails.

For larger deployments, prefer serving public RPC through full nodes so the sequencer can focus on block production.

## Allowlist Administration

The sequencer checks new, non-network accounts against the allowlist on both public and internal submission APIs.
Existing-account transactions and network-account creation do not require registration.

For development networks, use `--disable-account-allowlist` or set `MIDEN_NODE_DISABLE_ACCOUNT_ALLOWLIST=true` to allow
unrestricted account creation. Enforcement is enabled by default. When enforcement is disabled, `RegisterAccount`
accepts any invitation code, including an empty code. It adds the account directly to the registry without storing or
consuming the code. New registrations still request funding if configured. The administration API remains available.

The sequencer can serve a private JSON administration API. The listener is disabled by default. Configure its address to
enable it:

```bash
--admin.listen 127.0.0.1:50100
```

The corresponding environment variable is `MIDEN_ADMIN_LISTEN`. The API does not authenticate requests. Enforce
authentication and authorization externally, and prevent direct access to this listener. Keep it on an isolated operator
network behind an authenticated proxy or gateway. The listener serves HTTP; terminate TLS at the proxy for remote
access. Do not expose it through the public RPC ingress.

| Method | Path                                               | Request body                                | Result                                                                                                        |
| ------ | -------------------------------------------------- | ------------------------------------------- | ------------------------------------------------------------------------------------------------------------- |
| `PUT`  | `/admin/allowlist/invitations/{invitation_digest}` | `{}` or `{"account_id":"<hex-account-id>"}` | `201` for a new invitation, `204` for an existing invitation. The optional account ID binds it to an account. |
| `GET`  | `/admin/allowlist/invitations/{invitation_digest}` | None                                        | Registration status, optional `account_id`, and optional `allowlisted_at`.                                    |
| `PUT`  | `/admin/allowlist/accounts/{account_id}`           | None                                        | `201` for a new registration, `204` if already registered. Adds the account without consuming an invitation.  |
| `GET`  | `/admin/allowlist/accounts/{account_id}`           | None                                        | `account_id` and `allowlisted_at`, or `404` if not registered.                                                |

Compute `invitation_digest` as SHA-256 of the invitation code's exact UTF-8 representation. Do not trim the code, add a
newline, or normalize the text. Encode the digest as 64 hexadecimal characters without a `0x` prefix. The API stores
this digest directly and does not hash it again. Generate nonempty random codes with enough entropy to resist guessing.
Give the original code to the recipient. The administration API never receives or returns the original code.

Invitation status is `unknown`, `unused`, or `registered`. The response has `account_id` and `allowlisted_at` fields. An
unknown invitation has `null` in both fields. Both status responses use `allowlisted_at` to record when the entry was
added to the allowlist in UTC Unix seconds. Registration and retries do not change this timestamp. It does not record
on-chain account creation.

Invalid digests or account IDs return `400`, invalid JSON shapes return `422`, and registration conflicts return `409`.
Each request changes one entry. To import multiple entries, send one request per entry. Identical retries succeed
without replacing registrations. An invitation `PUT` without an account preserves its current registration.

The registry is stored in `miden-allowlist.sqlite3`, separately from the block database. Chain bootstrap does not create
it. Starting the sequencer creates an empty registry if none exists, including when promoting an existing full node.
Existing registries are loaded without replacing their entries. Startup does not apply migrations.
`miden-node migrate --data-directory node-data` applies allowlist migrations only if the registry exists.

The public `RegisterAccount` RPC uses this registry even when the administration listener is disabled. When allowlist
enforcement is enabled, it binds an unused invitation to an account. See
[Account Registration](../rpc/public-api.md#account-registration) for the request and retry behavior.

Back up the registry separately. It is not replicated with blocks. Restore it before starting a replacement sequencer to
preserve invitations and registrations. Without a restored registry, the replacement starts with an empty allowlist.

### Admin CLI

Use `miden-node admin` to call the private administration API. Set its base URL with `--url` or `MIDEN_NODE_ADMIN_URL`.
The CLI does not need the sequencer's data directory.

Create 100 invitation codes and save them to a new CSV file:

```bash
miden-node admin --url http://127.0.0.1:50100 create-invites \
  --count 100 --output invitations.csv
```

Each code contains 12 random ASCII alphanumeric characters (`A-Z`, `a-z`, and `0-9`). Codes are unique within the
generated batch. The CSV has one column, `invitation_code`, with the original codes to give to users. Only SHA-256
digests are sent to the admin API. Treat the CSV as a secret. The CLI creates it with owner-only permissions on Unix and
refuses to replace an existing file.

The CLI saves the complete CSV before the first upload. If an upload fails, the command exits with an error and reports
the failed row. The CSV remains available, but some codes may not be registered. Earlier successful uploads remain in
the registry. Verify invitation status before distributing codes from a failed upload.

Allowlist an account without an invitation code:

```bash
miden-node admin --url http://127.0.0.1:50100 allowlist-account <hex-account-id>
```

The command uses the account `PUT` endpoint and inherits its funding behavior when funding is configured.

## Changing the chain's validator quorum

Schedule a quorum change to change how many validator signatures are required per block. The activation height is the
first block signed under the new quorum; the preceding block commits the change. The validator keys and service URLs
stay fixed.

Coordinate the new quorum and activation height with validator operators. Have them
[register the change on their validators](./validator.md#changing-the-chains-validator-quorum) before scheduling it on
the sequencer. Enough validators must be ready to sign the transition to meet the active quorum.

Enable the [private administration listener](#allowlist-administration) and set its URL. Read the sequencer's current
settings:

```bash
export MIDEN_NODE_ADMIN_URL=http://127.0.0.1:50100
miden-node admin validator-config status
```

Review `active`, any existing `pending` quorum, and its `activation_height`. Use the `change.json` agreed with the
validator operators. Its `active` must match the current quorum, and `pending` must be between one and the number of
validators. This example changes the quorum from three to two:

```json
{ "active": 3, "pending": 2 }
```

Schedule the change for block 1000. Its transition block, 999, must still be ahead of the committed chain tip:

```bash
miden-node admin validator-config register change.json --activation-height 1000
```

Success confirms that the quorum and activation height are scheduled in memory. The sequencer continues accepting
transactions and producing blocks with the active quorum until the transition. Failed block attempts are retried at the
same height.

A restart discards any uncommitted schedule. Register it on the sequencer again if you still want the change, choosing a
later activation height if its transition height has already passed.

Check whether the transition has committed:

```bash
miden-node admin validator-config status
```

After commitment, `active` contains the new quorum, and `pending` and `activation_height` are `null`. Validators confirm
the transition after signing its child, so their status may update one block later.

A conflict means the transition height has already been committed, the active quorum changed, or a different change is
pending. Run `status` and coordinate with the other operators before retrying. Invalid values and quorums unsupported by
the installed protocol return `400` without registering a change.

### Cancel a pending quorum change

Cancel on the sequencer first, using the same file and activation height:

```bash
miden-node admin validator-config cancel change.json --activation-height 1000
```

Cancellation waits for any block being built to finish. Success confirms that the change was cancelled. If that block
committed the transition, cancellation returns a conflict reporting that the requested quorum is already active. Check
`status` for other conflicts.

After successful cancellation on the sequencer, have each participating validator operator
[cancel their registration](./validator.md#cancel-a-pending-change). A validator that already signed the transition must
first sign a replacement with the previous quorum before it can cancel.

The endpoints are `GET /admin/v1/validator-config` for status and `PUT` or `DELETE`
`/admin/v1/validator-config/pending?activation_height=1000` for registration or cancellation. Both mutations take the
change file as their JSON body and return `204` on success.

## Registration Funding

Configure both options to request funding for each new account registration:

```bash
--funding-service.url http://funding-service:50401 \
--funding-service.amount 1000000
```

The amount is a positive number of native-asset base units. The corresponding environment variables are
`MIDEN_NODE_FUNDING_SERVICE_URL` and `MIDEN_NODE_FUNDING_SERVICE_AMOUNT`. Funding is disabled when both options are
absent. Keep the funding service on the operator network. It does not authenticate requests.

The sequencer sends `POST /request-funds` to the service for each new registration through `RegisterAccount` or the
administration API. This includes an admin binding an existing invitation to an account. The sequencer commits the
registration before it requests funding, then waits for the funding response. Repeated registration requests do not
request more funds. Existing registrations are not funded at startup. Disabling allowlist enforcement does not disable
funding for accounts that register.

The service creates a public P2ID note. The account owner can retrieve it through the account's note tag after the note
commits. The registration response does not include the note.

Funding failures return gRPC `UNAVAILABLE` or HTTP `503`. They do not undo registration. Requests are not retried or
persisted. Repeating registration after a funding failure does not make another funding request. Operators can use the
funding service directly to fund an account after a failed or interrupted request.

## Failover

A full node can replace the active sequencer once it has recovered the committed chain and can prove any outstanding
blocks. Follow [Recovery](/network-operator/recovery) to prepare the replacement, including when its latest committed
block already matches the sequencer's. The procedure covers stopping the old sequencer, restoring blocks and proving
inputs, and choosing when to generate missing proofs.

### Fee Collector Account

The replacement needs the existing `fee-collector.mac` file or a newly deployed collector account. Have the file
available when planning failover: losing it requires completing proofs before deploying a replacement collector. The
[recovery procedure](/network-operator/recovery#procedure) covers both cases and when the node is ready to start.

## Common Configuration

| Option                               | Purpose                                                                   |
| ------------------------------------ | ------------------------------------------------------------------------- |
| `--rpc.listen`                       | Public RPC socket exposed by the sequencer.                               |
| `--rpc.network-tx-auth-header-value` | Shared secret for authorized network transaction flow.                    |
| `--private-processor-url`            | Internal private processor URL.                                           |
| `--validator.url`                    | Internal validator service URLs (one per validator).                      |
| `--ntx-builder.url`                  | Internal network transaction builder service URL.                         |
| `--batch.interval`                   | Maximum delay before building a partial batch when a worker is available. |
| `--batch-prover.url`                 | Optional remote batch prover URL; defaults to local proving.              |
| `--block.interval`                   | Block production interval.                                                |

Set `--block.signature-collection-window` (or `MIDEN_NODE_BLOCK_SIGNATURE_COLLECTION_WINDOW`) to control how long the
sequencer waits for extra signatures. The window starts when signing requests go out and defaults to 500 ms. The
sequencer commits sooner if all requests finish and quorum is met. If the window closes before quorum, it keeps waiting
for the required signatures up to `--validator.timeout` (5 s by default). Set the window to `0ms` to commit as soon as
quorum is reached.

### Validator Timeouts

The sequencer waits on validators twice: when it submits a transaction for validation before admitting it, and when it
collects block signatures. Each request to a validator has its own timeout. Requests that time out or fail transiently
are retried until `--validator.timeout` (5 s by default) expires.

| Option                                    | Default | Purpose                                                                    |
| ----------------------------------------- | ------- | -------------------------------------------------------------------------- |
| `--validator.transaction-request-timeout` | 5 s     | Time one validator may take to verify and store a signed record.           |
| `--validator.block-request-timeout`       | 500 ms  | Time one validator may take to sign a block before the request is retried. |

Each validator checks the signed result and persists the encrypted record before acknowledging it. If clients see
`Unavailable` errors saying that transaction validation did not reach quorum, and the RPC logs
`Validator did not accept submission` with a deadline error, raise `--validator.transaction-request-timeout`. Neither
request timeout can exceed `--validator.timeout`, so raise both when needed; the node refuses to start otherwise.

Route retries of an unexpired transaction to the same sequencer or pre-authenticated full node. Keep
`miden-processor-results.sqlite3` in its data directory across restarts. Each replay produces new ciphertext. The node
reuses the first signed result it saved before contacting validators. Another node may send different ciphertext for the
same transaction, which validators that already stored it will reject.

If a submission reports `DataLoss`, check the node logs for `Invalid signed processor journal entry`. Isolate that node
from public submissions and back up the current SQLite journal, including any pending writes.

Check the transaction ID against the committed chain and the mempool. If the transaction has committed, resume traffic.
If it has expired, the node rejects a retry before reading the journal and prunes the entry on its next write. Resume
traffic without resubmitting it. A pending transaction can still leave the mempool before it commits, so recover its
entry while it remains valid.

1. Locate the affected row in `results` using all four hexadecimal values from the log. Match `journal.digest`,
   `journal.writer`, `journal.epoch` and `journal.setup` to the binary columns `digest`, `writer`, `epoch` and `setup`.
2. Find the same row in a trusted backup from this node. In a transaction, update only its `signed_record` column in the
   current journal. Roll back unless both databases contain exactly one matching row and the update changes that row.
   Keep all newer entries.
3. Use the original processor signing key and the same Golden epoch and setup. Enable info logs on the isolated node and
   retry the original unexpired submission. Look for `Verified signed processor journal entry` for that transaction.
   Match all four lookup fields against the original warning. A different signing key or setup selects another row, so
   validator acknowledgements alone cannot confirm recovery.
4. Resume traffic once verification succeeds. `TRANSACTION_ALREADY_PENDING` needs no new admission. For
   `TRANSACTION_STATE_CONFLICT`, check whether the transaction committed during recovery. If it committed or expired,
   resume traffic even if the retry stopped before verification. A state conflict alone does not confirm either outcome.

If verification fails, preserve both copies for investigation. Losing the original signed bytes can cause a ciphertext
conflict on that transaction until it expires.

Keep the block request timeout short. A timed-out request makes the sequencer reconnect to that validator and retry,
which recovers from a stuck connection without holding the block for the full validator timeout.

Full nodes that forward pre-authenticated transactions to validators accept `--validator.timeout` and
`--validator.transaction-request-timeout` with the same meaning. The corresponding environment variables are
`MIDEN_NODE_VALIDATOR_TIMEOUT`, `MIDEN_NODE_VALIDATOR_TRANSACTION_REQUEST_TIMEOUT`, and
`MIDEN_NODE_VALIDATOR_BLOCK_REQUEST_TIMEOUT`.

Use `miden-node sequencer --help` for the complete current option list.
