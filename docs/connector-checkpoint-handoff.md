# Native connector checkpoint handoff

The host can restart, disable, and uninstall an opted-in native singleton writer while retaining its durable state. Enabling a previously disabled deployment restores that checkpoint into a fresh process before granting execution authority. Built-in adapters support Telegram polling, the durable webhook receiver, and SQLite-backed Cron; other connectors must implement the same checkpoint and restore contract before opting in.

This is a local, same-deployment lifecycle operation. The executable, admitted manifest, credentials, state directory, zone, arguments, and other managed configuration remain exactly bound to the checkpoint. Changing those settings, upgrading a binary, moving state between hosts, activating a mesh replica, and handing off CRDT or warm-pool runtimes require separate migration support.

## Configure an eligible deployment

The host requires:

- Linux native execution with the default `on_demand` prewarm strategy.
- An admitted manifest declaring `singleton_writer`.
- Exactly one allowed zone.
- An explicit `binary_sha256` pin for the admitted immutable executable.
- An absolute `FCP_CONNECTOR_STATE` directory.
- A configured host capability verification key, through `FCP_HOST_CAPABILITY_PUBLIC_KEY` or `FCP_HOST_CAPABILITY_PUBLIC_KEY_FILE`.
- Persistent host lifecycle state. Keep `FCP_HOST_LIFECYCLE_STATE_FILE` enabled; setting it to an empty string disables persistence and cannot support durable custody.

Add the protocol marker to the managed connector's `env` at initial admission. For example, the following is a Telegram inventory entry with placeholders to replace with the actual executable, manifest, digest, state directory, and bot token:

```json
{
  "id": "fcp.telegram",
  "binary": "/opt/fcp/bin/fcp-telegram",
  "binary_sha256": "REPLACE_WITH_64_HEXADECIMAL_DIGITS",
  "manifest_path": "/opt/fcp/manifests/telegram.toml",
  "allowed_zones": ["z:work"],
  "env": {
    "FCP_HOST_NATIVE_CHECKPOINT_PROTOCOL": "fcp.checkpoint.v1",
    "FCP_CONNECTOR_STATE": "/var/lib/fcp/telegram"
  },
  "config": {
    "credential": "REPLACE_WITH_BOT_TOKEN",
    "receive_mode": "polling"
  }
}
```

The default prewarm policy is on-demand; omit a custom prewarm block for this example. Preserve the deployment's existing operation allow-list and network policy when constructing its complete inventory entry.

The source must have started under this opt-in. Adding the marker to an already running stateful deployment is a configuration replacement and remains subject to the host's stateful replacement rules. The protocol does not convert an unprepared writer into a handoff-capable source.

The host injects two reserved environment variables:

| Variable | Purpose |
| --- | --- |
| `FCP_CHECKPOINT_DEPLOYMENT_DIGEST` | Binds the source and replacement to the original managed configuration and admitted manifest. |
| `FCP_CHECKPOINT_RESTORE_ID` | Names the exact checkpoint a fresh candidate must restore before it can accept work. |

Do not set these variables in managed `env`. The host rejects operator-supplied values. Runtime-injected values do not become part of the stored operator configuration.

## Use the lifecycle API

Send requests through the host's authenticated administration channel:

The `x-fcp-zone` header must name a zone authorized for host administration. The example uses `z:work`; use `z:owner` instead when the deployment requires owner-zone administration. This header does not override the connector's configured checkpoint zone.

```http
POST /rpc/lifecycle/fcp.telegram
Content-Type: application/json
Authorization: Bearer <configured-admin-token>
x-fcp-zone: z:work

{"action":"restart","reason":"planned maintenance"}
```

The same endpoint accepts `"dry_run": true` to validate the selected transition without quiescing or starting a replacement. A dry run does not prove that a future checkpoint, filesystem flush, or process exit will succeed.

| Action | Successful outcome |
| --- | --- |
| `restart` | Checkpoints and retires the source, restores a fresh process, then grants execution authority under the current lifecycle fence. |
| `disable` | Checkpoints and retires the source, retaining its exact state and configuration in a dormant, disabled deployment. |
| `enable` | Restores retained disabled custody into a fresh instance before enabling that unchanged deployment. |
| `uninstall` | Retires the writer and retains checkpoint custody under uninstalled intent. That custody cannot be enabled or downgraded to disabled to resume work. |

`reload`, changed-configuration replacement, and binary upgrades are outside this handoff protocol. Inspect the current lifecycle record with:

```http
GET /rpc/lifecycle/fcp.telegram
Authorization: Bearer <configured-admin-token>
x-fcp-zone: z:work
```

A successful restart enables normal host admission; it does not automatically create a new event subscription. Telegram polling starts only when a subsequent authorized subscription is admitted.

## What a successful handoff proves

The host holds the inventory transaction across the transition and retains durable denial while moving writer custody:

1. Capture the exact source session and durably record the deployment binding and custody identity.
2. Call the standard `checkpoint` method. The connector stops new effects, settles admitted work to a replay-safe boundary, persists its state, and retains its exclusive writer lock.
3. Verify the bounded checkpoint, then persist it in host custody before retiring the source.
4. Confirm physical exit of the exact owned source process.
5. Persist that a replacement may exist before creating it. Start the replacement in the pinned restore mode.
6. Call `restore` and verify its receipt against the exact checkpoint, custody, deployment, source instance, and fresh target instance. The replacement retains its writer lock and stays paused.
7. Publish the replacement and grant authority only while the original inventory generation and current durable lifecycle intent still permit it.

The checkpoint digest detects corruption and binds the envelope. It is not an execution lease, a peer signature, or permission to activate a replica. Connector-specific cursor and receipt lineage still determines which effects are replay-safe.

For Telegram polling, the payload contains its durable bot/zone-bound polling checkpoint. Unacknowledged updates remain eligible for replay; a handoff cannot advance the cursor merely because an event was written to stdout. Webhook replay state is not covered by this adapter.

For the webhook receiver, the payload commits to the exact authenticated frontier
of its encrypted durable journal. Registered endpoints, retained events, cursor
positions, and replay digests stay in that journal. They are not copied into the
host's checkpoint envelope, so large event histories and endpoint signing secrets
do not enlarge or leak through lifecycle metadata. The fresh process must open
the same store with its original encryption key, authenticate the entire journal,
and prove that its store identity, scope, chain head, record ordinal, and byte
length match the checkpoint. Truncating, replacing, or advancing the journal
invalidates the handoff.

The receiver retains its exclusive journal lock after checkpoint and after
restore. It refuses invocation while quiesced and refuses a restore candidate's
invocation until the pinned checkpoint has been restored. A fresh handshake and
capability authorization are still required; a checkpoint does not transfer old
session tokens. This adapter preserves durable replay protection and event
history, while existing process-local rate-limit windows are outside the journal
commitment. See the [webhook receiver configuration](../connectors/webhook-receiver/README.md)
for encrypted storage settings and adapter-specific verification.

## Retry and recovery

For SQLite-backed Cron, the checkpoint commits to the catalog's persistent UUID,
revision, lease high-water mark, ordered schedule and execution records, and
normalized provisioning policy. Records stay in the database. A restore candidate
must open the same version-2 catalog without initialization, migration, retention
trimming, or lease advancement. Replaced or changed state is refused. Both source
and restored candidate retain the SQLite writer until process exit, including
after a shutdown acknowledgement. Fresh instance-bound capabilities remain
necessary after restore. See the [Cron configuration](../connectors/cron/README.md)
for storage limits and the distinction between schedule records and actual
target-operation dispatch.

A failed or cancelled transition can leave the deployment denied. Inspect its desired/observed state and retained checkpoint custody before retrying the explicit lifecycle action.

The lifecycle record's `native_checkpoint` field shows retained custody, including its checkpoint and process-exit progress. Successful restart completion journals the restored checkpoint id and fresh target instance id, preserving that lineage after active custody is cleared.

Retries reuse a committed checkpoint and proven source exit. A retained replacement from an interrupted attempt is retired by its exact process owner before another replacement is attempted. A host restart, a missing handle, or an elapsed timeout does not prove an uncertain replacement exited; those cases remain denied until process custody can be resolved. The protocol does not blindly start another writer.

Do not delete lifecycle state, change credentials or state paths, or replace the executable to make a denied handoff appear fresh. Those changes discard or invalidate the bindings needed to restore safely. Uninstall deliberately preserves state for an explicit future migration; it does not erase the checkpoint.

## Implement another connector adapter

The public types are exported by `fcp-core`, `fcp-kernel`, and the SDK prelude:

- `ConnectorCheckpointRequest` and `ConnectorCheckpoint`.
- `ConnectorRestoreRequest` and `ConnectorRestoreReceipt`.
- `ConnectorCheckpointBinding` and `ConnectorCheckpointError`.

`FcpConnector::checkpoint` and `FcpConnector::restore` reject by default. A native executable must also dispatch the standard `checkpoint` and `restore` method names on its control transport.

Capture the host-injected deployment binding at startup. Validate incoming requests against that independently established binding and the active handshake instance. Do not simply echo arbitrary request identities. Configure and handshake must leave autonomous work paused.

After quiescing, return the same checkpoint for retries of the same custody identity and retain the writer lock until shutdown. Include every cursor, deduplication boundary, provider handle, or phase marker whose loss could change the next safe action. The checkpoint's state schema is a canonical, versioned identifier; an adapter must reject unsupported schemas.

A restore candidate must enforce its startup checkpoint-id pin, reject the old source instance, durably restore state, and retain exclusive writer custody. Keep that lock through the transition to the first authorized activity. Return a receipt only after these conditions hold, and keep the candidate paused until the host admits invoke or subscribe.

The envelope limit is 64 KiB of JSON including metadata and its content id. Restore messages allow 1 KiB of wrapper overhead. Each request carries a remaining deadline from 1 to 30,000 milliseconds; the host also enforces the overall lifecycle deadline. Adapters may impose a smaller payload limit.

See [the core protocol](../crates/fcp-core/src/connector_checkpoint.rs), [Telegram's adapter](../connectors/telegram/src/connector/handoff.rs), and [the webhook receiver's adapter](../connectors/webhook-receiver/src/connector/handoff.rs) for the typed contract and implementations.

## Focused verification

The protocol tests exercise content, scope, custody, size, and restore-receipt validation. The Telegram tests use a local provider fixture to check acknowledged progress and retained writer locks. Host tests cover durable custody and real subprocess replacement, cancellation, newer stop intent, and configuration binding.

```sh
cargo test -p fcp-core connector_checkpoint
cargo test -p fcp-telegram shared_
cargo test -p fcp-telegram connector::handoff::tests
cargo test -p fcp-webhook-receiver connector::handoff::tests
cargo test -p fcp-cron --lib connector::handoff::tests
cargo test -p fcp-cron --test integration native_checkpoint -- --test-threads=1
cargo test -p fcp-host --lib native_checkpoint::tests
cargo build -p fcp-host --bin fcp-test-connector
cargo test -p fcp-host --bin fcp-host native_checkpoint::tests -- --test-threads=1
```

The host subprocess cases require Linux and the compiled `fcp-test-connector` fixture alongside the host test executable. These commands do not require live Telegram credentials or a production provider account.
