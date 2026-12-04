# Connector State Externalization Runbook

> Bead: `flywheel_connectors-hr0rr.2.2`

Use this runbook when operating or debugging mesh-native connector state after
local connector state files have become cache-only data and canonical state is
stored through `fcp-store`.

## Runtime Contract

Canonical connector state is a `ConnectorStateRoot` chain in `fcp-store`.
The host may keep local files under the connector state root, but any directory
containing `.fcp-cache-only` is an operator-visible cache and is not the source
of truth.

The expected local cache layout is:

```text
<state-root>/<connector-id>/cache/.fcp-cache-only
<state-root>/<connector-id>/cache/<zone>/.fcp-cache-only
```

Inspect the selected host with an owner credential. The query zone selects the
state or lease being inspected. The bearer authenticates the operator in the
owner zone.

```bash
fwc --host https://node-b.example.invalid connector state explain \
  --connector <id> --zone z:work --admin-token-file ./host-admin.token --json
fwc --host https://node-b.example.invalid connector lease status \
  --connector <id> --zone z:work --admin-token-file ./host-admin.token --json
```

Both commands also accept the bearer from `FCP_HOST_ADMIN_BEARER_TOKEN`.
Use HTTPS, a Unix socket, or literal loopback HTTP. The state report includes
`canonical_storage`, verified canonical state or cache-marker evidence, and the
scope observed by the host. Use `--offline` for local artifacts.

## Runtime Lifecycle and State Handoff

Persisted `disabled` and `uninstalled` intent suppresses runtime launch during
host startup and managed inventory reload. The connector remains visible as a
dormant inventory entry with its admitted manifest and configuration; it is not
advertised as an executable mesh route. An explicit lifecycle `enable` prepares
and configures a runtime before allowing execution. Failed preparation preserves
the disabled authority, and dry-run enable validates configuration without
starting a process.

For a native connector with an admitted `stateless` manifest and `on_demand`
prewarm strategy, `disable` and `uninstall` persist the execution denial, drain
the selected native dispatcher, and confirm that its exact child exited before
reporting `stopped`. `restart` retires that dispatcher before starting its
replacement, including when the old dispatcher was poisoned or already exited.
Previously retained references cannot revive the retired actor. Re-enabling a
runtime retained after an incomplete disable also requires retirement and fresh
preparation. Each transition has a 30-second deadline including transaction
queueing; inspect desired and observed status after a timeout before retrying.

General stateful handoff, whole warm-pool retirement, and whole WASI-runtime
retirement remain unavailable. The local Telegram polling restart described
below has its own supported custody protocol. Other stateful restarts refuse
before changing intent. A requested disable still persists execution denial
when retirement is unsupported or times out, but returns an error and does not
report the retained runtime as stopped. A disabled dispatch gate alone does not
prove a canonical state flush or completed ownership transfer. Re-enabling a
retained stateful runtime requires a supported handoff.

In-place lifecycle `reload` returns an explicit unavailable error. Use managed
configuration preview/apply for supported inventory changes; their existing
state-authority and replacement checks still apply. A failed health probe during
a lifecycle transition is reported as degraded rather than treated as proof of
process exit. Runtime preparation still observes the host's resilience policy;
an open circuit can refuse replacement configuration and leave the connector
disabled until a later retry succeeds.

### Restart a local Telegram polling writer

The owner-authenticated lifecycle endpoint supports a local restart of
`fcp.telegram` when all of the following are configured:

- A Linux native runtime admitted as `singleton_writer`, with `on_demand`
  prewarming and an explicit 64-digit `binary_sha256` pin.
- Exactly one allowed zone, the host capability verification key, and normal
  singleton ownership admission for that zone.
- Inline `config.credential` bot credentials and `receive_mode` omitted or set
  to `polling`.
- An explicit absolute `env.FCP_CONNECTOR_STATE` directory and persistent host
  admin state with synchronized durable writes.

Preview through `POST /rpc/lifecycle/fcp.telegram` with
`{"action":"restart","dry_run":true}`. Submit the same request with
`dry_run` set to `false` to perform the restart. The existing lifecycle deadline
covers transaction queueing, checkpoint capture, retirement, restoration, and
activation.

The host durably disables execution before asking the connector to quiesce its
poller and export its acknowledged cursor. It validates and persists that
checkpoint before retiring the exact source process. Once physical exit is
confirmed, it prepares the pinned replacement and restores the cursor before
publishing the runtime. Execution becomes enabled only after the final custody
check commits durably. Accepted event payloads and acknowledgement receipts
remain in the host event journal. This protocol preserves local polling state;
it does not perform mesh migration or replace canonical object-store handoff.

Failures and cancellation retain the checkpoint custody and deny execution.
An explicit `{"action":"enable"}` or `{"action":"restart"}` can resume an
interrupted attempt for the same configuration, manifest, binary, bot, zone,
and state directory. Recovery after a host restart additionally requires a
saved checkpoint, durable proof that the source exited, and no unresolved
replacement process. A missing process handle is insufficient evidence of exit.
Changed deployment bindings and unresolved orphan processes refuse automatic
recovery while preserving the saved cursor.

`GET /rpc/lifecycle/fcp.telegram` includes `telegram_polling_restart` while
custody is pending. Its `custody_id`, optional `checkpoint_id`, `source_exited`,
`candidate_may_exist`, and `intent_revoked` fields identify the interrupted
phase without exposing credentials, deployment bindings, paths, or cursor
payloads. Successful completion removes this pending status.

Disable or Uninstall during an active handoff records its denial before waiting
for the inventory transaction. The older restart cannot subsequently enable the
replacement. A successful restart response identifies the durable completion
journal entry; observed state remains `degraded` until ordinary health
observation assesses the new runtime. Inspect desired and observed status after
a timeout before deciding whether another explicit attempt is appropriate.

## Inspect Authenticated Canonical Stores

The host's canonical state explanation, durable lease status, and
flush-before-yield barrier read the writer's existing `fcp-store` data. A store
written with authenticated V2 WAL or snapshot envelopes requires its MAC key
on these read paths as well as its object-ID derivation key. Object and symbol
stores may use different MAC keys; the host never derives either from the
object-ID key or substitutes one store's key for the other.

Every canonical reader also requires independently configured writer authority.
A zone's object-ID key and a store MAC authenticate stored bytes; neither grants
every key named inside those bytes permission to write this connector's state.
The host checks each loaded state writer against the operator's pinned Ed25519
public keys, including when the WAL and snapshot MACs are valid.

Configure keys in the connector's managed inventory **`env` map**. These are
per-connector declarations, not ambient variables read from the host shell:

```json
{
  "env": {
    "FCP_CONNECTOR_STATE": "/srv/fcp/state",
    "FCP_HOST_CONNECTOR_STATE_OBJECT_ID_KEY": "<REDACTED_OBJECT_ID_KEY_64_HEX>",
    "FCP_HOST_CONNECTOR_STATE_OBJECT_MAC_KEY": "<REDACTED_OBJECT_STORE_MAC_KEY_64_HEX>",
    "FCP_HOST_CONNECTOR_STATE_SYMBOL_MAC_KEY": "<REDACTED_SYMBOL_STORE_MAC_KEY_64_HEX>",
    "FCP_HOST_CONNECTOR_STATE_READ_AUTHORITY": "{\"trusted_writer_keys_hex\":[\"<WRITER_PUBLIC_KEY_64_HEX>\"],\"instance_id\":null}"
  }
}
```

The object MAC authenticates
`<state-root>/<sanitized-connector-id>/store/objects`; the symbol MAC
authenticates the sibling `symbols` directory. Each value is exactly 32 bytes
encoded as 64 hexadecimal digits, optionally prefixed with `hex:` or `0x`.
Surrounding whitespace is accepted. The connector-prefixed aliases
`FCP_CONNECTOR_STATE_OBJECT_MAC_KEY` and `FCP_CONNECTOR_STATE_SYMBOL_MAC_KEY`
are also accepted. If both aliases for one store are supplied, they must
decode to the same key. Blank, malformed, and conflicting declarations are
rejected during static inventory validation before preparing a runtime.

`FCP_HOST_CONNECTOR_STATE_READ_AUTHORITY` contains a JSON object of at most
8 KiB. Its `trusted_writer_keys_hex` array must contain 1–64 distinct valid
Ed25519 public keys, each encoded as exactly 64 hexadecimal digits without a
prefix. Repeated keys, invalid or weak keys, unknown fields, and malformed
instance identifiers fail static inventory validation. The public-key roster
may retain both previous and current writers during an explicitly authorized
rotation; the existing monotonic writer-fencing checks still apply.

The optional `instance_id` names the exact persisted state instance. Omission
or `null` selects only instance-unscoped state, and never selects another
instance implicitly. Use the same scope and writer roster as the trusted state
being inspected. These declarations are read from the managed inventory, never
from connector introspection, stored self-signed records, or ambient shell
variables. They are independent of state-transfer grants and do not authorize
activation, replica import, lease issuance, or additional writes.

The MACs must match the keys used by the store's writer. This configuration
does not enable authenticated writes, rotate a key, or migrate existing data.
With a MAC configured, an unauthenticated V1 envelope is refused; with no MAC
configured, an authenticated V2 envelope is refused. An absent declaration
continues to support existing unkeyed stores. The host never retries a failed
authenticated open without its key. Configure an object MAC independently
when only the object store exists; a symbol store is not required for lease
inspection or the yield barrier.

These operations open stores read-only, including while a writer holds its
exclusive lock. They do not repair WAL tails, create snapshots, acquire writer
ownership, or alter the persisted bytes. Wrong or missing keys leave canonical
state unproven, and the yield barrier fails rather than reporting a successful
flush. Missing writer authority or a chain signed by an unpinned writer also
leaves state and lease evidence unproven and refuses the yield barrier. A valid
authority for a different instance reports no matching root; it does not
borrow another instance's head or lease. Canonical-state secret key values are
redacted from inventory mutation responses; configuration snapshots, revision
history, and diffs also redact
MAC and object-ID key fields. A redacted response is not reusable key material.

### Bound Canonical Inspection Work

State explanation, durable lease evidence, and the yield barrier share bounded
observational readers. Each store may consume at most 64 MiB of encoded snapshot
plus WAL input and retain at most 64 MiB of charged live object or symbol state
by default. Historical WAL records count even when their effects are already
checkpointed or idempotent. The reader captures the WAL length at open, so a
live writer cannot extend an inspection indefinitely by continuing to append.

One inspection has a 10-second deadline and a shared allowance of 65,536 object
reads. Root discovery, writer-signature and fork verification, ancestry traversal,
and subsequent lease reads all consume that same allowance. A requested result
limit does not replace full-history authentication. If authentication cannot
finish within the allowance, state remains unproven and yielding the lease is
refused; the host never returns a partially verified chain as authoritative.

For larger operational stores, configure `FCP_HOST_CONNECTOR_STATE_READ_LIMITS`
in the same managed inventory `env` map. It contains JSON of at most 1 KiB;
omitted fields retain their defaults:

```json
{
  "max_recovery_bytes": 134217728,
  "max_live_bytes": 134217728,
  "max_object_reads": 131072,
  "timeout_ms": 20000
}
```

Byte limits apply independently to each object and symbol store. Values must
be positive; the maximum is 1 GiB for each byte limit, 1,000,000 object reads,
and 60,000 milliseconds. Unknown or duplicate fields and invalid values fail
static inventory admission. These limits control observation, not the writer's
storage quota. Increase them deliberately for known store sizes, or compact the
WAL through its owning writer; the observing host never repairs or compacts it.

At most four complete inspections are admitted concurrently. Excess requests
receive an explicit capacity error. Directory metadata checks and disk recovery
run off the asynchronous executor, and an expired or cancelled caller does not free a worker's slot
until its outstanding disk operation actually exits. A stuck filesystem can
therefore occupy a slot after the response deadline, but cannot create an
unbounded queue of replacement workers. Successful recovery preserves the
same read-only, MAC, object-ID, writer-pin, and instance checks described above.

### Inspect a released object writer before handoff

Inspect the exact connector and zone on the host whose writer is yielding:

```bash
fwc --host https://node-a.example.invalid connector lease flush-before-yield \
  --connector <id> --zone z:work --admin-token-file ./host-admin.token --json
```

The CLI sends one authenticated POST to
`/rpc/admin/connectors/{connector_id}/lease/flush-before-yield?zone=z%3Awork&require_writer_idle=true`
using the host's owner-admin credentials. The host opens the existing durable
object-store lock file read-only and attempts a shared lock before recovering
the snapshot and WAL. An active object writer, missing lock file, torn WAL or
failed authority check prevents a successful strict observation.

A successful response includes `flush.object_writer_excluded_during_read: true`
alongside the verified root, head and lease sequence, if present. The lock
spans local recovery and canonical ancestry verification and is released by the
time the caller receives the response. It does not establish that a connector
process stopped, that symbol writers drained, that the lease transferred, or
that a writer cannot reopen afterward. Keep the old writer fenced before using
the observed root in a transfer. Requests omitting `require_writer_idle`
continue to inspect a committed prefix alongside an active writer and return
`flush.object_writer_excluded_during_read: false`.

## Retain an Exact Root on Another Host

Singleton state history preserves writer ownership across recovery. A state
signed by a different writer key must carry a strictly newer `lease_seq` than
its predecessor, even when both public keys are trusted. The same writer may
renew a lease without incrementing that token, including replacing the lease
object's content ID. A lower token always fails. The shared rule applies to
live appends, restored canonical roots, snapshot tails, and replica
import/export/inspection; importing a correctly signed history cannot bypass
writer fencing. CRDT state does not use this singleton rule.

`fwc connector state pull` transfers a granted `ConnectorStateRoot`, its
validated state ancestry, and the payload objects referenced by that ancestry
from a configured donor into a recipient's durable, host-owned replica store.
With `--root`, select the exact root from trusted operator evidence; this mode
does not discover `latest` or establish that the root is fresh. The explicit
`--follow` mode described below discovers a verified root under separate scoped
authority, then freezes it for one transfer.
Neither a mesh peer signature nor possession of a grant ID authorizes transfer
without the matching local grant on each host.

Both hosts need mesh routing and a private host listener: loopback TCP or a Unix
socket. Expose remote mesh endpoints through an HTTPS reverse proxy that
preserves this private ingress boundary. Remote configured peer URLs must use
HTTPS; HTTP is accepted only for literal loopback IP addresses in local setups.
DNS names such as `localhost` do not receive that exception, and
`X-Forwarded-*` headers do not establish confidential transport.

The CLI enforces the same transport boundary before reading the recipient's
admin token: use HTTPS, literal loopback HTTP, or a Unix socket for `--host`.
This applies to exact-root pulls, fallback recovery, inspection, follow and
watch. These clients ignore environment proxies and disable redirects and
automatic HTTP retries, keeping the credential on the selected host.

### Configure the Donor and Recipient

Set `FCP_HOST_CONNECTOR_STATE_TRANSFER_CONFIG_FILE` to the local JSON
configuration file on each host before startup. The file contains secret zone
key material and must remain operator-controlled. The following examples are
templates: replace every angle-bracket placeholder, including the **future**
RFC 3339 UTC expiry. Each key placeholder stands for exactly 64 hexadecimal
digits (32 bytes); use the existing zone object-ID key and trusted Ed25519
writer public keys. Do not copy redacted values or obtain writer pins from the
peer's transfer response.

Donor `node-a`, exporting only the selected root to `node-b`:

```json
{
  "replica_root": null,
  "stores": [{
    "scope": {
      "connector_id": "slack:chat:v1",
      "zone_id": "z:work",
      "instance_id": "inst-primary"
    },
    "object_id_key_hex": "<REDACTED_ZONE_OBJECT_ID_KEY_64_HEX>",
    "trusted_writer_keys_hex": ["<TRUSTED_WRITER_PUBLIC_KEY_64_HEX>"],
    "source_objects_dir": "/srv/fcp/canonical/slack/objects",
    "source_mac_key_hex": "<REDACTED_SOURCE_MAC_KEY_64_HEX>",
    "source_max_recovery_bytes": 67108864,
    "retain_replica": false,
    "max_store_bytes": 67108864
  }],
  "grants": [{
    "grant_id": "recover-slack-root",
    "direction": "export",
    "peer_node": "node-b",
    "scope": {
      "connector_id": "slack:chat:v1",
      "zone_id": "z:work",
      "instance_id": "inst-primary"
    },
    "root_object_id": "<TRUSTED_ROOT_OBJECT_ID_64_HEX>",
    "expires_at": "<FUTURE_EXPIRY_RFC3339_UTC>",
    "limits": {
      "max_objects": 128,
      "max_canonical_bytes": 1048576,
      "max_wire_bytes": 2097152
    }
  }]
}
```

`source_objects_dir` is an optional absolute path to existing durable objects.
The optional `source_mac_key_hex` must match that source's authenticated
envelopes; omit it or set it to `null` for a source written without a MAC.
Startup validates a read-only view and releases it. Each authorized export
that is absent from the paging cache opens a fresh bounded view of the same
source. State committed after host startup is therefore available without
restarting either host. The selected root, all required state objects, and
their referenced payloads must be present together in that view; incomplete
history fails the transfer and is not cached. Reads never acquire a second
writer, repair the WAL, or change source files. Restart the host to change
grants, expiry, writer pins, or source configuration.

A paged transfer uses one fully validated immutable export, retained in the
existing cache for at most 60 seconds. Later writes cannot splice new bytes
into its continuation pages. Every page still checks current grant and peer
authority. At most two source readers or captured source views are active
per service; excess uncached exports fail promptly. Disk recovery runs outside
the async executor. Cancellation does not release a reader's slot until its
worker exits, and a successful export keeps its slot until the view is dropped.

Startup and every fresh read charge the encoded snapshot and WAL together
against `source_max_recovery_bytes`, including historical records. The default
is 64 MiB; allowed values range from 1 byte through 1 GiB. Recovered live objects
must also fit `max_store_bytes`. Both limits apply to the entire source
directory, including objects outside the granted root. A source that grows past
either limit refuses fresh exports. Checkpoint its WAL through the owning
writer, or increase the configured limits and restart the donor. Only set
`source_max_recovery_bytes` on stores that specify a source directory.

Recipient `node-b`, importing the same root only from `node-a`:

```json
{
  "replica_root": "/srv/fcp/retained-state",
  "stores": [{
    "scope": {
      "connector_id": "slack:chat:v1",
      "zone_id": "z:work",
      "instance_id": "inst-primary"
    },
    "object_id_key_hex": "<REDACTED_ZONE_OBJECT_ID_KEY_64_HEX>",
    "trusted_writer_keys_hex": ["<TRUSTED_WRITER_PUBLIC_KEY_64_HEX>"],
    "source_objects_dir": null,
    "source_mac_key_hex": null,
    "retain_replica": true,
    "replica_max_recovery_bytes": 67108864,
    "max_store_bytes": 67108864
  }],
  "grants": [{
    "grant_id": "recover-slack-root",
    "direction": "import",
    "peer_node": "node-a",
    "scope": {
      "connector_id": "slack:chat:v1",
      "zone_id": "z:work",
      "instance_id": "inst-primary"
    },
    "root_object_id": "<TRUSTED_ROOT_OBJECT_ID_64_HEX>",
    "expires_at": "<FUTURE_EXPIRY_RFC3339_UTC>",
    "limits": {
      "max_objects": 128,
      "max_canonical_bytes": 1048576,
      "max_wire_bytes": 2097152
    }
  }]
}
```

Keep the grant ID, scope and root identical across these two configurations;
the direction and peer binding intentionally reverse. Each host enforces its
own expiry and limits. Omit `instance_id` on both hosts and the CLI only for
state that is explicitly instance-unscoped. A store requires at least one
trusted writer pin and a positive `max_store_bytes`. This bounds live objects
during donor and recipient recovery and is the retained store's write quota.
Each grant separately limits the objects and bytes permitted in a transfer.

`retain_replica: true` requires an absolute `replica_root`. The host retains
exclusive store ownership under
`<replica_root>/connector-state-replicas-v1/<scope-digest>/objects`, separate
from live connector state. Replica WAL records use a MAC key derived from the
configured zone object-ID key under the
`fcp.host.connector-state-replica.wal.v1` domain. When no source directory is
configured, explicit export grants can also serve this retained replica,
sharing the same backing store, append lock and cache invalidation state.
No connector process or local installation is required to retain a replica.

On recipient startup, `replica_max_recovery_bytes` limits the combined
encoded snapshot and WAL for each retained store. It defaults to 64 MiB and
accepts a positive byte count. The host verifies the durable envelopes and
object IDs while holding the exclusive writer lock. It may truncate an
incomplete final WAL append only after admitting the full input and validating
the preceding records. If a valid store outgrows its startup budget, raise
`replica_max_recovery_bytes` to cover the two file lengths before restarting.
If its live objects exceed `max_store_bytes`, raise that quota as well.

### Synchronize an Advancing State Scope

Use `--follow` when the recipient should discover and retain the donor's current
verified state without reconfiguring an immutable root for every change. Without
`--watch`, this is a one-shot operation. Each synchronization discovers one root,
downloads its authenticated singleton-writer history, and attempts one durable
import.
CRDT multi-writer replication is not supported by this transfer path. It does
not start a background polling service, activate a connector, acquire a writer
lease, or establish a mesh cutover guarantee.

Configure `follow_grants` separately from `grants`. An exact-root grant cannot
authorize discovery, and omitting `root_object_id` from an exact-root grant is
an error. Grant IDs must be unique across both arrays. A follow grant is broader
than an exact-root grant: it permits discovery and transfer of any retained,
verified historical root within the exact connector, zone and instance scope,
including direct exact-root requests without a preceding discovery.

Keep the stores and writer pins from the earlier examples. Add this grant on
the donor (`node-a`):

```json
{
  "follow_grants": [{
    "grant_id": "follow-slack-state",
    "direction": "export",
    "peer_node": "node-b",
    "scope": {
      "connector_id": "slack:chat:v1",
      "zone_id": "z:work",
      "instance_id": "inst-primary"
    },
    "expires_at": "<FUTURE_EXPIRY_RFC3339_UTC>",
    "limits": {
      "max_objects": 128,
      "max_canonical_bytes": 1048576,
      "max_wire_bytes": 2097152
    }
  }]
}
```

The recipient (`node-b`) needs an independent follow grant with the same ID,
scope and suitable limits, `"direction": "import"`, and `"peer_node": "node-a"`.
Each host enforces its own expiry. Both exact and follow grants may coexist;
omit `grants` or use an empty array for a follow-only deployment.

```bash
fwc --json --host https://node-b.example.invalid connector state pull \
  --follow \
  --connector slack:chat:v1 \
  --zone z:work \
  --instance inst-primary \
  --peer node-a \
  --grant follow-slack-state \
  --max-objects 128 \
  --max-canonical-bytes 1048576 \
  --max-wire-bytes 2097152 \
  --admin-token-file /run/secrets/node-b-admin-token
```

`--follow` cannot be combined with `--root`, `--fallback`, or
`--attempt-timeout-ms`. The recipient uses one pinned donor incarnation and one
60-second host budget across discovery, every page and import. A peer removal,
key or endpoint change, expired grant, conflicting history, or exhausted budget
refuses further work. Once durable write admission has occurred, a timeout can
leave the result uncertain; the CLI does not automatically retry.

Discovery validates a fresh, complete, bounded zone catalog. Every catalog
object and its canonical bytes count against the discovery limits, including
historical roots and unrelated objects in the same zone. These limits may
therefore need to exceed the size of the final transferred bundle. Oversized
catalogs fail before allocating an unrestricted ID list. Discovery verifies
writer signatures, the complete selected history, payload references and the
absence of competing committed roots; it does not use the canonical-root cache.
Unsupported store implementations refuse bounded discovery.

The protected host route remains
`POST /rpc/admin/connectors/<connector-id>/state/pull`. A follow request uses
an outer `sync` object containing `peer_node` and `request`. The inner request
contains `grant_id`, `scope`, and `limits`, using the same scope and limit fields
as the configured grant; it deliberately has no root ID.
The signed mesh discovery method is separate from exact-root export. Its reply
binds the precise request to one immutable root; subsequent source writes cannot
change the root or bytes of that transfer. A successful receipt identifies the
retained root and whether it advanced the recipient's canonical replica. It
does not claim that this root is still the donor's newest after the transfer.

### Inspect Retained State After an Uncertain Synchronization

If a follow response is lost, the recipient may have retained a root whose ID
never reached the operator. Use `--inspect --follow` to discover and verify the
recipient's retained head without starting another synchronization:

```bash
fwc --json --host https://node-b.example.invalid connector state pull \
  --inspect --follow \
  --connector slack:chat:v1 --zone z:work --instance inst-primary \
  --peer node-a --grant follow-slack-state \
  --max-objects 128 --max-canonical-bytes 1048576 --max-wire-bytes 2097152 \
  --admin-token-file /run/secrets/node-b-admin-token
```

This command needs the recipient's unexpired **import-follow** grant. The donor
ID selects that local authority; the donor is neither resolved nor contacted,
so the read works while the donor is unavailable. An exact-root grant cannot
authorize this discovery. `--root`, `--watch`, fallback donors, and per-attempt
recovery timeouts are incompatible with this mode.

The host takes a fresh bounded catalog observation, verifies the selected
root's full history, and returns `inspection.root_object_id` and validated
object/byte counts. Both the catalog and selected-history passes must fit the
requested limits independently; the counts describe the selected history,
not all catalog entries. Expiry, conflicting roots, corrupt or missing ancestry,
and exhausted limits cause an error. The read uses the same shared admission
limits and one 60-second host deadline as other state-transfer operations.

The CLI reports `mode: "inspect-follow"`, `read_only: true`, and either
`inspection_outcome: "verified"` or `"no-retained-root"`. A verified root is an
observed local replica head, not a claim about the donor's latest state, live
connector activation, storage durability, or mesh-wide replication. An earlier
admitted import can still advance the replica after this observation. Neither
result settles that import or authorizes an automatic retry.

The protected pull route accepts this command as
`{"inspect_follow": {"peer_node": "node-a", "request": {...}}}`. Its inner
request has the same grant, scope and limit fields as a follow synchronization,
with no root ID. The response binds those exact fields; it contains metadata
only, never state objects or payloads. Existing `--inspect --root <id>` remains
available when the immutable root ID is already known.

### Watch an Advancing Scope

Add `--watch` to `--follow` to keep a replica updated during a bounded foreground
run. The CLI performs one synchronization at a time against the selected host,
donor, grant and scope. It validates and flushes each successful receipt before
waiting and starting another synchronization. Each host request independently
pins its donor incarnation and freezes the root it discovers.

```bash
fwc --format ndjson --host https://node-b.example.invalid connector state pull \
  --follow --watch \
  --connector slack:chat:v1 --zone z:work --instance inst-primary \
  --peer node-a --grant follow-slack-state \
  --max-objects 128 --max-canonical-bytes 1048576 --max-wire-bytes 2097152 \
  --poll-interval-ms 1000 --max-syncs 100 --timeout-ms 300000 \
  --admin-token-file /run/secrets/node-b-admin-token
```

`--poll-interval-ms` defaults to **1,000 ms** and accepts **100–60,000 ms**.
`--max-syncs` defaults to **100 successful synchronizations** and accepts
**1–10,000**. Both options require `--watch`, which requires `--follow`.
The existing `--timeout-ms` is the watch's **single overall deadline**, including
host and credential resolution, requests and polling waits. It defaults to
**30,000 ms** and accepts at most **300,000 ms**. The watch ends when either its
successful synchronization limit or its original deadline is reached; a new
request never receives a fresh total budget.
If the deadline expires before any synchronization has completed, the command
reports a timeout. Expiry between confirmed synchronizations ends the watch
normally; expiry during a request leaves that attempt's outcome unconfirmed.

Watch emits flushed NDJSON directly. Use the default output format or
`--format ndjson`; buffered JSON, templates, extraction, sorting, column
selection and other buffered rendering transforms are incompatible.

| Record | Meaning |
|---|---|
| `start` | Selected watch settings; no replica import is implied. |
| `replica` | One validated successful receipt, including its retained root and whether the recipient published a newer canonical replica root. |
| `complete` | The synchronization limit or deadline was reached between confirmed attempts. |
| `error` | The watch stopped; inspect `transfer_outcome` and the last verified root before deciding on further work. |

`successful_syncs` counts confirmed synchronizations, including a root that was
already retained. `last_verified_root` is the last donor root confirmed retained;
it does not establish the current donor head, the recipient's canonical head,
connector activation, or writer authority. Every synchronization still verifies
the selected history even when the root has not changed, so choose a polling
interval and catalog limits appropriate for the store.

Any attempted HTTP error, disconnect, timeout, malformed receipt or binding
mismatch stops the watch with `transfer_outcome: "unknown"`. It never retries
that attempt or starts a later synchronization. A failure before dispatch uses
`"not-started"`. An interrupted watch does not resume automatically, and an
in-flight durable import may still finish. A broken output writer immediately
stops further requests without appending another frame after a partial write.
A blocked output writer must make progress before the command can return; the
original deadline is rechecked before another network request.

### Pull the Configured Root

Send the request to the **recipient** host. `--peer` names the configured donor
node, never an arbitrary URL. This example matches the narrower grants above:

```bash
fwc --json --host https://node-b.example.invalid connector state pull \
  --connector slack:chat:v1 \
  --zone z:work \
  --instance inst-primary \
  --peer node-a \
  --grant recover-slack-root \
  --root '<TRUSTED_ROOT_OBJECT_ID_64_HEX>' \
  --max-objects 128 \
  --max-canonical-bytes 1048576 \
  --max-wire-bytes 2097152 \
  --admin-token-file /run/secrets/node-b-admin-token
```

The admin secret belongs to the recipient and can alternatively come from
`FCP_HOST_ADMIN_BEARER_TOKEN`. The CLI sends it to the recipient's protected
owner-zone route, `POST /rpc/admin/connectors/{connector_id}/state/pull`, and
does not forward it to the donor. It follows no redirects and performs no
automatic retries.

CLI defaults are 4096 objects, 4194304 canonical bytes, and 4194304 wire bytes.
All three requested limits must fit both grants, so specify narrower limits
when the grants are smaller. Objects include the root, every state in its
ancestry, and every distinct referenced payload; canonical bytes include
object headers and bodies; wire bytes cover the complete inner JSON export
response. These are separate limits, and JSON encoding can exceed the
canonical byte count.

The client deadline defaults to 30 seconds (`--timeout-ms 30000`, maximum
300000); each host transfer handler has a 60-second deadline. A timeout or
disconnected response leaves publication unconfirmed: an already admitted
durable write can still finish. Grant expiry and continuous peer authority are
checked again before publication admission, but cannot undo that admitted
write.

A successful response reports the exact donor, grant, scope and root, resource
counts, and `replica_only: true`. `replica_root_published: true` means a newer
comparable root was published in the retained replica. `false` means a
duplicate or older comparable root was verified without replacing its current
root; the requested root is not a claim about the replica's current head.
Conflicting branches are rejected.

Payload transfer follows `header.refs` from authenticated signed state objects
and then transitively from their referenced objects. Shared objects count once.
Each object must have a valid zone-keyed content ID in the granted zone;
foreign-zone references, missing dependencies, unrelated extra objects, and
reference paths deeper than 64 payload objects are rejected. Extra references
on the unsigned root cannot expand transfer authority. Encrypted payloads remain
opaque: replication validates and retains their exact bytes without decrypting
them or inferring plaintext state from them.

The recipient validates the entire bundle before changing storage. It retains
payloads and signed state objects before publishing the selected root, using
its own retention policy. A failed or cancelled transfer can leave verified
dependencies behind without publishing a new root. Inspection and export use
the same dependency traversal and resource accounting, so a root with missing
payloads cannot be reported as a complete retained replica.

The operation excludes state lease references, connector snapshots, and other
canonical state histories. It does not discover unreferenced execution results
or receipts, grant lease authority, activate live connector state, resolve
uncertain invocations, or resume execution. Its metadata also makes no
mesh-wide availability or freshness
claim.

## Rollback

Rollback is an operational routing choice, not a data deletion operation.

1. Keep `FCP_TRUTH_PRECEDENCE_DEFAULT=v1` or unset the variable so the host uses
   the host-first path.
2. Run:

   ```bash
   fwc connector state explain --connector <id> --json
   ```

3. Confirm `canonical_storage` is `local` or `both` before relying on local
   files for incident recovery.
4. Do not remove mesh objects, cache directories, or `.fcp-cache-only` markers
   during rollback. They are evidence and recovery inputs.

If rollback is needed because a mesh write path is unhealthy, leave the
`fcp-store` object chain intact and switch reads to the host-first cache path
until canonical mesh reads are healthy again.

## Recovery

1. Capture current state:

   ```bash
   fwc connector state explain --connector <id> --json
   ```

   Preserve `schema_version`, `canonical_storage`, `local_cache_present`,
   `local_cache_path`, `local_cache_marker_present`, `cache_marker.present`,
   `last_canonical_seq`, and any `warnings`.

2. If `canonical_storage` is `mesh`, inspect the latest root and snapshot with
   the host or fcp-store diagnostic surface that owns the deployment. The
   recovered head sequence must be at least the last committed sequence that the
   connector acknowledged.

3. If `canonical_storage` is `local`, treat the local path as host-first
   canonical only until the host writes cache markers and proves fcp-store
   replication. Do not edit the file while a connector process is running.

4. If both cache and mesh are unavailable, fail closed. The caller should see a
   typed `ConnectorStateError::StorageUnavailable` or host-level
   connector-state unavailable error rather than stale state.

5. After recovery, run the explain command again and compare
   `last_canonical_seq` and cache marker evidence against the incident snapshot.

## Common Failures

| Symptom | Likely cause | Fix |
|---------|--------------|-----|
| `canonical_storage = "local"` with no `.fcp-cache-only` marker. | The host has not migrated this connector's state directory to cache-only semantics. | Keep using the host-first path and do not claim mesh-native state recovery for this connector yet. |
| `local_cache_marker_present = false` or `zone.local_cache_marker_present = false` but the path is under `<connector-id>/cache`. | Host cache directory creation was interrupted or the operator inspected a manually created path. | Re-run the host startup path that prepares connector state directories; do not hand-create authority markers in production. |
| `ConnectorStateError::StorageUnavailable`. | The fcp-store object layer is unreachable, missing the referenced object, or failed a storage operation. | Keep local cache reads read-only, restore object-store availability, then re-run `fwc connector state explain --connector <id> --json`. |
| `ConnectorStateError::MalformedState`. | A stored object has invalid canonical CBOR, mismatched connector or zone identity, invalid prev-pointer, or a body/header content-id mismatch. | Quarantine the bad object through the object-store recovery process and restore from the latest valid `ConnectorStateSnapshot`. |
| `ConnectorStateError::SnapshotUnavailable`. | The root references a missing head, no state head exists, or a newly emitted snapshot cannot be reloaded. | Stop compaction, inspect root refs, and restore the latest valid snapshot before resuming writes. |
| `ConnectorStateError::SubscribeUnavailable`. | The change stream lagged or the publisher closed, so a host cache may not have observed all updates. | Drop the local cache view and force the next read through canonical fcp-store before accepting connector output. |

## Verification

For a focused runbook-facing check after changing this surface:

```bash
rch exec -- cargo fmt -p fwc -p fcp-store -- --check
rch exec -- env CARGO_TARGET_DIR=/tmp/fcp-connector-state-runbook-rch CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0 cargo test -p fwc connector_state_explain --bin fwc -- --nocapture
rch exec -- env CARGO_TARGET_DIR=/tmp/fcp-connector-state-runbook-rch CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0 cargo test -p fcp-store connector_state --lib -- --nocapture
```

When host cache invalidation changes, add the host E2E lane required by the bead:

```bash
rch exec -- env CARGO_TARGET_DIR=/tmp/fcp-connector-state-host-e2e-rch CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0 cargo test -p fcp-host connector_state --tests -- --nocapture
```

Use `git diff --check -- docs/runbooks/connector_state_externalization.md` for
the documentation-only slice.

## Redacted Log Examples

```json
{"event_type":"fcp.connector_state.read","bead_id":"flywheel_connectors-hr0rr.2.2","actor":"host","redaction_scope":"public","correlation_id":"state-read-20260510T130000Z","timestamp":"2026-05-10T13:00:00.000Z","connector_id":"github","zone_id":"z:work","operation":"read","result":"hit","latency_seconds":0.0008,"metric_name":"fcp_connector_state_latency_seconds"}
```

```json
{"event_type":"fcp.connector_state.fall_through","bead_id":"flywheel_connectors-hr0rr.2.2","actor":"host","redaction_scope":"public","correlation_id":"state-read-20260510T130001Z","timestamp":"2026-05-10T13:00:01.000Z","connector_id":"github","zone_id":"z:work","local_cache_marker_present":true,"cache_result":"miss","canonical_storage":"mesh","result":"fcp-store-read","metric_name":"fcp_connector_state_fall_through_total"}
```

```json
{"event_type":"fcp.connector_state.snapshot","bead_id":"flywheel_connectors-hr0rr.2.2","actor":"host","redaction_scope":"public","correlation_id":"state-snapshot-20260510T130002Z","timestamp":"2026-05-10T13:00:02.000Z","connector_id":"github","zone_id":"z:work","operation":"snapshot","result":"emitted","covers_seq":1000,"snapshot_reason":"entry-threshold","metric_name":"fcp_connector_state_latency_seconds"}
```

Do not log state CBOR, capability tokens, connector credentials, raw local file
contents, principal private data, or provider response bodies. When an
identifier would expose sensitive data, log a SHA-256 value with a `_hash`
suffix instead.
