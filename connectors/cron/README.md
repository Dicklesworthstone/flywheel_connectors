# Cron Connector V3 Contract

> **Status**: runtime contract documented; manifest/runtime drift documented
> **Bead**: `flywheel_connectors-4kw5f.12`
> **Parent**: `flywheel_connectors-4kw5f`
> **Verification script**: none tracked; use the commands below

## Purpose

This document fixes the operator-facing contract for `fcp.cron`. The connector exposes the scheduling surface implemented in this crate: schedule creation, schedule listing, occurrence queries, schedule deletion, manual trigger recording, and execution-history listing.

The connector maintains a bounded catalog on the local node. Operators can keep the catalog in memory or persist it in SQLite. Triggering a schedule records an execution for later inspection.

## Predicting schedule times

`cron.schedules.occurrences` returns the UTC minutes a stored, enabled schedule matches. Sign the request with `cron.schedules.read` for `cron:schedule:{schedule_id}`. Supply an exclusive RFC 3339 `after` and, optionally, an inclusive `through`. The default page size is 10 and `limit` accepts 1–100. Pass the last returned timestamp as the next `after` to continue. Disabled schedules return an empty array. A query leaves trigger history untouched.

Set `include_schedule: true` to include the exact stored `schedule` object with
the occurrence page. Both are read under the same catalog lock. This lets a
consumer pin the expression, target metadata, payload, enabled flag, and
identity without racing a second catalog query. The default response omits that
object, and the signed response-byte allowance still applies to the whole reply.

For example, with `0 9 * * MON-FRI`, the window from `2026-01-01T09:00:00Z` through `2026-01-05T09:00:00Z` includes Friday January 2 and Monday January 5 at 09:00 UTC. Offset timestamps are normalized to UTC. When day-of-month and weekday both begin with a restriction, either can match. When either begins with a wildcard, both must match.

## Executing scheduled rules

`cron.schedules.update` edits an existing schedule by ID. It accepts a write
grant scoped to `cron:schedule:{schedule_id}`. Read the current revision from
the schedule list or an occurrence response with `include_schedule: true`. An
omitted revision means zero. For example, to change the timing of an unedited
schedule, send `{"schedule_id":"sched_abc123","expected_revision":0,"changes":{"expression":"0 9 * * MON-FRI"}}`.

The edit preserves the ID, creation time, list position, and execution history.
Omitted fields keep their values. Set `payload` to `null` to clear it, or
`enabled` to `false` to stop reporting occurrences. A real change advances
the revision. A stale revision returns a conflict. Existing rule consumers
pin the exact definition and stop on a revision change, even if the old timing
is later restored. Start a new consumer with an explicit `--after` for the
edited schedule. Manual trigger recording remains available on disabled schedules.

The [scheduled rule runner](../../README.md#scheduled-rules-from-cron) connects
this occurrence API to actual host-admitted actions. `fwc rules schedule`
processes one bounded due page; `fwc rules watch schedule` polls in a bounded
foreground session. The consumer stores its cursor, pins the exact schedule and
selected rules, catches up oldest due occurrences first, and retains uncertain
actions for reconciliation before progress can advance.

Each rule uses the exact Cron source connector and event type `cron.schedule.due`.
The source read capability is independent of each action's credentials and lease.
The stored `target_operation` and `payload` are event data; execution comes from
the registered rule action and normal host admission. Source reads never call
`cron.trigger`. Inspect the rules action journal for scheduled execution evidence;
`cron.executions.list` retains its manual-trigger meaning.

## Current Runtime Snapshot

The current crate exposes these operations:

- `cron.schedules.list`
- `cron.schedules.occurrences`
- `cron.schedules.create`
- `cron.schedules.update`
- `cron.schedules.delete`
- `cron.trigger`
- `cron.executions.list`

Important runtime truths the contract preserves:

- Package and binary name are `fcp-cron`.
- Runtime connector ID is `fcp.cron`. The manifest declares native execution. After handshake, `health.details.instance_id` identifies the process to which the host binds its tokens.
- Manifest connector ID is `fcp.cron`.
- The embedded manifest declares the BLAKE3 interface hash validated at configuration.
- Runtime manifest proof computes a SHA-256 hash over `manifest.toml`.
- Runtime configuration accepts a typed provisioning policy under `state_store` and `clock`.
- Default state store backend is `memory`.
- Default `max_schedules` is `10000`.
- Default `max_executions` is `100000`.
- Default `persist_to_disk` is `false`.
- Selecting `sqlite` enables persistence. Explicit `persist_to_disk` settings must agree with the selected backend.
- Configured `max_schedules` must be in `1..=100000`.
- Configured `max_executions` must be in `1..=1000000`.
- Creating a schedule at capacity returns `ResourceExhausted`. Deleting a schedule frees its slot.
- Execution history retains the newest `max_executions` records across all schedules. A smaller history limit takes effect immediately. Reconfiguration rejects a schedule limit below the current schedule count and preserves the previous policy and history on failure.
- Default clock source is `system_utc`.
- Default timezone is `UTC`.
- Default `max_clock_skew_seconds` is `30`; configured values above `300` are rejected.
- Timezone is normalized to uppercase and must be `UTC`.
- `configure` marks the connector configured.
- `handshake` requires prior configuration, negotiates declared operation capabilities in `z:work`, and returns the manifest hash and fresh instance ID.
- `invoke` requires the connector to be configured and handshaken through `base.check_ready()`.
- `invoke` accepts the canonical FCP envelope with `operation`, `id`, `zone_id`, `connector_id`, `lease_seq`, and a signed `capability_token`.
- The connector returns a correlated `InvokeResponse` carrying the authorized resource URI. The native process uses bounded JSONL frames and flushes a successful shutdown acknowledgement before exit.
- `simulate` checks the operation schema, session authority, resource scope and catalog state without consuming a call or changing the catalog.
- `cron.schedules.create` validates minutes (0–59), hours (0–23), days of month (1–31), months (1–12), and weekdays (0–7, Sunday at either end). Fields accept comma-separated values, ascending ranges, wildcards, and positive steps on ranges and wildcards. Months and weekdays also accept three-letter English names regardless of case.
- `cron.schedules.create` rejects duplicate schedule names.
- `cron.schedules.create` generates `sched_<uuid>` IDs and stores schedules in the configured catalog.
- `cron.schedules.delete` removes the schedule record and returns `{}`.
- `cron.trigger` verifies that the schedule exists, generates an `exec_<uuid>` record, stores status `triggered`, and returns the execution ID.
- `cron.trigger` does not dispatch or invoke the stored `target_operation`.
- `cron.executions.list` returns most recent execution records first.
- `cron.executions.list` defaults to limit `50` and caps requested limits at `100`.
- Shutdown, reconfiguration and replacement handshakes invalidate the previous instance binding. Unmanaged SQLite instances release their writer lock on shutdown; managed checkpoint deployments retain it until process exit and cannot reopen admission after stopping.

## Recovering a local catalog after restart

The default configuration `{}` keeps records in process memory. With the native `fcp-host`, selecting SQLite creates a private catalog directory at `<host-state-root>/fcp.cron/local/z_work`. The host passes this path to Cron through `FCP_CONNECTOR_STATE`. To use an existing catalog at another location, set `env.FCP_CONNECTOR_STATE` in Cron’s inventory entry to its absolute directory. For standalone launches, create a private writable directory and set `FCP_CONNECTOR_STATE` in the child environment. Configure SQLite with the following object.

```json
{
  "state_store": {
    "backend": "sqlite",
    "persist_to_disk": true,
    "max_schedules": 10000,
    "max_executions": 100000
  }
}
```

The connector opens `cron.sqlite3` in that directory and holds exclusive access while the durable catalog is active. Keep the directory on a local filesystem with working SQLite locks. A second process attempting to open the same catalog receives a configuration error. After the owner exits, start the replacement with the same directory and configuration and complete a fresh handshake. Issue tokens for the replacement instance. Select the durable backend before writing the first schedule. Switching a populated memory catalog to SQLite is refused; changing an active SQLite catalog's directory or selecting memory requires shutdown.

SQLite retains schedule IDs, expressions, enabled flags, payloads, creation timestamps, execution history, and the highest admitted lease sequence. A replacement rejects an older sequence, even when the newer sequence came from a read. Once the connector admits a higher lease, a subsequent operation or response-settlement failure leaves that fence in force. A mutation rejected during validation or response settlement leaves its proposed edit unpublished. A storage failure can instead leave the commit outcome uncertain. When health reports that the catalog requires recovery, reconfigure to reload the database, complete a fresh handshake, and inspect the records before retrying a create or trigger.

SQLite also enforces a 256 KiB serialized limit per record and a 32 MiB weighted limit for the catalog loaded on restart. Nested payloads with many JSON values consume more of that budget than a single string of the same length. A write can reach either bound before the configured record count. When a write exceeds either limit, the existing records remain available and the connector can accept a smaller edit immediately. SQLite also caps database pages at 512 MiB.

Trigger records survive deletion of the source schedule and age out under the execution retention limit. Lowering that limit trims the oldest entries. Reopening with a larger limit cannot restore entries already trimmed. A failed configuration leaves the committed catalog intact. An unreadable, empty, or incompatible existing database makes configuration fail. Preserve the file for diagnosis. The connector initializes a catalog only when it creates the database file itself.

## Checkpointed restart and disable/enable

SQLite-backed Cron implements the host's [native checkpoint handoff](../../docs/connector-checkpoint-handoff.md). This supports local restart, disable, enable, and uninstall under the generic host lifecycle API. Use the same executable, admitted singleton-writer manifest, work zone, state directory, and configuration throughout the handoff. The host requires Linux native execution, an executable SHA-256 pin, persistent lifecycle state, and the remaining prerequisites in that guide.

Opt in at initial deployment by adding `FCP_HOST_NATIVE_CHECKPOINT_PROTOCOL=fcp.checkpoint.v1` to the managed connector environment and selecting `state_store.backend="sqlite"`. Keep an explicit absolute `FCP_CONNECTOR_STATE` directory. The host supplies the reserved deployment-digest and restore-ID variables; do not set those variables in managed configuration.

The checkpoint contains a catalog UUID, revision, lease high-water mark, record counts, a SHA-256 commitment to the ordered stored records, and the normalized provisioning policy. Schedule names, payloads, operation targets, IDs, and history remain in SQLite. Checkpoint size therefore does not grow with catalog contents. Existing version-1 databases receive a transactional version-2 identity upgrade on ordinary open; a restore candidate requires an already provisioned version-2 catalog and cannot initialize or migrate one.

Checkpointing closes invoke and simulation admission and retains the exclusive SQLite writer. Retrying the same custody request returns the same checkpoint; another custody identity is refused. Configure and handshake cannot reopen a quiesced instance. A managed shutdown retains its writer until the exact process exits.

A replacement starts in `awaiting_restore` and cannot admit calls or advance a lease. Its configuration cannot trim retained history. Restore verifies the exact pinned checkpoint, fresh handshake instance, normalized policy, and catalog frontier before returning a paused receipt. Changed, replaced, or older catalog state is refused without restoring old records over it. The receipt does not authorize operations: new instance-bound capabilities and normal host admission are still required. A restored process can subsequently produce another checkpoint.

Health retains the canonical instance identity needed by the host and reports `details.native_checkpoint` as `active`, `quiesced`, `awaiting_restore`, `restored_paused`, `stopped`, or `unmanaged`. After a failed handoff, inspect host lifecycle custody and preserve the database. Do not remove state to make a failed restore appear fresh. Changing deployments, cross-node migration, timer execution, and target-operation dispatch remain separate features.

## Drift Visible In This Checkout

This README documents the runtime truth and keeps current drift visible:

- SQLite persists the schedule and execution records exposed by the runtime. The timestamp on an execution records a manual trigger.
- `cron.trigger` currently records a local execution only; it does not invoke `target_operation`.
- `target_operation` is stored as provided and is not resolved, invoked, or capability-checked.
- Memory-mode schedules and executions can survive a same-process work-zone reconfiguration.
- There is no dedicated tracked verification shell script for this connector.

The connector subprocess does not poll a clock or dispatch target operations.
The CLI's scheduled rule runner supplies bounded foreground polling and guarded
action execution through the selected host.

## First-Slice Scope

The current Cron README slice documents the existing runtime surface:

- provisioning policy parsing and validation
- memory and SQLite schedule and execution catalogs
- schedule list/create/delete operations
- manual trigger record creation
- execution-history filtering and limits
- readiness, doctor, health, self-check, introspection, simulation, and shutdown behavior
- runtime/manifest drift that operators must not infer past

## Auth And Scope Boundary

- The host supplies the handshake key over the private control channel.
- Home zone: `z:work`.
- Allowed source zones: `z:owner`, `z:private`, and `z:work`.
- Allowed target zone: `z:work`.
- Forbidden zones: `z:public` and `z:community`.
- Required manifest capability is `storage.state`.
- Optional manifest capabilities are `network.dns`, `network.egress`, `cron.executions.read`, `cron.schedules.write`, and `cron.schedules.read`.
- Forbidden manifest capabilities are `system.exec`, `network.listen`, `media.upload`, and `media.download`.
- Runtime capability metadata:
  - `cron.schedules.read` gates schedule listing and per-schedule occurrence queries.
  - `cron.schedules.write` gates create, delete, and trigger in introspection metadata.
  - `cron.executions.read` gates execution listing in introspection metadata.
- Invoke and simulate verify the signed operation, zone, instance and resource scope.
- Cron data can include operation IDs, static payloads, schedule names, trigger times, and execution history. Treat live output as work-zone operational data.

## Network And Runtime Invariants

- Runtime operations do not perform provider egress in this slice.
- Manifest operation network constraints use placeholder local host `localhost.localdomain`.
- Manifest operation port is `443`.
- Manifest operation policy denies tailnet ranges but does not deny localhost, private ranges, or IP literals.
- Manifest operation policy does not require SNI or host canonicalization.
- Manifest connect timeout is `5000 ms`.
- Manifest total timeout is `10000 ms` for schedule list/create/delete and execution list.
- Manifest total timeout is `30000 ms` for manual trigger.
- Manifest maximum response bytes are `1048576` for schedule write/list and trigger, and `10485760` for execution listing.
- Sandbox profile is `strict`, with `128 MB` memory, `25%` CPU, `120000 ms` wall-clock timeout, read-only `/usr` and `/lib`, writable `$CONNECTOR_STATE`, no exec, and no ptrace.
- The connector does not open inbound sockets.
- The connector does not spawn or execute scheduled target operations.

## Capability Families

| Capability | Purpose |
|-----------|---------|
| `cron.schedules.read` | List configured schedules. |
| `cron.schedules.write` | Create schedules, delete schedules, and record manual triggers. |
| `cron.executions.read` | List retained execution records. |
| `storage.state` | Manifest-required capability for connector state. |

## Operation Inventory

| Operation | Runtime shape | Capability metadata | SafetyTier | RiskLevel | Idempotency | Rationale |
|-----------|---------------|---------------------|------------|-----------|-------------|-----------|
| `cron.schedules.list` | local read | `cron.schedules.read` | `Safe` | `Low` | `Strict` | Returns configured schedules in insertion order, including disabled schedules. Supports bounded pages and an ID-only view. |
| `cron.schedules.create` | local write | `cron.schedules.write` | `Risky` | `Medium` | `Strict` | Adds a catalog schedule with `name`, `expression`, `target_operation`, optional `payload`, and optional `enabled`. |
| `cron.schedules.delete` | local write | `cron.schedules.write` | `Dangerous` | `High` | `Strict` | Removes one schedule by `schedule_id`. |
| `cron.trigger` | local write | `cron.schedules.write` | `Risky` | `Medium` | `None` | Appends an execution record with status `triggered`; it does not dispatch the target operation. |
| `cron.executions.list` | local read | `cron.executions.read` | `Safe` | `Low` | `Strict` | Lists execution records, optionally filtered by `schedule_id`, most recent first. |

## Paging through schedules

`cron.schedules.list` with `{}` returns the existing `{"schedules":[...]}` result, including full payloads, when the complete response fits the signed allowance and the connector's 16 MiB limit. To enumerate a larger catalog, request a page.

```json
{"limit": 50, "view": "full"}
```

Follow the returned `next_cursor` with the same view until the field is absent. A page may end before the requested row count to keep its complete correlated FCP response within 1 MiB and the remaining signed byte allowance.

```json
{"limit": 50, "view": "full", "cursor": "sched_<last-returned-id>"}
```

The row limit is 1–100. A cursor or `"view":"ids"` without a limit uses 100. Each ID-only row has the shape `{"id":"sched_..."}`, so callers can enumerate schedules even when one full payload exceeds a page. A small `max_bytes` grant also pays for the request, response ID, and resource URI. If the first row and its continuation cannot fit, request the ID-only view or use a grant with more bytes; reducing the row count alone cannot make that row smaller.

The cursor is the ID of the last included schedule. A subsequent page starts immediately after that record in the live catalog. Inserts appear at the end, including between requests. Deleted rows disappear. If the cursor itself was deleted or is unknown, the connector returns a validation error and the caller can restart from the first page. All pages require the catalog-wide `cron:schedules` resource.

## Resource URIs

Schedule creation and unfiltered schedule listing require `cron:schedules`. Delete, trigger and filtered execution history use `cron:schedule:<schedule_id>`. Unfiltered execution history uses `cron:executions`. The host enforces approvals and singleton placement before dispatch. The connector rejects stale lease sequences and meters signed calls and message bytes.

Target operations and payloads remain inert catalog data. A cron capability grants access to the local catalog.

## Explicit Non-Goals

The current implementation does not include:

- cross-node replication or migration of the local SQLite catalog
- autonomous clock polling inside the connector subprocess
- implicit dispatch of the stored `target_operation` without a registered rule
- distributed leader election, shard placement, or mesh-wide singleton enforcement
- retry policy, backoff policy, failure classification, or completion status transitions
- cron timezone support beyond UTC
- full cron grammar validation
- inbound webhooks or external event triggers

These are excluded on purpose:

- Scheduling creates side effects only after a dispatch contract exists.
- Cross-node handoff needs a separate custody and fencing contract.
- Target-operation dispatch needs capability enforcement and audit boundaries before it can be safe.

## Readiness And Verification Surface

`doctor()`, `health()`, `self_check()`, `simulate()`, and `introspect()` are part of the public closeout contract. They surface:

- configured and handshaken state
- session ID and runtime manifest hash
- provisioning policy values for state store and clock
- current schedule and execution counts for the selected backend
- request and error counters
- operation metadata with capability, risk, safety tier, idempotency, schemas, and hints
- signed preflight results with correlated IDs and denial reasons

The deterministic integration evidence is anchored on connector-local tests covering:

- lifecycle, default configuration, custom provisioning, conflicting backend settings, rejected non-UTC clock policy, handshake before configure, shutdown, self-check, doctor, and introspection behavior
- schedule create/list/delete behavior, duplicate-name rejection, basic expression rejection, and not-found errors
- process restart, writer exclusion, lease recovery, retention and refused mutations for SQLite
- stable checkpoint custody, exact catalog/policy validation, fresh-instance restore, and writer retention through process exit
- manual trigger record creation and schedule existence checks
- execution-list filtering, default limit, maximum limit cap, and reverse chronological ordering
- request-shape errors for unsigned envelopes and missing or unknown `operation`
- drift-sensitive assertions for operation count and metadata

## Source Notes

- `connectors/cron/src/connector.rs` defines provisioning policy parsing, lifecycle handlers, health, doctor, self-check, introspection, simulation, operation dispatch and catalog updates.
- `connectors/cron/src/types.rs` defines schedule and execution records plus the current basic cron-expression validator.
- `connectors/cron/src/error.rs` defines connector error classes and FCP error conversion.
- `connectors/cron/src/main.rs` maps FCP methods to connector handlers.
- `connectors/cron/manifest.toml` defines the operation catalog, network constraints, sandbox boundary, zone policy, capability families, and rate-limit pools.
- `connectors/cron/tests/integration.rs` covers deterministic runtime behavior and contract assertions.

## Verification Bundle

There is no dedicated tracked `scripts/e2e/cron_connector_verification.sh` bundle in this checkout. The closeout surface is the crate-local test suite plus direct `rch` proof commands.

The verification surface captures:

- runtime operation inventory and policy metadata
- lifecycle, provisioning, health, doctor, self-check, shutdown, and simulation behavior
- local schedule and execution catalog behavior
- basic expression validation and request-shape errors
- formatting, check, test, and clippy proof through `rch`
- UBS on changed files before commit

## Operator Guidance

**Prerequisites**:

- Use this connector as a local schedule catalog unless and until a dispatch contract is implemented.
- Reopen the same state directory to recover a SQLite catalog after restart. Memory-mode records last for the lifetime of their process.
- Do not assume `cron.trigger` invokes the schedule's `target_operation`.

**Redaction rules**:

- Redact schedule names when sensitive, target operation IDs that reveal private workflow topology, static payloads, execution IDs, schedule IDs, timestamps when sensitive, and provider-style error bodies if future dispatch is added.
- Verification output should use operation IDs, counts, status classes, request-shape summaries, and limit behavior rather than full payload bodies.

**Common remediation**:

- For SQLite configuration failures, check the host-provided state directory, filesystem permissions, and whether another process already owns the database. The clock policy accepts `system_utc` and `UTC`.
- If schedule creation fails, provide all required fields: `name`, `expression`, and `target_operation`.
- If expression validation rejects input, check the five field ranges, list separators, and step values. For example, `*/15 9-17 * * MON-FRI` is valid.
- If duplicate-name rejection fires, list schedules and choose a unique schedule name.
- If trigger fails, verify the schedule ID exists; schedule names are not accepted for trigger/delete.
- If execution listing returns fewer records than expected, check `schedule_id` filtering and the `100` record limit cap.

**Rerun commands**:

- `rch exec -- env CARGO_TARGET_DIR=/tmp/fcp-cron-readme cargo check -p fcp-cron --all-targets`
- `rch exec -- env CARGO_TARGET_DIR=/tmp/fcp-cron-readme cargo test -p fcp-cron --tests -- --nocapture`
- `rch exec -- cargo test -p fcp-cron --lib connector::handoff::tests`
- `rch exec -- cargo test -p fcp-cron --test integration native_checkpoint -- --test-threads=1`
- `rch exec -- env CARGO_TARGET_DIR=/tmp/fcp-cron-readme cargo clippy -p fcp-cron --all-targets --no-deps -- -D warnings`
- `ubs connectors/cron/README.md`
