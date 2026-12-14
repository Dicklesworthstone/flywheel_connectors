# Mesh Cutover Gates Configuration

> Bead: `flywheel_connectors-hr0rr.2.1`

`fwc mesh cutover-gates --json` is the operator-facing guardrail for deciding
whether the Mesh-Native Architecture README row can graduate beyond
`STEADY-STATE TARGET (NOT YET OPERATIONAL)`. Graduation requires every gate to
be `green`. `skip` is not a failure, but it is not a pass.

## Defaults

The CLI uses these defaults when no host configuration is available:

| Setting | Default | CLI flag | Meaning |
|---------|---------|----------|---------|
| `min_connectors_with_mesh_replicas` | `3` | `--min-connectors` | Minimum connector count that must satisfy connector-level gates. |
| `min_replica_count` | `2` | `--replica-count` | Minimum mesh replica count per connector or state object. |
| `max_state_replication_staleness_secs` | `60` | `--state-staleness-seconds` | Maximum age for lifecycle state replication evidence. |
| `max_audit_checkpoint_staleness_secs` | `60` | `--audit-staleness-seconds` | Maximum age for audit quorum checkpoint evidence. |
| `min_policy_peer_count` | `2` | `--policy-peer-count` | Minimum mesh peers that must hold verified policy bundles. |

The `60s` staleness budget is four times the default `15s` gossip interval.
It is intentionally small enough to catch stalled replication while allowing
one missed gossip interval before a gate turns non-green.

## Host Config Shape

The CLI accepts the following TOML shape through `--config`.

```toml
[mesh.cutover_gates]
min_connectors_with_mesh_replicas = 3
min_replica_count = 2
max_state_replication_staleness_secs = 60
max_audit_checkpoint_staleness_secs = 60
min_policy_peer_count = 2

[mesh.cutover_gates.zone_overrides."z:owner"]
min_connectors_with_mesh_replicas = 1
max_state_replication_staleness_secs = 30

[mesh.cutover_gates.zone_overrides."z:community"]
min_connectors_with_mesh_replicas = 5
max_state_replication_staleness_secs = 120
```

Zone overrides exist because private owner zones and broad community zones have
different operational SLOs. A zone override may tighten or relax only the fields
that differ from the global defaults.

## Status Semantics

| Status | Meaning | README graduation impact |
|--------|---------|--------------------------|
| `green` | The predicate was evaluated from direct live telemetry and met its target. | Counts as a pass. |
| `red` | The predicate was evaluated from direct live telemetry and missed its target. | Blocks graduation. |
| `skip` | The predicate could not be evaluated because dependent live infrastructure or telemetry is unavailable. | Blocks graduation. |

The evaluator must not infer green from proxy signals such as README wording,
the presence of mesh crates, unit tests for mesh internals, or host-first status
without mesh placement and replication fields.

## Operator Commands

```bash
fwc mesh cutover-gates --json
fwc --host "$FCP_HOST" mesh cutover-gates --json
fwc mesh cutover-gates --config /etc/fcp-host/config.toml --zone z:community --json
fwc mesh cutover-gates --min-connectors 5 --replica-count 3 --json
fwc mesh explain-availability github --host "$FCP_HOST" --json
```

### Live executable placement

To count retained connector images across the mesh, use an owner credential and a selected host.

```bash
fwc --json --host https://node-a.example.net mesh cutover-gates \
  --admin-token-file /run/secrets/fcp-host-owner \
  --zone z:work --min-connectors 3 --replica-count 2
```

With `FCP_HOST_ADMIN_BEARER_TOKEN` in the environment, select the same read with `--live-placement`. The CLI sends the credential only to the protected `GET /rpc/admin/mesh/cutover-gates` route. HTTPS, literal loopback HTTP, and Unix sockets are supported. The public route continues to serve its inexpensive compatibility snapshot.

Each eligible Linux native executable or WASI component contributes the SHA-256 digest of its retained bytes. The selected host compares its local observations with peer advertisements signed within the previous 60 seconds under current mesh membership. It counts a connector once when the same image is present on enough distinct signing identities in a common zone. At least two holders are required even when the requested replica threshold is one. A scoped query counts the selected zone. An unscoped query still requires the holders of each image to share a zone.

The report gives the number of qualifying connectors and the largest matching holder count. Green requires the requested connector count and at least three observed nodes. A complete observation below target is red. An incomplete observation below target is skipped, for example when a peer is unreachable or its advertised connector lacks a retained-image digest. Executable placement is independent of lifecycle-state durability, audit checkpoints, and policy distribution. Each has its own gate.

### Live lifecycle replication

Select a recipient with a retained replica store and matching import and export
follow grants on the recipient and donors. Query that same recipient before and
after a normal state advance and synchronization.

```bash
fwc --json --host https://node-a.example.net mesh cutover-gates \
  --live-replication --zone z:work --state-staleness-seconds 60 \
  --admin-token-file /run/secrets/fcp-host-owner
```

This also measures placement. Only `--live-replication` requests state comparisons.
The host reads the retained singleton history and asks each authorized donor
for its current root over signed mesh discovery. It never imports or activates
state during this check. Exact-root grants cannot authorize discovery.

The first match establishes a baseline. Each subsequent match must descend
from the previous signed tip. The reported age is an upper bound measured from
the start of the observation preceding a sequence increase. Repeated reads of
an unchanged tip do not refresh the advance. Sample more often than the
freshness limit. After a host restart or membership update, establish a new
baseline. A missed observation window can require another advance.

Each qualifying group needs a common connector, instance, zone and root on
the recipient and enough distinct donors. A connector counts once. The gate
also requires three observed nodes across matching histories. The report gives
the lowest qualifying sequence and largest age, without exposing root IDs or
grant identifiers. It measures retained history, independent of activation,
lease ownership and provider availability.

The host compares up to 32 active import-follow grants in the selected zone
with a three-second limit per comparison and twelve seconds total. Larger
sets, unavailable authority, concurrent measurements or an exhausted total
budget yield `skip`. Incomplete evidence can establish a positive lower bound.
A negative result requires a complete observation.

### Audit witnesses

Use a durable host lifecycle store. Its adjacent journal adds
`.invoke-audit.journal` to the lifecycle filename. A memory-only store cannot
supply a checkpoint. Point `FCP_HOST_MESH_AUDIT_FILE` at a trusted JSON file
like this on node A. Replace the public key placeholders with the actual
64-character Ed25519 public keys of the remote members.

```json
{
  "zones": [{
    "zone_id": "z:work",
    "epoch_id": "node-a.1",
    "head_file": "/var/lib/fcp/audit/work-head.json",
    "signers": [
      {"node_id": "node-b", "public_key_hex": "<B_PUBLIC_HEX>"},
      {"node_id": "node-c", "public_key_hex": "<C_PUBLIC_HEX>"}
    ]
  }]
}
```

Each witness needs an independently trusted, complete journal copy and a
private persistent directory dedicated to this source journal. Protect the
journal like the original host data. It may contain multiple zones. The
commands below do not transport journals. Keep the witness key and its
continuity directory on that witness. Retain both across restarts.

Use the same committee and epoch on each machine. An FCP key ID is the first
eight bytes of BLAKE3 over the bytes of `fcp.kid.v2` followed by the raw
32-byte public key, encoded in lowercase hex.

```bash
committee=(--zone z:work --epoch node-a.1
  --issuer-key "$B_KID=$B_PUBLIC_HEX" --issuer-key "$C_KID=$C_PUBLIC_HEX")

# On each witness, with its own local key and persistent directory
fwc audit chain attest "${committee[@]}" --journal "$LOCAL_COPY" \
  --signing-key-file "$LOCAL_KEY_FILE" --witness-dir "$WITNESS_DIR" > "$DETACHED"

# On the observer, after receiving both detached signatures
head=/var/lib/fcp/audit/work-head.json
pending=$(mktemp "$head.XXXXXX") &&
  fwc audit chain assemble "${committee[@]}" --journal "$HOST_JOURNAL" \
    --attestation node-b.json --attestation node-c.json > "$pending" &&
  mv -- "$pending" "$head"
```

Each local key file holds one 32-byte Ed25519 signing seed in hex.
The first retained history establishes the witness anchor. Later signatures
require that anchor in the same zone's history. The commands check every
record against host recovery rules. Both commands default to all configured
signers and a 60-second maximum tip age. For a committee of 2 to 64 witnesses,
the same `--signer-count` may be set on both commands down to
`n - floor((n - 1) / 3)`. Bind a new epoch when changing committees.

Every live audit query rereads the published head. Membership, pinned keys,
signed quorum, epoch, zone, sequence and entry ID must agree with the current
writable durable host journal. An append to this zone requires new signatures.
Age comes from the signed entry's event time and the host clock, so signing an
old tip again cannot refresh it. A verified stale tip is red. Missing,
unverifiable or superseded evidence yields `skip`.

#### Let the host assemble a quorum on demand

For a rotating feed, replace `head_file` in the zone configuration with
`"attestation_dir": "/var/lib/fcp/audit/node-a/work"`. Use one dedicated
directory per source journal and zone. Both feed types use the same signers
and epoch. The optional `signer_count` for a directory must match the value
signed by each witness. It defaults to the entire committee.

```bash
fwc audit chain attest "${committee[@]}" --journal "$LOCAL_COPY" \
  --signing-key-file "$LOCAL_KEY_FILE" --witness-dir "$WITNESS_DIR" \
  --publish-dir "$LOCAL_OUTBOX"
```

Run this on each witness after receiving a journal advance. The command
atomically replaces `<issuer-kid>.json` in an existing outbox and also emits
the detached signature to stdout. Arrange for each witness's file to arrive
atomically under the same name in the observer's directory. Keep private keys,
anchors and journals outside that directory.

On each query the host reconstructs the signed message from its own durable
tip. It checks only the filenames derived from the pinned keys. Old, missing
and mismatched signatures contribute nothing. When enough witnesses agree,
the host checks the assembled head against the journal again. This mode
requires no separate assembly job.

### Applied policy distribution

On each host, set `FCP_HOST_MESH_POLICY_FILE` to a trusted JSON configuration.
The following example selects the state file written by `fwc policy bundle
apply` on node A. On B and C list the other members, including A. Each end
must explicitly authorize the other for this zone.

```json
{
  "zones": [{
    "zone_id": "z:work",
    "owner_key_id": "work-owner",
    "owner_public_key_hex": "<OWNER_PUBLIC_HEX>",
    "state_file": "/var/lib/fcp/policy/work-state.json",
    "peers": ["node-b", "node-c"]
  }]
}
```

The owner label and public key must match the signed bundle. The host rereads
the current applied state (up to 1 MiB), checks the canonical hash and
signature, and compares nonce-bound proofs with up to 32 authorized peers.
The query transmits neither the policy nor an expected digest. Only matching
remote peers count. A full set of valid responses below target is red. Partial
answers below target yield `skip`. This proves distribution of a particular
owner-signed bundle. Runtime enforcement is a separate property.

### Measure all four gates

Both configuration files are loaded at host startup. Replace the head and
applied state files atomically as evidence changes. Live checks require one
explicit zone, positive freshness windows and at least two remote policy peers.

```bash
fwc --json --host https://node-a.example.net mesh cutover-gates \
  --zone z:work --live-replication --live-audit --live-policy \
  --admin-token-file /run/secrets/fcp-host-owner

# With FCP_HOST_ADMIN_BEARER_TOKEN set, after establishing baselines on each host
scripts/e2e/mesh_cutover_gates_3node.sh \
  --hosts https://node-a.example.net,https://node-b.example.net,https://node-c.example.net \
  --zone z:work --live-replication --live-audit --live-policy
```

The three-node check verifies each report's hash, observer identity, default
thresholds and freshness independently. It compares the remaining evidence
across hosts, allowing observation ages to differ. When only ages differ,
`agreed_data_hash` is null and `agreed_evidence_hash` records the common
comparison result. Keep each original report for its exact measurements.

### Public host probe

When `--host` is provided without a protected measurement, the command performs a redaction-safe host-admin
probe and reports it under `live_telemetry`. The probe first confirms the host
catalog is reachable, then reads `GET /rpc/mesh/cutover-gates` for direct
per-gate live telemetry. A reachable catalog does not make any gate green by
itself; green requires that direct route to return all four gate records with
measured values that came from mesh, audit, and policy telemetry. An unreachable
host records `state = "unavailable"` and leaves every gate skipped with
`skip_reason = "host-admin-api-unreachable"`. A reachable host with a missing
or malformed direct route remains skipped with
`reason_code = "direct-cutover-telemetry-unavailable"` or
`reason_code = "direct-cutover-telemetry-invalid"`.

CLI report schema 1.3.0 adds `live_telemetry.reporting_member`. When available, its
`node_id` and 64-character lowercase `public_key_hex` identify the member reporting
the observations. Consumers should handle an absent or null identity. A failed
protected probe can include a numeric `live_telemetry.http_status` when the host
returned an HTTP response.

The JSON schema lives at
`crates/fwc/schemas/mesh_cutover_gates.schema.json`. Schema changes follow
semantic versioning: removing or renaming a field is a major version bump;
adding a field is a minor version bump. Operators can rely on `data_hash` as a
stable SHA-256 digest of the evaluated targets and gate records; repeated
evaluations against the same snapshot must return the same digest. Host endpoint
hashes are reported for triage but are excluded from `data_hash`, so a host
restart with the same cutover snapshot preserves the digest.
