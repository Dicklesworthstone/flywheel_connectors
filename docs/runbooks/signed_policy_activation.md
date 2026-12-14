# Activate a signed policy on a running host

`fwc policy bundle activate` commits an owner-signed zone policy to the selected
host's durable state and makes it the source for live authorization and usage
budgets. Preflight, invocation dispatch, native event authorization, simulation,
and host-egress dispatch guards consume this active source. Restarting the host
restores and verifies the committed policy before connector runtimes start.

## Configure the host

Create a private directory owned by the account running `fcp-host`, then provide
an absolute path to a private configuration file through
`FCP_HOST_SIGNED_POLICY_FILE`:

```json
{
  "state_dir": "/var/lib/fcp/signed-policies",
  "zones": [
    {
      "zone_id": "z:work",
      "owner_key_id": "work-owner-1",
      "owner_public_key_hex": "<64 hex digits for the trusted Ed25519 public key>"
    }
  ]
}
```

The directory must already exist, have mode `0700`, and have protected real
ancestors. The configuration must be a regular owner-only file, for example
mode `0600`. Keep the owner's signing key outside the host configuration; this
file contains the independently trusted public key. A store accepts at most
16 configured zones, and its trust roster remains fixed across restarts.

Enable the existing owner-admin authentication with
`FCP_HOST_ADMIN_BEARER_TOKEN`. The policy routes use the same bearer and
`X-FCP-Zone: z:owner` checks as other administrative mutations. The CLI sends
both headers and uses HTTPS, literal loopback HTTP, or the existing Unix socket
transport.

Every configured zone starts closed until its first signed policy is
activated. A configured signed zone never falls back to
`FCP_HOST_ZONE_POLICIES_FILE`, including when its signed policy is unavailable
or expired. Other zones continue to use their configured startup policies.

## Prepare and activate

Start with a `ZonePolicyObject` JSON file for the intended zone. Its header must
use schema namespace `fcp.core`, name `ZonePolicy`, and version `1.0.0`; both
the header and the object must name the same zone. The bundle preparation
command computes the hash of the typed, deterministic-CBOR object and writes
the reference and resolved object map together:

```bash
fwc policy bundle create \
  --bundle-id work-policy-1 \
  --zone z:work \
  --policy-seq 1 \
  --zone-policy work-policy.json \
  --objects-out work-policy-1.objects.json \
  --key-id work-owner-1 \
  --signing-key-file /secure/work-owner.seed.hex \
  --out work-policy-1.bundle.json

fwc --host https://host.example:8443 policy bundle activate \
  --bundle work-policy-1.bundle.json \
  --objects work-policy-1.objects.json \
  --admin-token-file /secure/host-owner.token

fwc --host https://host.example:8443 policy bundle active \
  --zone z:work \
  --admin-token-file /secure/host-owner.token
```

Preparation requires fresh, distinct output paths. It rejects unsupported
fields and mismatched zones, so an unknown constraint is not silently removed
before signing. The existing `bundle create --policies` reference-list workflow
remains available when the references and resolved objects are already prepared.
For that workflow, pass `--created-at` explicitly when preparing a bundle for
live activation; the host requires a signed creation timestamp. The
`--zone-policy` workflow defaults that timestamp to the current time.

Activation accepts exactly one `fcp.core:ZonePolicy@1.0.0` reference and its
resolved plaintext object. The host checks the owner key, Ed25519 signature,
bundle hash, canonical object hash, schema, zone, timestamps, and budget shape.
Unsupported schemas, unresolved or extra objects, and invalid signatures are
rejected before state changes. Inline reference labels bind this package's
resolved objects; activation does not publish canonical mesh object-store roots.

The response reports `changed` and the active zone's bundle ID, sequence, hash,
revision, creation and activation times, and whether it is currently usable.
`changed: false` acknowledges an identical already-active signed bundle.
`bundle active` can inspect an expired policy, which has `usable: false` and
cannot authorize work.

## Updates and rollback

An update must have a new bundle ID, a strictly higher `policy_seq`, and
`--previous-bundle` naming the exact current bundle. Its signed creation time
must not move backward. Inspect the selected host first, then create and activate
the successor using the same commands above with the updated policy object.

To restore older rules, sign those rules as a **new successor** of the current
bundle. Historical bundle IDs and sequences cannot be replayed as an activation.
The store retains accepted identities across restarts and refuses a reused ID
with different signed content.

The active policy and its usage-budget definition share one publication point.
Changing a limit, or temporarily removing and restoring the same window
definition, preserves unexpired usage. Changing the window duration follows
the budget engine's existing window rollover rules. A policy revision change
invalidates previously admitted work waiting for a runtime, including a change
that only tightens a budget.
The existing physical dispatch and host-egress guards recheck that revision
without spending another quota permit.

Budget admission, usage recording, and settlement check the captured revision
inside the ledger's write transaction. An older request waiting for that lock
cannot roll a newer accounting window backward. Budget reports recheck their
captured revisions after reading the ledger.

Observed usage can make up to three settlement attempts when a revision check
refuses it before any ledger mutation and a newer usable policy is available.
Persistence and other ledger failures are not retried. An invocation with
incomplete budget finalization remains in history under capacity pressure;
this preserves failure evidence, but does not provide durable replay of metric
amounts that were never recorded. Inspect incomplete finalization separately
from the connector's observed outcome.

## Persistence and ambiguous acknowledgements

An activation is acknowledged only after the complete snapshot is written,
synchronized, renamed, and the directory synchronized. One writer owns the
store. A complete staged successor is recovered on restart; a torn stage,
missing initialized snapshot, changed trust roster, or uncertain write refuses
authorization until the stored state can be recovered. During a commit,
authorization checks fail promptly instead of waiting for filesystem work.

The host has one bounded activation worker with an eight-request queue and a
ten-second acknowledgement budget. A request already admitted to persistence
continues if the HTTP client disconnects. The CLI sends one mutation request
and does not retry redirects, refusals, or lost responses. After an ambiguous
response, inspect `bundle active` on that same host before deciding what to do.

The complete activation package and durable store each have a 1 MiB limit.
Each zone retains at most 1,024 accepted bundle identities. Capacity failures
preserve the current snapshot. Plan storage/history migration before reaching
these bounds; deleting state or changing pins is not a supported reset.

Policy expiry uses a monotonic time floor within the running host. Across
restarts, the host wall clock must remain trustworthy and must not move
backward: activation time is retained, but later observed expiry times are not
persisted by memory-only policy reads. The store is not a durable time authority.

## Relationship to mesh evidence

`fwc policy bundle apply` remains the local bundle-custody workflow. Its state
file and the existing mesh `PolicyBundleStatus` proof describe custody; they do
not activate this host's enforcement policy. Use `bundle activate` on each
intended host and inspect its active signed revision. Automatic peer transfer,
mesh-wide atomic activation, trust-root rotation, and bundles containing roles,
resources, or multiple policy objects remain separate work.

The owner routes are `POST /rpc/admin/policies/apply` with
`{"bundle": <PolicyBundle>, "objects": {"<reference-id>": <ZonePolicyObject>}}`
and `GET /rpc/admin/policies/{zone_id}`. They are mounted only when signed-policy
configuration is present.
