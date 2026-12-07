# FCP Environment Variables

This page documents operator-facing environment variables whose values affect
host startup, truth precedence, and mesh-native cutover behavior.

## Truth Precedence And V2 Mesh-Native Boot

Env-var precedence for the V2 single-host guard is:

1. `FCP_V2_DEFAULT_GRADUATED`
2. `FCP_TRUTH_PRECEDENCE_DEFAULT`
3. `FCP_V2_INSUFFICIENT_PEERS_BEHAVIOR`
4. documented defaults

### `FCP_TRUTH_PRECEDENCE_DEFAULT`

Accepted values:

- `v1`, `v1-host-first`, `v1_host_first`, `host-first`, `host_first`
- `v2`, `v2-mesh-native`, `v2_mesh_native`, `mesh-native`, `mesh_native`

Unset defaults to V1 for fcp-host boot selection until
`FCP_V2_DEFAULT_GRADUATED=true` is explicitly set. `v2` opts into V2
mesh-native truth precedence, subject to the insufficient-peer behavior below.

### `FCP_V2_INSUFFICIENT_PEERS_BEHAVIOR`

Accepted values:

- `degrade-to-v1` (default)
- `refuse-boot`
- `explicit-opt-in`

`degrade-to-v1` is the safest first-install behavior when the host cannot see
enough healthy mesh peers. It is not a compatibility shim. `refuse-boot` exits
with code 78 when V2 is requested without enough healthy peers. `explicit-opt-in`
allows insufficient-peer V2 only when `FCP_TRUTH_PRECEDENCE_DEFAULT=v2` is also
set.

### `FCP_V2_DEFAULT_GRADUATED`

Accepted values:

- true: `1`, `true`, `yes`, `on`
- false: `0`, `false`, `no`, `off`

When true, fcp-host requests V2 even if `FCP_TRUTH_PRECEDENCE_DEFAULT=v1` is
present. This flag is reserved for the future graduated default after cutover
gates are green.

### `FCP_V2_MIN_HEALTHY_MESH_PEERS`

Accepted value: integer `>= 1`.

Default: `1`.

The count is exclusive of self. Zero peers means the host cannot distinguish an
active mesh from an isolated single host.

### `FCP_TRUTH_PRECEDENCE_ACCEPT_DEGRADED_SINGLE_HOST`

Legacy evaluation variable from the earlier V2 cutover prototype. New fcp-host
boot behavior is controlled by `FCP_V2_INSUFFICIENT_PEERS_BEHAVIOR` and
`FCP_TRUTH_PRECEDENCE_DEFAULT=v2`.

## Native connector processes

Native connectors inherit ordinary process settings such as `PATH` and provider
configuration. Entries in the connector's managed `env` map override inherited
values. The host reserves the `FCP_HOST_*` namespace for its own configuration
and keeps settings such as admin credentials, webhook tokens and inventory paths
out of native child environments. The SDK callback setting
`FCP_HOST_EGRESS_PROXY_URL` can be supplied either way. The checkpoint protocol
opt-in `FCP_HOST_NATIVE_CHECKPOINT_PROTOCOL` reaches the child only when supplied
in its managed configuration.

The host supplies checkpoint restore and deployment values for each launch.
To give a state writer its own object ID or MAC keys, configure the
connector-prefixed aliases in that connector's managed `env` map. Host-prefixed
aliases remain available to the host's canonical store reader.

## Canonical Connector-State Store Authentication

Unlike the process-wide startup settings above, these values belong to a
connector's managed inventory `env` map. They authenticate read-only canonical
store access for state explanation, durable lease evidence, and the
flush-before-yield barrier.

| Store | Host-prefixed key | Connector-prefixed alias |
|-------|-------------------|--------------------------|
| Canonical objects | `FCP_HOST_CONNECTOR_STATE_OBJECT_MAC_KEY` | `FCP_CONNECTOR_STATE_OBJECT_MAC_KEY` |
| Canonical symbols | `FCP_HOST_CONNECTOR_STATE_SYMBOL_MAC_KEY` | `FCP_CONNECTOR_STATE_SYMBOL_MAC_KEY` |

Each value must encode exactly 32 bytes as 64 hexadecimal digits. Optional
`hex:` and `0x` prefixes and surrounding whitespace are accepted. If both
aliases for a store are present, they must decode to the same key. Empty,
malformed, and conflicting values fail static inventory validation.

Use the key already configured on the corresponding store's writer. These
keys are separate from `FCP_HOST_CONNECTOR_STATE_OBJECT_ID_KEY` /
`FCP_CONNECTOR_STATE_OBJECT_ID_KEY`; no key is implicitly derived or reused.
A configured MAC refuses unkeyed V1 envelopes. Omitting the MAC permits
existing unkeyed stores but cannot read authenticated V2 envelopes. Failed
authentication never falls back to an unkeyed read, and inspection never
rewrites or migrates the store.

`FCP_HOST_CONNECTOR_STATE_READ_AUTHORITY` is also required in that same managed
`env` map before the host can report canonical state or durable lease evidence,
or complete a canonical yield barrier. Its value is a JSON object with
`trusted_writer_keys_hex` (1–64 distinct valid Ed25519 public keys, encoded as
64 hexadecimal digits each) and optional `instance_id`. The entire value is
limited to 8 KiB; unknown fields, malformed IDs, weak keys, and duplicate pins
fail static validation. Omitted or null `instance_id` selects exactly unscoped
state, not any available instance. Writer pins are public trust anchors and
are independent of the MAC and object-ID keys. Missing authority or a validly
self-signed chain outside that roster cannot produce positive canonical
evidence. This setting grants no write, activation, or transfer authority.

See [authenticated canonical state inspection](../runbooks/connector_state_externalization.md#inspect-authenticated-canonical-stores)
for inventory examples, storage paths, and failure behavior.

## Mesh Peer Transport

Peer endpoints come from `FCP_HOST_MESH_PEERS` or
`FCP_HOST_MESH_PEERS_FILE`. Invocation, preflight, simulation, cancellation,
connector-state export, and stream requests carry private inputs or authority.
These forwards require HTTPS, except for HTTP to a literal loopback IP address
such as `127.0.0.1` or `[::1]`. A DNS name such as `localhost` does not qualify
for that exception, and a remote tailnet IP alone does not qualify either.
Configure a valid HTTPS endpoint for a remote peer.

The host refuses an unsafe endpoint before signing, reserving outbound
capacity, or sending the request. A signed envelope authenticates its contents;
it does not encrypt capability tokens or connector data.

Mesh peer HTTP clients ignore ambient `HTTP_PROXY`, `HTTPS_PROXY`, and
`ALL_PROXY` settings, including lowercase variants. This also keeps permitted
loopback traffic local. Peer URLs are explicit trust configuration; redirects
and automatic HTTP retries remain disabled.

### Inbound Mesh Forward Admission

The `/rpc/mesh/forward` endpoint admits at most four pending envelopes per
host. It rejects additional uploads immediately with HTTP 503. Each admitted
request has a 24 MiB encoded body limit and a five-second total upload
deadline, including chunked bodies. Oversized bodies receive HTTP 413 and
expired uploads receive HTTP 408. Intake and admission rejection responses
use bounded messages that do not include submitted credentials, JSON values,
or body-stream diagnostics. Admission rejection logs record the method and
HTTP status without echoing claimed peer identities or error details.

An intake slot stays reserved through envelope decoding, signature
verification, and replay admission. Rejected requests and disconnected
clients release their slots. Successfully authenticated requests release the
slot before operation execution, allowing cancellation and stream
acknowledgement to proceed while other operations run.

The four slots bound concurrently retained wire bodies, not total process
memory or connections that have not sent request headers. JSON decoding and
authenticated operation execution have their own resource costs.
