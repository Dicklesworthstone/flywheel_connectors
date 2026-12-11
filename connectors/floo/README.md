# Floo Connector

> **Status**: new connector; manifest/introspection parity by construction (introspection is derived from the checked-in manifest)
> **Floo MCP guide upstream**: https://getfloo.com/docs/guides/mcp
> **Floo MCP endpoint**: https://api.getfloo.com/mcp

## Purpose

Floo builds and runs production web apps with your agent: hosting, Postgres,
auth, scheduled jobs and storage, managed through MCP. This connector exposes
a bounded slice of that surface to FCP as capability-scoped operations, each
mapping to one documented tool on Floo's hosted MCP server (Streamable HTTP).

The connector is intentionally a bounded Floo operations bridge. It is not a
Floo CLI replacement, an OAuth client, a code uploader, or a deploy monitor.

## Operations

| Operation | Capability | MCP tool | Replay-safe |
|-----------|------------|----------|-------------|
| `floo.orgs.list` | `floo.apps.read` | `list_orgs` | yes |
| `floo.apps.list` | `floo.apps.read` | `list_apps` | yes |
| `floo.apps.create` | `floo.apps.write` | `create_app` | no |
| `floo.apps.status` | `floo.apps.read` | `get_app_status` | yes |
| `floo.deploys.list` | `floo.deploys.read` | `list_deploys` | yes |
| `floo.deploys.create` | `floo.deploys.write` | `create_deploy` | no |
| `floo.deploys.get` | `floo.deploys.read` | `get_deploy` | yes |
| `floo.logs.get` | `floo.logs.read` | `get_logs` | yes |
| `floo.env.set` | `floo.env.write` | `set_env_var` | yes |
| `floo.health` | `floo.apps.read` | `tools/list` probe | yes |

The invoke input object is passed through as the MCP tool's `arguments`, so
argument names follow the tool schemas Floo publishes via `tools/list` and
documents at https://getfloo.com/docs/guides/mcp. The tool result object is
returned as the operation output. Creates are not replay-safe: the retry loop
will not replay a `create_app` or `create_deploy` after a 5xx or a
post-transmission transport failure, because a replay would start a second
app or deploy.

## Configuration

- `api_key`: a Floo API key (the `FLOO_KEY` value), sent as
  `Authorization: Bearer <api_key>`. `access_token` is accepted as an alias.
  Empty or whitespace-only means secretless: no auth header is sent and the
  host is expected to inject credentials at egress.
- `base_url`: defaults to `https://api.getfloo.com`; the client posts to
  `{base_url}/mcp`. Localhost-style test hosts are accepted by the local
  network policy; production must be `api.getfloo.com` over HTTPS.
- `retry`: `HttpRetryConfig` for the shared retry loop.
- `request_timeout_ms`: defaults to 30000.

Package, library, and binary name are `fcp-floo`. Manifest ID and
`BaseConnector` runtime ID are `fcp.floo`. Home zone is `z:work`; allowed
sources are `z:work` and `z:private`; the only allowed target is `z:work`.

## Runtime behavior

Modeled on `connectors/netlify`: `health()` and `doctor()` are local-only;
`self_check()` probes `tools/list` when a key is configured; `invoke()`
requires configured and handshaken state and verifies a bound capability
token for the operation's capability; `simulate()` returns allowed;
`subscribe()` is unsupported. Responses may be plain JSON or an SSE stream;
both are parsed. JSON-RPC errors and tool-level `isError` results surface as
connector errors. HTTP 429 maps to an FCP rate-limit error honoring
`Retry-After`; 401/403 are terminal unauthorized; 5xx is retryable only for
replay-safe operations.

## Verification

```bash
env CARGO_TARGET_DIR=/tmp/fcp-floo-manifest CARGO_INCREMENTAL=0 cargo run -p fwc -- manifest fix --check --json connectors/floo/manifest.toml
env CARGO_TARGET_DIR=/tmp/fcp-floo CARGO_INCREMENTAL=0 cargo check -p fcp-floo --all-targets
env CARGO_TARGET_DIR=/tmp/fcp-floo CARGO_INCREMENTAL=0 cargo clippy -p fcp-floo --all-targets --no-deps -- -D warnings
env CARGO_TARGET_DIR=/tmp/fcp-floo CARGO_INCREMENTAL=0 cargo test -p fcp-floo --all-targets -- --nocapture
```

Live verification needs a real Floo API key (`FLOO_KEY`) against
`https://api.getfloo.com/mcp`; the checked-in tests run against a local
WireMock server only.

Floo offers a 7-day free trial.
