# Secretless Connector Migration

Use this runbook when moving a connector from direct secret ownership to
host-owned credential injection.

## Runtime Contract

Connector configuration should carry a `credential_id` reference instead of raw
secret bytes. The connector may put that reference in the egress request metadata
or an `X-FCP-Credential-ID` header, but it must not construct an
`Authorization` header from raw token material.

The public `/rpc/egress/http` and `/rpc/egress/tcp` routes require a live admitted
parent invocation. A signed capability, credential reference, and matching
request attribution alone do not authorize proxy access. At connector dispatch,
the host supplies a fresh opaque permit in
`InvokeRequest.context.request_tags["fcp.host.egress.permit"]`, replacing any
caller-supplied value for that reserved tag. The connector forwards the exact
value as `HostEgressContext.invocation_permit`, together with the original
capability, connector, operation, zone, request ID, and correlation ID.

The AWS and Hugging Face clients perform this propagation automatically in
`for_invocation`. Their proxy modes reject missing or empty permits before
network access. Other SDK users must bind each proxy request to the current
connector-facing invocation; copying a capability into a standalone proxy
request or issuing credentialed traffic from an unsigned lifecycle check is
insufficient.

Permits belong to one host dispatch and retain its original deadline and
authority checks. Parent completion, failure, cancellation, or deadline expiry
revokes the permit and stops further child proxy progress. A different parent
identity, a replay after completion, or a replay after host restart is refused
before credentials are acquired or provider traffic begins. A permit does not
establish retry safety or undo provider work already sent; existing operation
idempotency and uncertain-outcome rules still apply. Treat the permit as secret
material and keep it out of diagnostics.

The host or sandbox egress boundary owns materialization:

1. The connector emits an egress request with `credential_id`, its original
   invocation attribution, and `invocation_permit`.
2. The host checks the permit against the exact still-active parent dispatch.
3. `EgressGuard::authorize_http` validates network constraints and the
   operation's credential allow list.
4. `SecretFetchCredentialInjector` calls the production `SecretFetchHook` once
   for that request.
5. The injector replaces any connector-supplied `Authorization` header with
   `Authorization: Bearer <secret>`.
6. The returned `ZeroizingSecret` is dropped before control returns to connector
   code.

## Connector Checklist

- Accept `credential_id` as the production auth path.
- Reject raw secret configuration fields such as `token`, `access_token`,
  `app_token`, `client_secret`, and `refresh_token` before materializing any
  auth source. Return `FcpError::ConfigurationLeakedSecret` with only the
  SHA-256 hash of the offending field name.
- Keep diagnostics redaction-safe: expose auth mode and credential-id correlation
  only, never secret bytes.
- Report doctor/self-check as degraded when configured with `credential_id` but
  running without the host egress injection layer.
- Add `secretless: true` to introspection output when the connector supports the
  secretless path.
- Test the egress boundary with a `SecretFetchHook` implementation and assert one
  fetch per request.

## Representative Shapes

- GitHub stable bearer: `credential_id` resolves to a personal access token or
  installation token and injects a bearer header for REST requests.
- Slack bot OAuth bearer: `credential_id` resolves to the `xoxb-*` bot token and
  injects a bearer header for Web API requests.
- Slack Socket Mode bearer: use a separate `socket_mode_credential_id` when the
  connector needs an app-level token for `apps.connections.open`; never accept a
  raw `app_token`.
- Gmail OAuth bearer: `credential_id` resolves to a host-managed OAuth access
  token and injects a bearer header for Google REST requests. Refresh-token
  rotation must happen in the host credential backend, then subsequent requests
  fetch the rotated access token through `SecretFetchHook`.

## Proof Expectations

For each migrated connector, keep a smoke test that builds the connector-shaped
egress request using `credential_id` and an admitted parent's permit, runs it
through the host boundary, `EgressGuard`, and `SecretFetchCredentialInjector`,
and asserts:

- no raw provider secret is present before authorization;
- missing, mismatched, expired, or completed-parent permits are refused before
  credential acquisition or provider access;
- the credential id is allowed for the operation;
- the destination host is allowed for the credential;
- exactly one hook fetch happens per request;
- the final request carries `Authorization: Bearer <secret>`.
