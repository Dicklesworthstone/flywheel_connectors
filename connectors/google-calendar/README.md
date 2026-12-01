# Google Calendar Connector V3 Contract

> **Status**: Native host lifecycle, scoped invocation, and Calendar operations implemented
> **Bead**: `flywheel_connectors-4kw5f.12`
> **Parent**: `flywheel_connectors-4kw5f`
> **Verification script**: `scripts/e2e/google_calendar_connector_verification.sh`
> **Calendar API upstream**: https://developers.google.com/workspace/calendar/api/v3/reference
> **Events upstream**: https://developers.google.com/workspace/calendar/api/v3/reference/events
> **Partial updates upstream**: https://developers.google.com/workspace/calendar/api/v3/reference/events/patch
> **Event IDs and duplicate recovery upstream**: https://developers.google.com/workspace/calendar/api/guides/create-events
> **Freebusy upstream**: https://developers.google.com/workspace/calendar/api/v3/reference/freebusy/query

## Purpose

This document fixes the operator-facing contract for `fcp.google-calendar`. The connector exposes the Google Calendar API surface implemented in this crate: calendar listing and lookup, event CRUD, natural-language quick add, free/busy lookup, recurring-event instance listing, and incremental event sync.

The connector is intentionally a bounded calendar bridge. It is not a full Google Workspace client, Calendar settings manager, ACL manager, channel watcher, push-notification receiver, Meet provisioning client, task client, contact client, or long-running calendar warehouse.

## Current Runtime Snapshot

The current crate exposes these operations:

- `gcal.list_calendars`
- `gcal.get_calendar`
- `gcal.list_events`
- `gcal.get_event`
- `gcal.create_event`
- `gcal.update_event`
- `gcal.delete_event`
- `gcal.quick_add`
- `gcal.freebusy`
- `gcal.list_event_instances`
- `gcal.sync_events`

Important runtime truths the contract preserves:

- Configuration defaults `service_selector` to `calendar` and requires that it resolves to `calendar:v3`.
- Configuration requires exactly one Google auth source accepted by the shared Google discovery auth layer.
- Supported auth inputs include direct bearer token fields accepted by the shared layer, `credential_id`, and `oauth_refresh`.
- Direct bearer-token mode sends the Google Authorization header through `GoogleRestExecutor`.
- `credential_id` mode is secretless; self-check reports `credential_injection_required` because the egress proxy must inject credentials.
- Default base URL is `https://www.googleapis.com/calendar/v3`.
- Public base URLs must use HTTPS, must target exact host `www.googleapis.com`, and must not contain userinfo, query strings, or fragments.
- `localhost`, `127.0.0.1`, and `::1` are accepted with HTTP or HTTPS for deterministic loopback tests.
- Required scopes come from the embedded Google provisioning bundle. Callers may provide explicit `required_scopes`, or provide `scope_triggers`, but not both.
- Runtime request timeout is 30 seconds.
- The client uses the shared retry loop with three retries, 1000 ms initial delay, 60 second max delay, and jitter.
- Event updates use sparse `PATCH` requests: omitted fields, attendees, recurrence, reminders, and conference data are preserved. An explicit `attendees: []` removes all attendees; empty strings clear text fields. Malformed supplied fields and empty updates are rejected before any provider call.
- Event creation accepts an optional `event_id` containing 5–1024 lowercase letters `a`–`v` or digits `0`–`9`. With an ID, retry attempts reuse the same payload and a private request fingerprint; a duplicate is recovered only when the existing active event has the same ID and fingerprint. Reuse the same ID and input to recover a creation, and use `gcal.update_event` to change it.
- Without `event_id`, event creation retains fail-closed retry behavior. Ambiguous unkeyed writes and quick-add results return nonretryable errors so an outer invocation cannot silently create another event. Requests rejected before transmission or rate-limited without execution retain their safe retry behavior.
- Calendar IDs, event IDs, query values, quick-add text, sync tokens, and page tokens are percent-encoded before provider calls.
- Provider 401, 404, 429 with `Retry-After`, retryable transport/5xx classes, malformed JSON, and API error bodies map into typed connector and FCP errors.
- Handshake establishes an SDK `StandaloneSession` from the bundled manifest, intersects requested capabilities with declared operation capabilities, and reports the actual fresh instance ID for token issuance.
- `invoke` validates a complete typed FCP request, negotiated capability, connector and zone binding, signed token, and the resources derived from the Calendar input before provider execution.

## Native Host Contract

The executable serves the shared bounded JSONL protocol. Health responses deserialize directly as `HealthSnapshot`; invocation results deserialize as `InvokeResponse` and retain the inner invocation request ID. The connector identity is `fcp.google-calendar` in the manifest, native responses, and capability target checks.

Configure before handshaking. Each handshake rotates the actual instance, including when the host repeats a preferred ID. The host must read `instance_id` from the handshake response or health details and bind subsequently issued tokens to that instance. Reconfiguration, failed handshakes, and shutdown invalidate the previous authority. Switching the zone bound to configured credentials requires reconfiguration.

Health is ready only after configuration and handshake. Credential-reference mode can be lifecycle-ready while `self_check` reports `credential_injection_required`; the host remains responsible for materializing the credential. Shutdown clears configuration and closes the client, and the transport stops after shutdown. EOF also closes the connector lifecycle.

The manifest identifies a native, request-response connector without event streaming. Its list/delete output schemas describe the provider adapter's actual results: `calendars`, `events`, and `status: deleted`. Runtime introspection preserves the manifest's policy approval requirement for create/update/quick-add and interactive approval requirement for delete.

`simulate` performs the same input, lifecycle, target, zone, negotiated-grant, signature, instance, resource, and current call-budget checks without sending provider requests or spending a call. It is a preview; a concurrent invocation can consume capacity before a later call.

Provider invocations atomically charge signed call limits and reserve a bounded response allowance before dispatch. Byte accounting covers compact JSON of the complete typed FCP request and response, with a 16 MiB local response ceiling, and settles unused bytes only for a completed success. Failed or interrupted work retains its reservation because its outcome can be unknown. The host continues to enforce approvals, revocation, holder proofs, transport/provider byte limits, and deployment-wide policy.

### Resource Scope

Authorization derives these resource URIs from the operation input. Each Calendar/event ID is percent-encoded as one path segment; IDs containing separators or wildcard characters cannot broaden a grant.

| Operation family | Required resource |
|------------------|-------------------|
| List calendars | `gcal://calendars` |
| Get calendar | `gcal://calendars/{calendar_id}` |
| List/sync/create events and quick add | `gcal://calendars/{calendar_id}/events` |
| Get/update/delete event and list recurring instances | `gcal://calendars/{calendar_id}/events/{event_id}` |
| Free/busy | `gcal://calendars/{calendar_id}` for **every** calendar in `items` |

For example, a grant for `gcal://calendars/primary/events/evt001` authorizes that event alone. Free/busy rejects the whole request before egress if any requested calendar is outside the grant or matches a deny rule. Empty identifiers, bare dot segments, and control characters are rejected before admission.

## First-Slice Scope

The current Google Calendar README slice documents the existing runtime surface:

- Google bearer-token, credential-reference, and OAuth refresh auth selection through the shared Google layer
- Calendar service selection and scope-trigger handling
- Calendar base URL policy and loopback test allowance
- calendar list/get, event list/get/create/update/delete, quick add, freebusy, recurring instances, and incremental sync
- session-bound capability and resource verification with atomic call and byte accounting during invoke
- provider error mapping, retry behavior, redaction posture, and health behavior
- lifecycle, doctor, health, self-check, introspection, simulation, invoke, and shutdown surfaces
- deterministic WireMock tests and direct proof commands

## Auth And Scope Boundary

- Authentication mechanisms: Google bearer token, host credential reference, or OAuth refresh material through the shared Google discovery auth layer.
- Home zone: `z:work`.
- Allowed source zones: `z:owner`, `z:private`, and `z:work`.
- Allowed target zone: `z:work`.
- Forbidden zone: `z:public`.
- Runtime capability surface:
  - `gcal.read` gates calendar lookup, event reads, freebusy, recurring instances, and sync.
  - `gcal.write` gates event creation, event update, and quick add.
  - `gcal.delete` gates event deletion.
- Manifest capability surface uses the same three capability names.
- The connector does not persist calendars, events, attendees, email addresses, tokens, credential IDs, provider payloads, or provider error bodies beyond process memory.
- Read operations can still expose private calendar metadata, attendee information, locations, descriptions, and availability. Treat all live reads as private or work-zone data.

## Network And Runtime Invariants

- Production host: `www.googleapis.com`.
- Production API prefix: `/calendar/v3`.
- Production port: `443`.
- TLS and SNI are required by the manifest for live traffic.
- Manifest network policy denies localhost, private ranges, tailnet ranges, and IP literals for live operations.
- Runtime loopback base URLs are test-only.
- Runtime request timeout: `30 seconds`.
- Manifest network constraints use `10_000 ms` connect timeout and either `30_000 ms` or `60_000 ms` total timeout depending on operation.
- Manifest maximum response bytes are `1_048_576`, `5_242_880`, or `10_485_760` depending on operation size.
- Sandbox profile is `strict`, with `256 MB` memory, `50%` CPU, `120_000 ms` wall-clock timeout, no exec, and no ptrace.
- The connector does not implement Calendar channels, watch renewal, webhook receiving, or streaming replay.

## Capability Families

| Capability | Purpose |
|-----------|---------|
| `gcal.read` | Read calendars, events, availability, recurring instances, and incremental sync pages. |
| `gcal.write` | Create or update events, including quick-add parsing. |
| `gcal.delete` | Delete events from a calendar. |

## Operation Inventory

| Operation | Endpoint shape | Capability | SafetyTier | RiskLevel | Idempotency | Rationale |
|-----------|----------------|------------|------------|-----------|-------------|-----------|
| `gcal.list_calendars` | `GET /users/me/calendarList` | `gcal.read` | `Safe` | `Low` | `Strict` | Lists one page of calendars visible to the authenticated principal and exposes a continuation token. |
| `gcal.get_calendar` | `GET /users/me/calendarList/{calendar_id}` | `gcal.read` | `Safe` | `Low` | `Strict` | Reads one calendar-list entry. |
| `gcal.list_events` | `GET /calendars/{calendar_id}/events` | `gcal.read` | `Safe` | `Low` | `Strict` | Reads event pages for one calendar and optional time window. |
| `gcal.get_event` | `GET /calendars/{calendar_id}/events/{event_id}` | `gcal.read` | `Safe` | `Low` | `Strict` | Reads one event by provider ID. |
| `gcal.create_event` | `POST /calendars/{calendar_id}/events` | `gcal.write` | `Risky` | `Medium` | `None` | Creates an event; optional `event_id` enables provider-keyed retry and duplicate recovery. |
| `gcal.update_event` | `PATCH /calendars/{calendar_id}/events/{event_id}` | `gcal.write` | `Risky` | `Medium` | `BestEffort` | Changes only supplied fields; explicit arrays replace the corresponding arrays. |
| `gcal.delete_event` | `DELETE /calendars/{calendar_id}/events/{event_id}` | `gcal.delete` | `Risky` | `High` | `None` | Deletes an event or recurring event series/instance. |
| `gcal.quick_add` | `POST /calendars/{calendar_id}/events/quickAdd?text={text}` | `gcal.write` | `Risky` | `Medium` | `None` | Lets Google parse natural-language event text into an event. |
| `gcal.freebusy` | `POST /freeBusy` | `gcal.read` | `Safe` | `Low` | `Strict` | Reads busy blocks for requested calendars. |
| `gcal.list_event_instances` | `GET /calendars/{calendar_id}/events/{event_id}/instances` | `gcal.read` | `Safe` | `Low` | `Strict` | Lists concrete instances of a recurring event. |
| `gcal.sync_events` | `GET /calendars/{calendar_id}/events?syncToken={token}` | `gcal.read` | `Safe` | `Low` | `Strict` | Reads incremental event changes using a provider sync token. |

## All-Day And Recurring Events

Event creation and updates accept the existing RFC 3339 strings and Google event-time objects. For an all-day event, pass `"start": {"date": "2028-02-29"}` and `"end": {"date": "2028-03-01"}`. The end date is exclusive. Supply both boundaries when changing between an all-day event and a timed event.

Timed objects accept `dateTime` and an optional IANA `timeZone`. For example, a weekly 9 a.m. event can use `{"dateTime": "2026-03-02T09:00:00", "timeZone": "America/New_York"}` for its start. The named timezone lets Google expand the series across daylight-saving transitions. Creating a recurring timed event requires a timezone on both boundaries. A standalone datetime string requires an explicit offset.

Pass a `recurrence` array containing RFC 5545 `RRULE`, `EXRULE`, `RDATE` or `EXDATE` lines, such as `["RRULE:FREQ=WEEKLY;COUNT=3"]`. Google validates the recurrence rule and timezone and expands the series. Updates can replace those rules or clear them with `[]`. Omitted fields preserve existing values. Converting a time boundary explicitly clears its incompatible date or datetime field to respect Google's recursive PATCH semantics. For timed objects, omitting `timeZone` preserves the existing timezone; explicitly supplying `timeZone: null` clears it and requires an offset in `dateTime`.

The connector validates real dates, input types, matching date/datetime pairs, and ordering when both endpoints can be compared directly. Google validates intervals involving different local timezone representations and the existing endpoint of a one-sided update.

The provider contracts are documented in [Events](https://developers.google.com/workspace/calendar/api/v3/reference/events) and [Calendar patch semantics](https://developers.google.com/workspace/calendar/api/guides/performance#patch).

## Recurring Agendas And Event Pagination

To list an agenda containing recurring occurrences, call `gcal.list_events` with `single_events: true` and `order_by: "startTime"`. Without expansion, Google returns recurring series and one-off events. The existing default is preserved. `order_by: "updated"` sorts by last modification and works with either expansion setting. `time_zone` selects the IANA timezone used in returned times, and `show_deleted: true` includes cancelled events or instances.

`time_min` excludes events ending at or before that instant, and `time_max` excludes events starting at or after it. Both require RFC 3339 offsets. These bounds select events that overlap the interval, including events that start before it. The connector rejects reversed bounds, unsupported ordering, and `order_by: "startTime"` without expansion in both invoke and simulate.

Each invocation reads one page. `max_results` accepts 1 through 2500; omission retains Google's default of 250. Continue with the opaque `next_page_token` as `page_token`, retaining the time bounds, expansion, ordering, and other options. An empty page can still have a continuation token.

Event reads, lists, instance lists, and synchronization retain `recurringEventId` and `originalStartTime`. The original start identifies a particular occurrence even if it has moved. Cancelled instance responses can omit current start/end; use their series and original start to remove the correct occurrence from a local agenda. Incremental synchronization remains a separate `gcal.sync_events` workflow and does not accept agenda ordering or time-range filters.

The provider contract is documented in [Events: list](https://developers.google.com/workspace/calendar/api/v3/reference/events/list).

## Calendar List Pagination

`gcal.list_calendars` returns one page in `calendars` and an opaque `next_page_token`. Pass that token as `page_token`, retaining the same `max_results`, until `next_page_token` is null. `max_results` accepts integers from 1 through 250; omitting it uses Google's default of 100. Both `invoke` and `simulate` reject invalid sizes and empty or incorrectly typed page tokens before provider execution. Each call reads a single page, so callers control the overall work budget.

The provider contract is documented in [CalendarList: list](https://developers.google.com/workspace/calendar/api/v3/reference/calendarList/list).

## Explicit Non-Goals

The current implementation does not include:

- Calendar ACLs, calendar create/update/delete, settings, colors, channels, watches, or push notifications
- event import, move, arbitrary resource patching, attachments, conference-data creation, Meet creation, reminders, extended properties, or event type controls
- OAuth consent setup, Calendar API enablement, service-account/domain-wide delegation provisioning, or Google Workspace tenant onboarding
- durable event caches, sync-token storage, event warehouse export, alerting, deduped watch replay, or long-running pagination jobs
- connector-local credential vaulting

These are excluded on purpose:

- Calendar data routinely contains private attendees, locations, descriptions, and availability.
- Provider watch/channel behavior needs lease, renewal, callback, and replay contracts that are separate from this request-response slice.
- Full event authoring is a larger compatibility surface than the current typed runtime supports.

## Readiness And Verification Surface

`doctor()`, `health()`, `self_check()`, `simulate()`, and `introspect()` are part of the public closeout contract. They surface:

- configuration, client state, auth mode, base URL, service identity, required scopes, and request counters
- operation metadata with capability, risk, safety tier, idempotency, schemas, and AI hints
- bound capability-token verification during `invoke`
- simulation of current authorization without provider access or budget consumption
- provider-backed self-check through `users/me/calendarList?maxResults=1` when credentials are materialized
- degraded self-check for secretless credential references
- redacted auth labels and typed provider/FCP error mapping

The deterministic integration evidence is anchored on connector-local tests covering:

- calendar list/get, event list/get/create/delete, quick add, freebusy, recurring instances, and calendar lookup
- 401, 404, 429, retryable transport/server classes, JSON errors, and FCP error mapping
- base URL validation, localhost loopback allowance, redaction, credential-reference configuration, and self-check behavior
- typed native JSONL lifecycle and invocation response compatibility
- invoke rejection for wrong target, zone, capability, instance, operation, input, and resource before provider access
- resource-scoped finite grants, simulation without spending calls, multi-calendar free/busy denial, and authority invalidation across lifecycle changes

## Source Notes

- `connectors/google-calendar/src/connector.rs` defines configuration parsing, base URL policy, scope selection, lifecycle handlers, introspection, simulation, capability-token verification, and invoke dispatch.
- `connectors/google-calendar/src/client.rs` defines Calendar paths, Google auth application, retry dispatch, timeout, health probe, request metrics, percent-encoding, and provider error mapping.
- `connectors/google-calendar/src/types.rs` defines calendar, event, and freebusy request/response shapes.
- `connectors/google-calendar/src/error.rs` defines connector error classes and FCP error conversion.
- `connectors/google-calendar/manifest.toml` defines the operation catalog, network constraints, sandbox boundary, zone policy, event caps, and rate-limit pools.
- `connectors/google-calendar/tests/integration.rs` covers deterministic HTTP behavior and runtime invoke coverage.

## Verification Bundle

The dedicated tracked verification bundle is `scripts/e2e/google_calendar_connector_verification.sh`. It writes a redaction-safe artifact tree under `artifacts/e2e/google-calendar/<run-id>` by default and records the gauntlet output, manifest check, connector-local Cargo proof logs, extracted `local_non_mock` JSONL, environment metadata, replay command, and summary status.

Promotion evidence:

- Pre-promotion verifier run `sagestork-pre-20260604T153143Z` wrote its summary to `/tmp/fcp-google-calendar-e2e/sagestork-pre-20260604T153143Z/summary.json` (`sha256:fc9db13a7d0d70e5982ed6dae2695bc2c8ad46c89658b5653515e0dd6ebe8776`). The run passed `cargo_check`, `format_check`, `integration_suite`, `local_non_mock`, `local_non_mock_jsonl`, and `clippy`; it remained non-green only because README/manifest promotion metadata and the manifest `interface_hash` update were still pending.
- Extracted local non-mock evidence is `/tmp/fcp-google-calendar-e2e/sagestork-pre-20260604T153143Z/evidence/local_non_mock.jsonl` (`sha256:5546317526fefad2d076c34d39626d678d4706abeec25f2f6812ce866324e2d2`). It records redaction-safe acceptance for `gcal.list_calendars`, `self_check`, `gcal.create_event`, and pre-egress wrong-capability denial.
- Remote proof summaries are recorded for `cargo_check` on `vmi1156319`, plus `integration_suite`, `local_non_mock`, and `clippy` on `vmi1153651`.

The verification surface captures:

- runtime operation inventory and policy metadata
- deterministic WireMock coverage for Calendar API paths
- auth, endpoint policy, provider error, lifecycle, simulation, and introspection tests
- formatting, check, test, and clippy proof through `rch`
- extracted local non-mock acceptance records for `gcal.list_calendars`, `self_check`, `gcal.create_event`, and pre-egress wrong-capability denial
- redaction checks for Calendar access tokens, loopback endpoints, attendee email addresses, fixture event IDs, event summaries, event descriptions, live credential markers, and provider error-body markers
- UBS on changed files before commit

## Operator Guidance

**Prerequisites**:

- Use a Google Workspace or Google account test calendar for live verification.
- Prefer credential-reference mode when host policy should own Google secret material.
- Use loopback WireMock fixtures for routine proof.

**Dedicated environment**:

- Keep test calendars separate from personal and production calendars.
- Use `primary` only in controlled fixtures; prefer explicit calendar IDs in shared environments.
- Use historical time windows for stable list/freebusy proof.
- Treat quick-add text as provider-interpreted input and avoid ambiguous dates in live checks.

**Redaction rules**:

- Redact access tokens, credential IDs where needed, calendar IDs when sensitive, event IDs, attendee emails, organizer/creator identities, descriptions, locations, provider payloads, provider error bodies, and endpoint URLs when they reveal tenant topology.
- Verification output should use operation IDs, endpoint shapes, auth mode, host class, result counts, status/error classes, retry decisions, and payload-shape summaries.

**Common remediation**:

- If configuration fails, provide exactly one Google auth source and a service selector that resolves to `calendar:v3`.
- If live checks are degraded with `credential_injection_required`, inject host credentials before running the probe.
- If `create_event` fails validation, pass `start` and `end` as RFC3339 strings in the current runtime contract.
- If `update_event` clears data, include every field that must survive the provider `PUT`.
- If recurring instances are missing, verify the event ID is a recurring event series and the time window covers expected occurrences.
- If sync fails, do not mix `sync_token` with time filters; restart from a full sync when Google rejects an expired sync token.

**Rerun commands**:

- `RUN_ID=manual-google-calendar OUT_ROOT=/tmp/fcp-google-calendar-e2e/manual-google-calendar scripts/e2e/google_calendar_connector_verification.sh`
- `rch exec -- env CARGO_TARGET_DIR=/tmp/fcp-google-calendar-readme cargo check -p fcp-google-calendar --all-targets`
- `rch exec -- env CARGO_TARGET_DIR=/tmp/fcp-google-calendar-readme cargo test -p fcp-google-calendar --tests -- --nocapture`
- `rch exec -- env CARGO_TARGET_DIR=/tmp/fcp-google-calendar-readme cargo clippy -p fcp-google-calendar --all-targets --no-deps -- -D warnings`
- `ubs connectors/google-calendar/README.md scripts/e2e/google_calendar_connector_verification.sh`
