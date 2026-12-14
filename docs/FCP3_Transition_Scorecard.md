# FCP3 Transition Scorecard

> **Bead**: `flywheel_connectors-mm3q4` — [FCP3/P1.5]
> **Author**: WhiteCompass (SunnyMoose session, 2026-03-27)
> **Last reconciled**: Codex, 2026-05-14 (`flywheel_connectors-angoc.3`)
> **Purpose**: Living scorecard tracking legacy buckets, shims, mesh-first cutover holdouts, and migration status.

---

## Scorecard Summary

| Category | Total Items | Migrated/Resolved | Pending | Blocked |
|----------|------------|-------------------|---------|---------|
| Legacy broad buckets | 3 | 3 | 0 | 0 |
| Compatibility shims | 2 | 1 | 1 | 0 |
| Mesh-first cutover holdouts | 8 | 8 | 0 | 0 |
| Forbidden overlap debt | 7 | 7 | 0 | 0 |
| Type MOVE candidates | 9 | 9 | 0 | 0 |

**Overall Progress**: 28 / 29 items migrated or resolved (97%)

---

## Mesh-Native Cutover Gates

The Mesh-Native Architecture README row must stay `STEADY-STATE TARGET (NOT
YET OPERATIONAL)` until these gates are green from direct telemetry. The
initial `fwc mesh cutover-gates --json` surface is intentionally fail-closed:
missing live telemetry is SKIP, not GREEN. SKIP means the predicate cannot be
evaluated because dependent live infrastructure is unavailable; it never counts
as a pass.

| Gate ID | Predicate | Current Measurement | Target | How Measured |
|---------|-----------|---------------------|--------|--------------|
| `mesh-inventory-placement` | At least N connectors have identical retained executable bytes on enough distinct mesh members in a common zone. | The owner-protected host route measures local images and fresh signed peer inventories. A deployment result requires a live query. | Default N = 3, at least 2 matching holders per connector, at least 3 observed nodes. | `fwc --host <endpoint> mesh cutover-gates --live-placement --json` |
| `mesh-lifecycle-state-replication` | At least N connector histories advance within the freshness window and match current signed donor discoveries. | The protected host route compares authenticated retained singleton roots with authorized donors. A first match establishes a baseline. Deployment evidence requires repeated live measurements. | Default N = 3 connectors, at least 2 holders per root, at least 3 observed nodes and a 60s freshness window. | `fwc --host <endpoint> mesh cutover-gates --live-replication --zone z:work --json` |
| `mesh-audit-chain-quorum` | Independent remote witnesses sign the current durable zone tip within bounded staleness. | The protected host route verifies the checkpoint against the pinned committee, current membership and exact journal tip. Deployment evidence requires a fresh witnessed head. | At least one quorum-signed checkpoint, at least two distinct remote signers and a default tip age of at most 60s. | `fwc --host <endpoint> mesh cutover-gates --live-audit --zone z:work --json` |
| `mesh-policy-object-distribution` | Other mesh members hold the same applied zone bundle with a verified owner signature. | The protected host route compares live proofs bound to each peer and request. Missing or insufficient partial evidence remains skipped. | At least two remote peers plus the observer, all verifying the same owner-signed bundle. | `fwc --host <endpoint> mesh cutover-gates --live-policy --zone z:work --json` |

Gate status contract:

- `green` means the predicate is satisfied by direct current telemetry.
- `red` means the predicate was evaluated and did not satisfy the target.
- `skip` means the predicate cannot be evaluated because dependent live
  infrastructure or telemetry routes are unavailable. SKIP does not count as a
  failure, but it also does not count as a pass.

Proxy signals that do not satisfy the gates by themselves: README wording,
presence of mesh crates, unit tests for mesh building blocks, host-first
connector status, or sync/transfer logs without the required predicate fields.

Configuration details: [Mesh Cutover Gates Configuration](configuration/cutover_gates.md).
Operator recovery steps: [Mesh Cutover Gates Runbook](runbooks/mesh_cutover_gates.md).
Three-node live proof harness:
`bash scripts/e2e/mesh_cutover_gates_3node.sh --hosts <a>,<b>,<c>`.

---

## 1. Legacy Broad Buckets (to be carved)

| Bucket | Current Location | Target | Status | Tracking Bead |
|--------|-----------------|--------|--------|--------------|
| Execution types in fcp-core | fcp-core/src/protocol.rs, connector.rs | fcp-kernel | MIGRATED (fcp-kernel/src/execution_control.rs, 21KB) | whkbp (CLOSED) |
| Policy types in fcp-core | fcp-core/src/policy.rs, capability.rs | fcp-policy | MIGRATED (fcp-policy/src/lib.rs, 6.1KB) | q1d0x (CLOSED) |
| Evidence types in fcp-core | fcp-core/src/audit.rs, health.rs, checkpoint.rs | fcp-evidence | MIGRATED (fcp-evidence/src/lib.rs, 4.4KB) | 2m2hl (CLOSED) |

---

## 2. Compatibility Shims

Phase I.1 reconciliation: the bridge-plan guess that these were
`fcp_core::compat::policy` and `fcp_core::compat::evidence` modules was false
for the current checkout. No such `fcp-core` modules or callers exist. The
remaining SDK shims are listed below; see
[`docs/cleanup/shim_inventory.md`](cleanup/shim_inventory.md) for the
machine-readable inventory.

| Shim | Location | Purpose | Delete After | Status |
|------|----------|---------|-------------|--------|
| ConnectorErrorMapping | fcp-sdk/src/error_mapping.rs | First-class SDK error mapping contract | legacy `fcp_sdk::migration` trait re-export removed | MIGRATED (`flywheel_connectors-angoc.3.7`) |
| ConnectorRuntime | fcp-sdk/src/runtime.rs | First-class SDK lifecycle helper | migrated out of migration namespace | MIGRATED (`flywheel_connectors-angoc.3.6`) |

---

## 3. Mesh-First Cutover Holdouts

The teaching-surface rewrite bead `flywheel_connectors-z1nkz.1` is already
closed. The rows below are not onboarding prose that still tells contributors
to build host-first systems; they are runtime and ownership seams that still
block the final mesh-first cutover.

| Holdout | Current Owner | Target Owner | Impact | Status |
|---------|--------------|-------------|--------|--------|
| Enforcement pipeline ordering | fcp-host (enforcement.rs) | fcp-core (canonical order) | SDKs can't replicate enforcement | RESOLVED (01eebe074: EnforcementCheckOrder) |
| Health aggregation model | fcp-host (health.rs) | fcp-core (`AggregateHealthState`, `CompositeHealthSnapshot`) | SDKs can't aggregate health | RESOLVED (`fa2c573f`: fcp-core health aggregation model + tests) |
| Rollout decision logic | fcp-host (rollout.rs) | fcp-kernel (RolloutDecision) | Non-host platforms can't evaluate rollouts | MIGRATED (fcp-kernel/src/execution_control.rs) |
| Progress emission | fcp-host (progress.rs) | fcp-kernel (ProgressUpdate) | Agents can't consume progress generically | MIGRATED (fcp-kernel/src/execution_control.rs) |
| Cancellation semantics | fcp-host (cancellation.rs) | fcp-kernel (CancelReason) | SDKs can't implement cancel | MIGRATED (fcp-kernel/src/execution_control.rs) |
| Readiness model | fwc (readiness.rs) | fcp-core (ReadinessContract) | Multiple CLIs can't share readiness | MIGRATED (fwc/src/truth.rs KnowledgeState) |
| Policy manipulation | fwc (policy_cmd.rs) | fcp-host RPC | CLI bypasses host for policy | MIGRATED (fwc routes through --host) |
| Credential storage | fwc (credential_store.rs) | fcp-core (`CredentialBackend` trait) | No standard credential interface | RESOLVED (`fa2c573f`: mesh-native credential backend contract + tests; fwc local store remains an implementation) |

---

## 4. Forbidden Overlap Debt (from P1.2)

| ID | Overlap | Owner Map Resolution | Status |
|----|---------|---------------------|--------|
| F1 | Health aggregation (fcp-core vs fcp-host) | fcp-core owns aggregation model | RESOLVED (`fa2c573f`: `AggregateHealthState` + `CompositeHealthSnapshot`) |
| F2 | Rollout decisions (fcp-core vs fcp-host) | Move to fcp-kernel | RESOLVED (RolloutDecision in fcp-kernel) |
| F3 | Enforcement ordering (fcp-host only) | Declare in fcp-core | RESOLVED (01eebe074: EnforcementCheckOrder) |
| F4 | Progress/cancellation (fcp-host only) | Move to fcp-kernel | RESOLVED (CancelReason, ProgressUpdate in fcp-kernel) |
| F5 | Readiness duplication (fcp-core vs fwc) | fwc truth.rs owns contract | RESOLVED (KnowledgeState taxonomy) |
| F6 | CLI policy manipulation (fwc direct crypto) | Route through fcp-host RPC | RESOLVED (fwc uses --host for policy) |
| F7 | Credential store (fwc only) | Define trait in fcp-core | RESOLVED (`fa2c573f`: `CredentialBackend`) |

---

## 5. Type MOVE Candidates

| Type | From | To | Phase | Status |
|------|------|----|-------|--------|
| CancelReason | fcp-host::cancellation | fcp-kernel | P2.1 | MIGRATED |
| CleanupBehavior | fcp-host::cancellation | fcp-kernel | P2.1 | MIGRATED |
| ProgressUpdate | fcp-host::progress | fcp-kernel | P2.1 | MIGRATED |
| RolloutDecision | fcp-host::rollout | fcp-kernel | P2.1 | MIGRATED |
| RolloutEvidence | fcp-host::rollout | fcp-kernel | P2.1 | MIGRATED |
| RolloutObservation | fcp-host::rollout | fcp-kernel | P2.1 | MIGRATED |
| EnforcementCheckOrder | (new) | fcp-core | P2.1 | RESOLVED (01eebe074) |
| ReadinessContract | (new) | fwc truth model | P2.2 | RESCOPED (`fwc/src/truth.rs` `KnowledgeState` owns the operator truth/readiness taxonomy; F5 resolved) |
| CredentialStore trait | (new) | fcp-core | P2.3 | RESOLVED (`fa2c573f`: `CredentialBackend` trait in fcp-core) |

---

## Deletion-Wave Status

This table is the quick audit entrypoint for the `flywheel_connectors-z1nkz`
family. It tells reviewers which deletion wave already has preservation
artifacts and which wave still depends on open cutover work.

| Wave | Status | Primary artifacts | Notes |
|------|--------|-------------------|-------|
| `flywheel_connectors-z1nkz.1` teaching rewrite | CLOSED | README framing, `docs/OPERATIONAL_MODEL_VERSIONS.md`, `docs/FWC_Host_First_Truthfulness_Playbook.md`, `crates/fwc/docs/truthfulness-model.md` | Surviving docs now teach host-backed operation as a transitional boundary, not the end-state architecture |
| `flywheel_connectors-z1nkz.2` runtime/control-plane deletion | CLOSED | `docs/FCP3_Retirement_Kill_List.md`, scoreboard row-state updates, replacement-proof citations in those rows | Commit `7bb4bb80` (deprecated nonce + async imports), `fa2c573f` (enforcement/health/credential) |
| `flywheel_connectors-z1nkz.3` workflow-preservation index | CLOSED | `docs/FCP3_Workflow_Preservation_Evidence.md`, `docs/FCP3_Acceptance_Contracts.md`, `docs/FCP3_Pre_Cutover_Baseline.md`, this scorecard | Indexed evidence bundle with per-wave before/after tables, rerun commands, and artifact pointers |

---

## Proof Artifacts

Key evidence backing this scorecard:
- **Crate carving**: fcp-kernel (38KB), fcp-policy (6.1KB), fcp-evidence (4.4KB) all exist with tests
- **Type MOVEs**: `CancelReason`, `CleanupBehavior`, `ProgressUpdate`, `RolloutDecision`, `RolloutEvidence`, `RolloutObservation` all in `fcp-kernel/src/execution_control.rs`
- **Core ownership repairs**: `EnforcementCheckOrder`, `AggregateHealthState`/`CompositeHealthSnapshot`, and `CredentialBackend` live in `fcp-core` (`fa2c573f`); the readiness truth taxonomy is intentionally owned by `fwc/src/truth.rs`
- **Phase I.2 overlap ledger**: `docs/cleanup/forbidden_overlap_status.md` has `pending=0 resolved=3`, with detail beads `angoc.3.3`, `angoc.3.4`, and `angoc.3.5` closed
- **E2E proof**: 423bu.3 epic (10 children CLOSED) - full invoke flow proven
- **Live verification**: kzabz epic (5 children CLOSED) - 7 connectors verified
- **Performance**: tr2xx epic (6 children CLOSED) - benchmarks + CI gate
- **Gossip upgrade**: br21t epic (6 children CLOSED) - XOR filter + IBLT production
- **Teaching-surface rewrite**: `flywheel_connectors-z1nkz.1` (CLOSED, 2026-04-11) - surviving docs now frame host-first as a transitional boundary rather than the long-term architecture
- **Runtime scaffolding deletion**: `flywheel_connectors-z1nkz.2` (2026-04-19) - deleted deprecated `ChaCha20Nonce::generate()`, migrated raw `asupersync::signal` in fcp-host to `fcp_async_core::signal`, cleaned raw `asupersync::` test imports in fcp-graphql, updated kill list scoreboard from `owner-bead-closed` to `deleted`/`quarantine-blessed` reflecting actual code state
- **Bead graph**: 68 open beads remaining (from 2200+), 24 actionable

---

## Update Protocol

This scorecard should be updated:
- After each crate carving (P2.x) -- mark items as MIGRATED
- After each compatibility shim removal -- mark as DELETED
- After each mesh-first cutover holdout migration -- mark as MIGRATED
- After each forbidden overlap resolution -- mark as RESOLVED

**Format**: `| item | ... | MIGRATED (2026-XX-XX, commit abc123) |`

---

*This is a living document. Keep it current as the FCP3 migration progresses.*
