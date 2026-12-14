//! Durable host-side admin state for connector lifecycle and configuration.
//!
//! This module extracts the host binary's persisted lifecycle snapshot into a
//! reusable library component and widens it into a canonical admin-state model
//! for later `fwc` lifecycle/config work. The current focus is the storage
//! shape, monotonic journal semantics, and persistence invariants.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use blake3::hash;
use chrono::{DateTime, Utc};
use fcp_async_core::sync::RwLock;
use fcp_kernel::{
    ConnectorHealth, ConnectorId, LifecycleError, LifecycleManager, LifecycleRecord,
    LifecycleState, LifecycleStatus, TransitionReason,
};
pub use fcp_mesh::planner::SimulateResourceAvailability;
use fcp_prelude::{
    ApprovalToken, CapabilityConstraints, CapabilityGrant, CapabilityId, CapabilityToken,
    CredentialId, InstanceId, ObjectPlacementPolicy, OperationId,
};
use semver::Version;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    HostError, HostResult, ManagedNetworkConstraints, RuntimeNetworkEnforcement,
    discovery::ConnectorSummary, supervisor::ConnectorPrewarmConfig,
};

mod capability_usage;
mod mesh_invocations;
mod native_checkpoint;
mod retained_deployments;
mod telegram_restart;
mod usage_budget;
pub use capability_usage::InvocationResponseBudget;
use capability_usage::{CapabilityUsageLedger, CapabilityUsageScope};
pub use mesh_invocations::*;
pub use native_checkpoint::*;
pub use retained_deployments::RetainedDeployment;
use retained_deployments::RetainedDeployments;
pub use telegram_restart::*;

const HOST_ADMIN_STATE_SNAPSHOT_VERSION: u32 = 1;
const REDACTED_CONFIG_VALUE: &str = "[REDACTED]";

/// Canonical connector inventory entry persisted and applied by the host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedConnectorConfig {
    /// Canonical connector identifier.
    pub id: String,
    /// Executable path for the connector binary.
    pub binary: String,
    /// Operator-admitted SHA-256 of the main executable, as 64 hexadecimal
    /// digits. Package installs populate this from the verified artifact.
    ///
    /// Pinned native execution requires an immutable executable image; the
    /// host refuses platforms that cannot provide it. WASI compiles the exact
    /// bytes checked against this digest. This does not pin shared libraries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_sha256: Option<String>,
    /// Optional connector manifest TOML path used by the host to derive
    /// operation-level enforcement metadata, including
    /// `provides.operations.*.network_constraints`.
    ///
    /// Relative paths are resolved by the host process from its current
    /// working directory when it loads the managed inventory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_path: Option<String>,
    /// Optional display name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Optional description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Additional argv entries passed to the connector subprocess.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    /// Connector-specific environment overrides.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    /// Optional persisted config payload forwarded to `configure`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<Value>,
    /// Optional category labels surfaced by discovery.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub categories: Vec<String>,
    /// Optional explicit semantic version override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Allowed invocation zones. The host gateway rejects any connector
    /// RPC whose config leaves this list empty, and rejects any
    /// `InvokeRequest` whose `zone_id` is not present here even with a
    /// structurally-valid capability token. Production deployments must pin
    /// every connector to its declared `home/allowed_sources` set per the
    /// manifest's `[zones]` section.
    /// br-flywheel_connectors-by4vu.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_zones: Vec<String>,
    /// Allowed connector operations — when non-empty, the host gateway
    /// rejects any `InvokeRequest` whose `operation` is not in this
    /// list, even if the connector's runtime introspection advertises
    /// the operation and the capability token's `capability` claim
    /// matches what the connector self-reports.
    ///
    /// Closes the manifest-allowed-operations enforcement gap on
    /// `br-ike8x` (which itself was a follow-up from the br-2ot4f
    /// cross-crate audit pass). Without this list, the operation
    /// gate runs entirely off `tool.capability` from the connector's
    /// own introspection — so a connector that decides to expose a
    /// new operation under a permissive capability id can be invoked
    /// through it as long as the caller holds a token for THAT id.
    /// Operators that pin the operation list per connector
    /// (mirroring the `[provides.operations]` section of the
    /// manifest TOML) get defense-in-depth: even a malicious or
    /// drifted connector binary cannot expose an op the operator
    /// did not approve.
    ///
    /// Empty (the default) preserves pre-pinning behavior so
    /// existing inventories don't break. Production deployments
    /// should pin the list per connector. Unlike `allowed_zones`,
    /// an empty operation list remains a legacy fall-through.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_operations: Vec<String>,
    /// Fail closed on live invokes unless `manifest_path` declares
    /// `network_constraints` for the requested operation and the selected
    /// execution path can enforce them.
    ///
    /// Native subprocess connectors can open their own sockets unless a
    /// host-mediated egress path is explicitly wired. This flag keeps
    /// sandbox-enforced deployments honest by refusing to dispatch operations
    /// whose operation-level network constraints cannot be proven from the
    /// connector manifest.
    #[serde(default, skip_serializing_if = "is_false")]
    pub enforce_operation_network_constraints: bool,
    /// br-v2kt4: explicit fail-closed flag for empty
    /// `allowed_operations` lists. Empty `allowed_zones` now fail
    /// closed unconditionally as a missing zone envelope; this flag
    /// only controls whether an empty operation allow-list rejects
    /// every operation or preserves the legacy operation fall-through.
    ///
    /// New deployments should set this to `true` and explicitly
    /// populate the allowlists. Existing deployments deserialize
    /// with the flag absent and continue to behave as before. See
    /// docs/audit/security-audit-saas-alpha-2026-05-02.md §b.
    #[serde(default, skip_serializing_if = "is_false")]
    pub enforce_empty_allow_lists: bool,
    /// Host-side runtime network enforcement mode. This is operator-approved
    /// inventory state, distinct from connector runtime introspection.
    #[serde(
        default,
        skip_serializing_if = "RuntimeNetworkEnforcement::is_legacy_unspecified"
    )]
    pub runtime_network_enforcement: RuntimeNetworkEnforcement,
    /// Host-owned connector startup prewarm policy.
    ///
    /// This is persisted operator intent, not connector introspection. The
    /// production host must validate it before launching or checking out any
    /// process so prewarm evidence cannot be confused with the default
    /// on-demand startup path.
    #[serde(default, skip_serializing_if = "is_default_prewarm_config")]
    pub prewarm: ConnectorPrewarmConfig,
    /// Per-operation network policy used by the host runtime path.
    ///
    /// Keys are operation ids. Values are host-managed constraints that can
    /// include explicitly supported config-derived placeholders.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub operation_network_constraints: BTreeMap<String, ManagedNetworkConstraints>,
    /// Operator override for the cancellation deadline of this connector's
    /// operations, in milliseconds (`flywheel_connectors-861lx`).
    ///
    /// When `Some`, this wins over the per-archetype defaults (1 s for
    /// bounded one-shot archetypes, 10 s for long-lived archetypes). The
    /// host fails closed when an operation tracked with this connector
    /// ignores its cancellation past the deadline: the connector
    /// subprocess is force-terminated (SIGTERM grace, then SIGKILL) and
    /// the cancellation audit event carries `forced = true`. Must be > 0.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cancellation_deadline_ms: Option<u64>,
}

/// Live connector inventory mutation kind handled by the host admin plane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectorInventoryMutationKind {
    /// Add a new connector to the managed inventory.
    Install,
    /// Replace an existing connector entry in the managed inventory.
    Update,
}

/// Host admin API request for a live connector inventory mutation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectorInventoryMutationRequest {
    /// Requested mutation kind.
    pub kind: ConnectorInventoryMutationKind,
    /// Preview the mutation against the live host inventory without persisting or applying it.
    #[serde(default, skip_serializing_if = "is_false")]
    pub dry_run: bool,
    /// Connector entry to persist and apply.
    pub connector: ManagedConnectorConfig,
}

/// Result of reconciling the live subprocess registry to a new inventory.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectorInventoryApplyReport {
    /// Connector identifiers newly added to the live registry.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub added: Vec<String>,
    /// Connector identifiers whose subprocess/config was refreshed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub updated: Vec<String>,
    /// Connector identifiers removed from the live registry.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub removed: Vec<String>,
    /// Connector identifiers left unchanged.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unchanged: Vec<String>,
    /// New registry version visible to cache-aware clients.
    pub registry_version: u64,
}

/// Host admin API response after persisting and applying an inventory mutation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectorInventoryMutationResponse {
    /// Requested mutation kind.
    pub kind: ConnectorInventoryMutationKind,
    /// Whether this response is a preview only.
    #[serde(default, skip_serializing_if = "is_false")]
    pub dry_run: bool,
    /// Managed connectors file written by the host.
    pub connectors_file: String,
    /// Previous connector entry when this was an update. Canonical-state
    /// object-ID and MAC keys in the environment are redacted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous: Option<ManagedConnectorConfig>,
    /// Current persisted connector entry with canonical-state environment keys
    /// redacted. This projection must not be replayed as raw configuration.
    pub current: ManagedConnectorConfig,
    /// Total connector count after the mutation.
    pub inventory_size: usize,
    /// Live registry reconciliation summary.
    pub apply: ConnectorInventoryApplyReport,
    /// Admin-state reconciliation summary after the live registry changed.
    pub admin_state: StartupReconciliationReport,
}

/// An explicit, pinned deployment to restore through the host rollback route.
///
/// The host validates the executable bytes and manifest before changing runtime
/// ownership. A version label or a settings revision alone is not a target.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectorPinnedRollbackRequest {
    /// Canonical identifier of the connector being restored.
    pub connector_id: String,
    /// Previous rollout version the supplied manifest must identify.
    pub to_version: Version,
    /// Complete operator-supplied inventory with a required executable pin.
    pub connector: ManagedConnectorConfig,
    /// Optional explanation recorded with the completed rollback.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// A completed restoration of the supplied pinned deployment.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectorPinnedRollbackResponse {
    /// Canonical connector identifier.
    pub connector_id: String,
    /// Persisted rollout state after restoration.
    pub state: LifecycleState,
    /// Deployment replaced by the rollback.
    pub from_version: Version,
    /// Restored and pinned deployment version.
    pub to_version: Version,
    /// Operator-facing explanation of the restoration.
    pub message: String,
    /// Registry generation containing the restored deployment.
    pub registry_version: u64,
    /// Whether the exact verified deployment was published in the registry.
    /// Disabled or uninstalled connectors retain it as a dormant deployment.
    pub runtime_restored: bool,
    /// Execution intent after restoration, preserving existing denial.
    pub desired_state: DesiredRuntimeState,
}

/// A health-policy evaluation, optionally followed by verified restoration.
///
/// The flattened fields retain the ordinary rollout outcome contract. Runtime
/// restoration is reported separately and only after the pinned deployment,
/// managed inventory, and durable lifecycle authority were all published.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RolloutEvaluateResponse {
    /// Persisted rollout result and evidence for the observed deployment.
    #[serde(flatten)]
    pub outcome: fcp_kernel::RolloutOutcome,
    /// Verified restoration selected by this evaluation's rollback policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_rollback: Option<ConnectorPinnedRollbackResponse>,
}

/// Read-only lifecycle authority captured before preparing a rollback target.
///
/// This token belongs to one store instance and one connector journal revision.
/// It is neither serializable nor sufficient to claim runtime restoration.
#[derive(Debug, Clone)]
pub struct ConnectorRollbackPreparation {
    connector_id: ConnectorId,
    from_version: Version,
    to_version: Version,
    lifecycle_state: LifecycleState,
    original_desired_state: DesiredRuntimeState,
    expected_journal_sequence: u64,
    store_identity: Arc<AtomicBool>,
}

impl ConnectorRollbackPreparation {
    /// Version whose runtime is being replaced.
    #[must_use]
    pub const fn from_version(&self) -> &Version {
        &self.from_version
    }

    /// Previous version authorized as the rollback target.
    #[must_use]
    pub const fn to_version(&self) -> &Version {
        &self.to_version
    }

    /// Whether the restored deployment may become executable.
    #[must_use]
    pub const fn should_activate(&self) -> bool {
        desired_state_allows_execution(self.original_desired_state)
    }

    /// Execution intent captured before rollback began.
    #[must_use]
    pub const fn original_desired_state(&self) -> DesiredRuntimeState {
        self.original_desired_state
    }

    fn require_snapshot<'a>(
        &self,
        snapshot: &'a HostAdminStateSnapshot,
        expected_sequence: u64,
        expected_desired: DesiredRuntimeState,
    ) -> Result<&'a LifecycleRecord, LifecycleError> {
        let state = snapshot.connectors.get(&self.connector_id).ok_or_else(|| {
            LifecycleError::NotFound {
                connector_id: self.connector_id.clone(),
            }
        })?;
        if state.last_journal_sequence != expected_sequence
            || state.desired_state != expected_desired
        {
            return Err(invocation_state_error(
                "connector authority changed during runtime rollback; inspect current lifecycle state before retrying",
            ));
        }
        let record = state.lifecycle.as_ref().ok_or_else(|| {
            invocation_state_error("connector rollout record disappeared during runtime rollback")
        })?;
        if record.connector_id != self.connector_id
            || record.version != self.from_version
            || record.previous_version.as_ref() != Some(&self.to_version)
            || record.state != self.lifecycle_state
        {
            return Err(invocation_state_error(
                "connector rollout changed during runtime rollback; refusing stale finalization",
            ));
        }
        if snapshot.next_journal_sequence == u64::MAX {
            return Err(invocation_state_error(
                "runtime rollback cannot exhaust the admin journal sequence",
            ));
        }
        Ok(record)
    }
}

/// Exclusive metadata authority after a rollback durably denied execution.
///
/// The host must retire the exact old runtime and publish the verified target
/// before finalizing this token. Intervening connector metadata writes invalidate
/// it, including another disable request that leaves the desired value unchanged.
#[derive(Debug)]
pub struct ConnectorRollbackGuard {
    preparation: ConnectorRollbackPreparation,
    expected_journal_sequence: u64,
    reason: Option<String>,
}

impl ConnectorRollbackGuard {
    /// Version whose runtime is being replaced.
    #[must_use]
    pub const fn from_version(&self) -> &Version {
        self.preparation.from_version()
    }

    /// Previous version authorized as the rollback target.
    #[must_use]
    pub const fn to_version(&self) -> &Version {
        self.preparation.to_version()
    }

    /// Whether the restored deployment may become executable.
    #[must_use]
    pub const fn should_activate(&self) -> bool {
        self.preparation.should_activate()
    }

    /// Execution intent captured before rollback began.
    #[must_use]
    pub const fn original_desired_state(&self) -> DesiredRuntimeState {
        self.preparation.original_desired_state()
    }
}

// ── Lifecycle transition RPC types ──────────────────────────────────────────

/// Lifecycle transition action requested via the host admin API.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LifecycleAction {
    /// Enable a connector (set desired state to `Enabled`).
    Enable,
    /// Disable a connector without uninstalling (set desired state to `Disabled`).
    Disable,
    /// Restart a running connector (disable then re-enable).
    Restart,
    /// Reload connector configuration without a full restart.
    Reload,
    /// Remove a connector from active use (set desired state to `Uninstalled`).
    Uninstall,
    /// Promote a canary deployment to production.
    Promote,
}

/// Host admin API request for a lifecycle state transition.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LifecycleTransitionRequest {
    /// Requested lifecycle action.
    pub action: LifecycleAction,
    /// Optional human-readable reason for the transition.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Optional actor or subsystem requesting the transition.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initiated_by: Option<String>,
    /// Preview the transition without persisting it.
    #[serde(default, skip_serializing_if = "is_false")]
    pub dry_run: bool,
}

/// Host admin API response after a lifecycle state transition.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LifecycleTransitionResponse {
    /// Connector identifier.
    pub connector_id: String,
    /// Action that was performed.
    pub action: LifecycleAction,
    /// Whether this was a preview only.
    #[serde(default, skip_serializing_if = "is_false")]
    pub dry_run: bool,
    /// Desired state before the transition.
    pub previous_desired_state: DesiredRuntimeState,
    /// Desired state after the transition.
    pub current_desired_state: DesiredRuntimeState,
    /// Observed state at the time of the transition.
    pub observed_state: ObservedRuntimeState,
    /// Lifecycle record if available after the transition.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lifecycle_status: Option<LifecycleStatus>,
    /// Journal sequence number for this transition.
    pub journal_sequence: u64,
    /// Timestamp of the transition.
    pub transitioned_at: DateTime<Utc>,
}

/// Host admin API request for querying the admin state journal.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JournalQueryRequest {
    /// Optional connector ID filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connector_id: Option<String>,
    /// Only return entries after this sequence number.
    #[serde(default)]
    pub after_sequence: u64,
    /// Maximum number of entries to return.
    #[serde(default = "default_journal_limit")]
    pub limit: usize,
}

const fn default_journal_limit() -> usize {
    100
}

/// Host admin API response for a journal query.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JournalQueryResponse {
    /// Journal entries matching the query.
    pub entries: Vec<AdminStateJournalEntry>,
    /// Total number of entries in the journal (before filtering).
    pub total_entries: usize,
    /// Highest sequence number in the response.
    pub latest_sequence: u64,
}

// ── Logs, events, and receipt query types ───────────────────────────────────

/// Severity level for host-side log entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogSeverity {
    Debug,
    Info,
    Warn,
    Error,
}

/// A single structured log entry from the host control plane.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostLogEntry {
    /// Monotonic sequence within the host log.
    pub sequence: u64,
    /// Connector that produced the log, if applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connector_id: Option<String>,
    /// Log severity.
    pub severity: LogSeverity,
    /// Log message.
    pub message: String,
    /// Structured fields attached to this log entry.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub fields: BTreeMap<String, Value>,
    /// Timestamp of the log entry.
    pub timestamp: DateTime<Utc>,
}

/// Host admin API request for querying logs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogQueryRequest {
    /// Optional connector ID filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connector_id: Option<String>,
    /// Minimum severity to include.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_severity: Option<LogSeverity>,
    /// Only return entries after this sequence number.
    #[serde(default)]
    pub after_sequence: u64,
    /// Maximum number of entries to return.
    #[serde(default = "default_journal_limit")]
    pub limit: usize,
}

/// Host admin API response for a log query.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogQueryResponse {
    /// Log entries matching the query.
    pub entries: Vec<HostLogEntry>,
    /// Highest sequence number in the response.
    pub latest_sequence: u64,
}

/// Host-side event kind for the control plane event stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostEventKind {
    /// Connector lifecycle state changed.
    LifecycleTransition,
    /// Connector health check result.
    HealthCheck,
    /// Configuration revision applied.
    ConfigRevision,
    /// Rollout decision made.
    RolloutDecision,
    /// Supply chain verification completed.
    SupplyChainVerification,
    /// Admin state drift detected.
    DriftDetected,
    /// Connector started or stopped.
    ConnectorStateChange,
}

/// A single host control-plane event.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostEvent {
    /// Unique event identifier.
    pub event_id: String,
    /// Event kind.
    pub kind: HostEventKind,
    /// Related connector, if applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connector_id: Option<String>,
    /// Human-readable summary.
    pub summary: String,
    /// Structured payload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<Value>,
    /// Event timestamp.
    pub timestamp: DateTime<Utc>,
    /// Whether this event has been acknowledged.
    #[serde(default)]
    pub acknowledged: bool,
}

/// Host admin API request for querying events.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventQueryRequest {
    /// Optional connector ID filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connector_id: Option<String>,
    /// Optional event kind filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<HostEventKind>,
    /// Only include unacknowledged events.
    #[serde(default)]
    pub unacknowledged_only: bool,
    /// Maximum number of events to return.
    #[serde(default = "default_journal_limit")]
    pub limit: usize,
}

/// Host admin API response for an event query.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventQueryResponse {
    /// Events matching the query.
    pub events: Vec<HostEvent>,
    /// Total unacknowledged event count.
    pub unacknowledged_count: usize,
}

/// Host admin API request for a cursor-based page of control-plane events.
///
/// The cursor names an event in the global journal, before query filters are
/// applied. An absent cursor starts at the beginning; an unknown cursor is
/// reported explicitly and never silently restarts the query.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventPageQueryRequest {
    /// Event filters and requested page size (clamped to 1..=1000).
    pub query: EventQueryRequest,
    /// Resume strictly after this previously observed event.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_event_id: Option<String>,
}

/// One consistent page from the host's retained control-plane journal.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventPageQueryResponse {
    /// Matching events in journal order.
    pub events: Vec<HostEvent>,
    /// The requested cursor, echoed without modification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_event_id: Option<String>,
    /// Whether the requested cursor exists; absent for an initial query.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor_found: Option<bool>,
    /// Resume cursor for the next page or poll.
    ///
    /// When more matches remain this is the last returned event. Otherwise it
    /// advances over filtered events to the journal's observed end. Cursors
    /// belong to this host's journal, not to a connector's provider stream.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    /// Another matching event was observed beyond this page.
    pub has_more: bool,
}

/// Host admin API request for acknowledging events.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventAcknowledgeRequest {
    /// Event IDs to acknowledge.
    pub event_ids: Vec<String>,
}

/// Host admin API response after acknowledging events.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventAcknowledgeResponse {
    /// Number of events acknowledged.
    pub acknowledged_count: usize,
    /// Event IDs that were not found.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_found: Vec<String>,
}

/// Host admin API request for querying operation receipts.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReceiptQueryRequest {
    /// Connector ID filter.
    pub connector_id: String,
    /// Optional operation name filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation: Option<String>,
    /// Only return receipts after this timestamp.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<DateTime<Utc>>,
    /// Maximum number of receipts to return.
    #[serde(default = "default_journal_limit")]
    pub limit: usize,
}

/// A summarized operation receipt from the host.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReceiptSummary {
    /// Unique receipt identifier.
    pub receipt_id: String,
    /// Connector that executed the operation.
    pub connector_id: String,
    /// Operation name.
    pub operation: String,
    /// Whether the operation succeeded.
    pub success: bool,
    /// Execution duration in milliseconds.
    pub duration_ms: u64,
    /// Idempotency key if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
    /// Timestamp of execution.
    pub executed_at: DateTime<Utc>,
}

/// Host admin API response for a receipt query.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReceiptQueryResponse {
    /// Receipts matching the query.
    pub receipts: Vec<ReceiptSummary>,
    /// Total receipt count for this connector.
    pub total_receipts: usize,
}

/// Payload-free binding of a host-local idempotency key to invocation effects.
///
/// Both digests use canonical CBOR with separate, versioned BLAKE3 domains.
/// They are not provider reconciliation evidence or a committed-result cache.
/// A binding exists only while its invocation history is retained.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvocationIdempotency {
    /// Digest of zone, verified principal, connector, operation and opaque key.
    pub scope_digest: String,
    /// Digest of effect-affecting input, context and provenance.
    pub effect_digest: String,
}

impl InvocationIdempotency {
    /// Bind a request after preflight has established its authoritative principal.
    ///
    /// Request identity, top-level credentials, tracing, deadlines and lease
    /// generations may change on a retry. Locale, pagination, routing tags and
    /// provenance remain bound; the reserved host parent-request correlation
    /// tag is excluded. Input is bound in full, including any nested sampling
    /// dispatch credentials, so changing such input conservatively refuses reuse.
    ///
    /// # Errors
    ///
    /// Rejects invalid principal metadata, oversized keys or noncanonical data.
    pub fn from_request(
        request: &fcp_kernel::InvokeRequest,
        verified_principal: &str,
    ) -> HostResult<Option<Self>> {
        let Some(key) = request.idempotency_key.as_deref() else {
            return Ok(None);
        };
        let scope_digest = Self::scope_digest_for(
            &request.zone_id,
            verified_principal,
            &request.connector_id,
            &request.operation,
            key,
        )?;
        let effect_digest = invocation_effect_digest(request)?;
        Ok(Some(Self {
            scope_digest,
            effect_digest,
        }))
    }

    /// Compute the exact authorized-key binding without retaining an input or token.
    ///
    /// Reconciliation clients may compare this digest with durable invocation
    /// metadata. A matching key binding alone is not completion evidence and
    /// does not authorize retrying, replaying a result, or changing an effect.
    ///
    /// # Errors
    /// Rejects invalid principal metadata, oversized keys or noncanonical data.
    pub fn scope_digest_for(
        zone: &fcp_core::ZoneId,
        verified_principal: &str,
        connector: &ConnectorId,
        operation: &OperationId,
        key: &str,
    ) -> HostResult<String> {
        validate_invocation_metadata(verified_principal, "verified principal")?;
        if key.len() > fcp_core::MAX_IDEMPOTENCY_KEY_LEN {
            return Err(HostError::InvalidFilter(
                "invalid invocation idempotency key".to_string(),
            ));
        }
        invocation_idempotency_digest(
            "fcp.host.invocation.scope.v1",
            &(
                zone.as_str(),
                verified_principal,
                connector.as_str(),
                operation.as_str(),
                key,
            ),
        )
    }

    /// Bind an opaque transport alias without interpreting capability claims.
    ///
    /// This is the same namespace used by transparent mesh relays. Live
    /// verified admissions retain it alongside their principal-scoped binding
    /// so changing routes or verification vantage cannot escape an unresolved
    /// exact-token key. Renewed credentials remain a different opaque scope.
    ///
    /// # Errors
    ///
    /// Rejects malformed assertion metadata, an invalid idempotency key, or
    /// capability/effect data that cannot be canonically encoded.
    pub fn from_relay_request(
        request: &fcp_kernel::InvokeRequest,
        asserted_principal: Option<&str>,
    ) -> HostResult<Option<Self>> {
        if request.idempotency_key.is_none() {
            return Ok(None);
        }
        let capability_digest = invocation_relay_capability_digest(request)?;
        Self::from_relay_parts(request, &capability_digest, asserted_principal)
    }

    fn from_relay_parts(
        request: &fcp_kernel::InvokeRequest,
        capability_digest: &str,
        asserted_principal: Option<&str>,
    ) -> HostResult<Option<Self>> {
        let Some(key) = request.idempotency_key.as_deref() else {
            return Ok(None);
        };
        request.validate_idempotency_key().map_err(|_| {
            HostError::InvalidFilter("invalid mesh invocation idempotency key".to_string())
        })?;
        if let Some(asserted) = asserted_principal {
            validate_invocation_metadata(asserted, "asserted principal")?;
        }
        Ok(Some(Self {
            scope_digest: invocation_idempotency_digest(
                "fcp.host.mesh.relay.scope.v1",
                &(
                    request.zone_id.as_str(),
                    request.connector_id.as_str(),
                    request.operation.as_str(),
                    capability_digest,
                    key,
                ),
            )?,
            effect_digest: invocation_idempotency_digest(
                "fcp.host.mesh.relay.effect.v1",
                &(invocation_effect_digest(request)?, asserted_principal),
            )?,
        }))
    }

    fn validate(&self) -> HostResult<()> {
        for digest in [&self.scope_digest, &self.effect_digest] {
            if digest.len() != 64
                || !digest
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            {
                return Err(HostError::InvalidFilter(
                    "invocation idempotency digests must be 64 lowercase hexadecimal characters"
                        .to_string(),
                ));
            }
        }
        Ok(())
    }
}

fn invocation_relay_capability_digest(request: &fcp_kernel::InvokeRequest) -> HostResult<String> {
    let capability = request.capability_token.raw().to_cbor().map_err(|_| {
        HostError::InvalidFilter(
            "mesh invocation capability binding could not be encoded".to_string(),
        )
    })?;
    invocation_idempotency_digest("fcp.host.mesh.relay.capability.v1", &capability)
}

fn invocation_effect_digest(request: &fcp_kernel::InvokeRequest) -> HostResult<String> {
    let mut context = request.context.clone().unwrap_or_default();
    context.trace_id = None;
    // Sampling adds this reserved correlation link when it creates a new
    // child request. The parent attempt ID is not part of the child effect.
    context.request_tags.remove("fcp.host.parent_request_id");
    let mut provenance = request.provenance.clone();
    if let Some(provenance) = &mut provenance {
        // The semantic elevation and origin remain bound. Renewing the
        // authorization proving them must not change the effect identity.
        provenance.elevation_token = None;
    }
    invocation_idempotency_digest(
        "fcp.host.invocation.effect.v1",
        &(&request.input, &context, &provenance),
    )
}

fn invocation_idempotency_digest<T: Serialize>(domain: &str, value: &T) -> HostResult<String> {
    let encoded = fcp_cbor::to_canonical_cbor(&(domain, value)).map_err(|_| {
        HostError::InvalidFilter("invocation idempotency binding could not be encoded".to_string())
    })?;
    Ok(hash(&encoded).to_hex().to_string())
}

/// Metadata admitted before executor-local connector dispatch.
///
/// Inputs, capability tokens, idempotency keys and result bodies are deliberately
/// absent. This local ownership record is not an FCP operation intent or receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvocationAdmission {
    /// Caller-visible identifier of this invocation.
    pub operation_id: String,
    /// Connector selected after preflight.
    pub connector_id: String,
    /// Connector operation name.
    pub operation: String,
    /// Authorized execution zone.
    pub zone_id: String,
    /// Authorized principal.
    pub principal: String,
    /// Optional tracing correlation identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correlation_id: Option<String>,
    /// Absolute deadline shared by admission and execution.
    pub deadline_at: DateTime<Utc>,
    /// Optional metadata-only idempotency reservation for this authorized scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency: Option<InvocationIdempotency>,
    /// Opaque exact-token alias shared with transparent mesh forwarding.
    ///
    /// New live admissions populate this after authorization. Historical
    /// records without an alias retain their original principal and ID fences;
    /// the missing credential binding cannot be inferred from stored metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport_idempotency: Option<InvocationIdempotency>,
}

/// Identity of one retained invocation attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvocationTicket {
    /// Caller-visible invocation identifier.
    pub operation_id: String,
    /// Persisted, monotonically increasing attempt generation.
    pub attempt_id: u64,
}

/// What the host knows about the connector execution outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvocationOutcome {
    /// A successful connector response was observed.
    Succeeded,
    /// A definitive connector error response was observed.
    ConnectorError,
    /// A host failure occurred before dispatch.
    HostError,
    /// The deadline expired before dispatch.
    DeadlineExceeded,
    /// Work was cancelled before dispatch.
    Cancelled,
    /// Dispatch may have taken effect but no definitive response is retained.
    ///
    /// Restart, post-dispatch timeout and ambiguous transport failure must use
    /// this outcome. It never grants permission to repeat the operation.
    OutcomeUnknown,
}

/// Terminal observation recorded before optional follow-on finalization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvocationTerminal {
    /// Observed connector execution outcome.
    pub outcome: InvocationOutcome,
    /// Opaque receipt reference supplied by the connector, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_id: Option<String>,
    /// Elapsed execution time.
    pub duration_ms: u64,
    /// HTTP status associated with this observation.
    pub http_status: u16,
}

/// Which host-side finalization steps have completed.
///
/// An absent record or a false flag describes incomplete evidence, even when a
/// successful connector outcome was already observed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvocationFinalization {
    /// Budget accounting was recorded.
    pub budget_recorded: bool,
    /// The budget decision completed, including a zone with no budget policy.
    ///
    /// False on older records and when accounting exceeded its deadline. A
    /// false `budget_recorded` flag alone cannot distinguish those cases.
    #[serde(default)]
    pub budget_finalized: bool,
    /// The connector receipt summary was persisted, if one was available.
    pub receipt_recorded: bool,
    /// Hash-linked host audit event identifier, if recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_event_id: Option<String>,
    /// Planned sampling child operation ID, recorded before child admission.
    ///
    /// This is a lookup link, not proof of dispatch or an exact attempt ticket.
    /// Incomplete child effects block reuse of this operation ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sampling_operation_id: Option<String>,
    /// Whether required sampling enrichment completed; absent when not required
    /// or when the host has not yet recorded the enrichment decision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sampling_completed: Option<bool>,
    /// Final HTTP response status after any enrichment, if observed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_http_status: Option<u16>,
    /// Exact final invoke envelope status after optional sampling enrichment.
    ///
    /// A successful source observation and HTTP 200 can still produce a
    /// connector-error envelope when a sampling child fails. Older records
    /// omit this evidence; clients must not infer it from the source outcome.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_status: Option<fcp_kernel::InvokeStatus>,
}

/// Retained, payload-free evidence of one host-owned invocation attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvocationRecord {
    /// Exact attempt identity used by all later writes.
    pub ticket: InvocationTicket,
    /// Authorized dispatch metadata.
    pub admission: InvocationAdmission,
    /// Time admission was recorded.
    pub admitted_at: DateTime<Utc>,
    /// Definitive observation, or an explicit unknown outcome after restart.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal: Option<InvocationTerminal>,
    /// Time the terminal observation was recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<DateTime<Utc>>,
    /// Independently tracked budget, receipt and audit finalization.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finalization: Option<InvocationFinalization>,
    /// One zone request allowance was spent atomically with this ticket.
    /// It remains spent after cancellation, failure, or an unknown outcome.
    #[serde(default, skip_serializing_if = "is_false")]
    pub budget_requests_reserved: bool,
    /// Digest of once-only observed metric settlement, excluding request counts.
    /// This retains no provider payload or metric labels.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget_usage_digest: Option<String>,
    /// Signed response-byte authority captured before dispatch, with a once-only
    /// settlement for the final executor response. Historical records and grants
    /// without a byte ceiling omit this; omission is not evidence of accounting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capability_response: Option<InvocationResponseBudget>,
    /// Whether admission used a filesystem path with file and directory sync.
    ///
    /// Explicit memory-only hosts and platforms without directory sync report
    /// false and must not claim recovery across host or machine failure.
    pub durable: bool,
}

impl InvocationRecord {
    fn is_unresolved(&self) -> bool {
        self.terminal
            .as_ref()
            .is_none_or(|terminal| terminal.outcome == InvocationOutcome::OutcomeUnknown)
            || self.finalization.as_ref().is_none_or(|finalization| {
                finalization.response_http_status.is_none()
                    || finalization.sampling_completed == Some(false)
            })
    }

    // A completed response does not prove that observed usage was settled.
    // Keep incomplete accounting evidence without changing historical effect
    // identity or the restart validation of overlapping attempts. Older
    // records can prove completion through their recorded debit alone.
    fn can_evict(&self) -> bool {
        !self.is_unresolved()
            && self.finalization.as_ref().is_some_and(|finalization| {
                finalization.budget_finalized || finalization.budget_recorded
            })
    }
}

fn invocation_idempotency_conflict(reason: &str, ticket: &InvocationTicket) -> LifecycleError {
    invocation_state_error(&invocation_conflict_message(reason, ticket))
}

fn invocation_conflict_message(reason: &str, ticket: &InvocationTicket) -> String {
    let operation_id = serde_json::to_string(&ticket.operation_id)
        .expect("invocation identifier is JSON serializable");
    format!(
        "{reason}; inspect operation_id={operation_id} attempt_id={} before retrying",
        ticket.attempt_id,
    )
}

// A retained success is an admission refusal. Reporting a transient
// persistence outage would encourage clients to retry the same operation.
fn invocation_admission_error(error: LifecycleError) -> HostError {
    match error {
        LifecycleError::InvalidPolicy { reason } => HostError::PreflightFailed(reason),
        other => HostError::Unavailable(other.to_string()),
    }
}

/// Protected admin query for a specific invocation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InvocationQueryRequest {
    /// Invocation identifier to inspect.
    pub operation_id: String,
    /// Exact attempt to inspect; omission selects the most recent attempt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt_id: Option<u64>,
}

/// Protected admin response; absence is not proof that an external effect did
/// not occur on another host or outside the retained local history.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InvocationQueryResponse {
    /// Executor-local attempt metadata, if selected.
    pub invocation: Option<InvocationRecord>,
    /// Entry-host forwarding evidence, if selected instead of a local attempt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mesh_invocation: Option<MeshInvocationRecord>,
    /// Whether this host still owns an unfinished job with this invocation ID.
    ///
    /// This is a current process observation, not durable completion evidence.
    /// A record without a terminal observation and without an active owner has
    /// an unknown outcome; clients must not keep presenting it as running.
    #[serde(default)]
    pub host_job_active: bool,
    /// Whether the current host job owns this selected record's journal and exact
    /// attempt ID. Absent on older hosts and when there is no selected record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_attempt_active: Option<bool>,
}

const MAX_RETAINED_INVOCATIONS: usize = 10_000;
const MAX_INVOCATION_METADATA_BYTES: usize = 512;

fn validate_invocation_metadata(value: &str, name: &str) -> HostResult<()> {
    if value.trim().is_empty()
        || value.len() > MAX_INVOCATION_METADATA_BYTES
        || value.chars().any(char::is_control)
    {
        return Err(HostError::InvalidFilter(format!(
            "{name} must be nonempty, contain no control characters and fit within {MAX_INVOCATION_METADATA_BYTES} bytes"
        )));
    }
    Ok(())
}

fn invocation_state_error(reason: &str) -> LifecycleError {
    LifecycleError::Persistence {
        reason: reason.to_string(),
    }
}

// ── Guarded invoke RPC types ────────────────────────────────────────────────

/// Exact invocation and caller-imposed safety ceiling for guarded host RPCs.
///
/// `/rpc/preflight/guarded` inspects this request without executing it;
/// `/rpc/invoke/guarded` uses the ordinary authorized, owned invocation path.
/// Mesh forwarding uses distinct signed methods carrying the full request and
/// ceiling. Older hosts cannot silently ignore the ceiling because both the
/// public RPC routes and the signed mesh methods require guard support.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostGuardedInvokeRequest {
    /// Full request reused unchanged between guarded preflight and invocation.
    pub request: fcp_kernel::InvokeRequest,
    /// Highest operation tier the caller permits. `Forbidden` is rejected.
    pub max_safety_tier: fcp_core::SafetyTier,
}

// ── Simulate RPC types ──────────────────────────────────────────────────────

/// Host RPC request for a simulation (preflight + connector simulate).
///
/// This goes beyond the existing `/rpc/preflight` by actually reaching the
/// connector's `simulate()` implementation. Preflight only checks
/// budget/capability/rate-limit; simulate also asks the connector whether the
/// operation *would* succeed and can return cost estimates and resource
/// availability.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostSimulateRequest {
    /// Unique request identifier for correlation.
    pub request_id: String,
    /// Target connector.
    pub connector_id: String,
    /// Operation to simulate.
    pub operation: String,
    /// Input parameters (same shape as an invoke request).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input: Option<Value>,
    /// Zone context.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone_id: Option<String>,
    /// Principal requesting the simulation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal: Option<String>,
    /// Capability token authorizing the live simulation request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capability_token: Option<CapabilityToken>,
    /// Holder signature binding a holder-bound token to this simulation request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holder_proof: Option<fcp_core::HolderProof>,
    /// Approval tokens required for elevated live simulation requests.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub approval_tokens: Vec<ApprovalToken>,
    /// Lease fencing sequence to validate during host admission.
    ///
    /// This is the same caller-supplied evidence required by an invoke. A
    /// simulation does not acquire a lease or bypass a known current fence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_seq: Option<u64>,
    /// Whether to ask the connector for cost estimates.
    #[serde(default)]
    pub estimate_cost: bool,
    /// Whether to ask the connector for resource availability.
    #[serde(default)]
    pub check_availability: bool,
    /// Deadline in milliseconds for the simulation. Prevents unbounded connector work.
    #[serde(default = "default_simulate_deadline_ms")]
    pub deadline_ms: u64,
}

const fn default_simulate_deadline_ms() -> u64 {
    5000
}

/// Which phases of the simulate pipeline actually ran.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SimulatePhase {
    /// Only host-side preflight ran (budget, capability, rate-limit).
    PreflightOnly,
    /// Host preflight passed, connector `simulate()` was called.
    ConnectorReached,
    /// Connector reported it does not support simulation for this operation.
    ConnectorUnsupported,
    /// Simulation timed out before the connector responded.
    TimedOut,
}

/// Host RPC response for a simulation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostSimulateResponse {
    /// Correlation request identifier.
    pub request_id: String,
    /// Whether the operation would succeed (combined preflight + connector verdict).
    pub would_succeed: bool,
    /// Which phase of the simulate pipeline actually ran.
    pub phase: SimulatePhase,
    /// Host-side preflight verdict.
    pub preflight_allowed: bool,
    /// Human-readable reason if the simulation denied the request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_reason: Option<String>,
    /// FCP error code (e.g., `FCP-3001`) if applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub denial_code: Option<String>,
    /// Capabilities required but not present.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_capabilities: Vec<String>,
    /// Connector-reported cost estimate, when `estimate_cost` was true.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost_estimate: Option<SimulateCostEstimate>,
    /// Connector-reported resource availability, when `check_availability` was true.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub availability: Option<SimulateResourceAvailability>,
    /// Wall-clock time the simulation took in milliseconds.
    pub duration_ms: u64,
    /// Bounded receipt tracking the simulation for audit.
    pub receipt: SimulateReceipt,
}

/// Cost estimate returned by a connector simulation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimulateCostEstimate {
    /// Estimated API credits consumed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_credits: Option<u64>,
    /// Estimated execution duration in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub estimated_duration_ms: Option<u64>,
    /// Estimated bytes transferred.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub estimated_bytes: Option<u64>,
    /// Confidence level of the estimate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<SimulateCostConfidence>,
}

/// Confidence level for a cost estimate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SimulateCostConfidence {
    /// Rough order of magnitude.
    Low,
    /// Based on historical data or connector heuristics.
    Medium,
    /// Connector queried upstream API for exact cost.
    High,
}

/// Bounded simulation receipt for audit and deduplication.
///
/// This is the host-side record of a simulation request. It captures what
/// was simulated, the verdict, and enough metadata for replay detection.
/// Unlike an invoke receipt, a simulate receipt guarantees no side effects.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimulateReceipt {
    /// Unique receipt identifier.
    pub receipt_id: String,
    /// Connector that was simulated.
    pub connector_id: String,
    /// Operation that was simulated.
    pub operation: String,
    /// Phase reached.
    pub phase: SimulatePhase,
    /// Combined verdict.
    pub would_succeed: bool,
    /// Input digest (blake3 hash of the input JSON, hex-encoded).
    /// Allows deduplication without storing the full input.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_digest: Option<String>,
    /// Wall-clock simulation duration in milliseconds.
    pub duration_ms: u64,
    /// Timestamp of the simulation.
    pub simulated_at: DateTime<Utc>,
}

/// Host admin API request for querying simulation receipts.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimulateReceiptQueryRequest {
    /// Connector ID filter.
    pub connector_id: String,
    /// Optional operation filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation: Option<String>,
    /// Only return receipts after this timestamp.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<DateTime<Utc>>,
    /// Maximum number of receipts to return.
    #[serde(default = "default_journal_limit")]
    pub limit: usize,
}

/// Host admin API response for a simulation receipt query.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimulateReceiptQueryResponse {
    /// Matching simulation receipts.
    pub receipts: Vec<SimulateReceipt>,
    /// Total simulation receipt count for this connector.
    pub total_receipts: usize,
}

/// Host-advertised simulation capability for a connector operation.
///
/// This is the truthful metadata that tells the CLI whether simulation is
/// real, trivial, unknown, not-yet-measured, unavailable, or unsupported for
/// a given operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SimulateSupport {
    /// The connector implements a real `simulate()` for this operation.
    Real,
    /// The connector returns a trivial `allowed()` without checking anything.
    /// The CLI should display this as "preflight only".
    Trivial,
    /// The connector does not support simulation for this operation.
    Unsupported,
    /// No trustworthy simulate-support signal is available yet.
    Unknown,
    /// The host has not run the measurement needed to classify support yet.
    NotYetMeasured,
    /// The host would normally classify support, but the connector is currently unavailable.
    Unavailable,
}

/// Per-operation simulation metadata advertised by the host.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OperationSimulateMetadata {
    /// Operation identifier.
    pub operation: String,
    /// Simulation support level.
    pub simulate_support: SimulateSupport,
    /// Whether cost estimation is available.
    #[serde(default)]
    pub supports_cost_estimate: bool,
    /// Whether availability checking is available.
    #[serde(default)]
    pub supports_availability_check: bool,
    /// Maximum deadline the connector accepts for simulation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_deadline_ms: Option<u64>,
}

// ── Capability issuance and auth transport contract ─────────────────────────

/// Host admin API request for issuing a capability token.
///
/// The host is the sole issuer of capability tokens in a zone. Tokens are
/// scoped to a specific connector, set of operations, and principal, with
/// optional constraints on resources, call budget, and credential access.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityIssuanceRequest {
    /// Target connector for which capabilities are being granted.
    pub connector_id: String,
    /// Capability granted by the token.
    ///
    /// The live invoke verifier checks the operation's declared capability,
    /// not just the operation id. Issuance therefore must stamp canonical
    /// grants that pair this capability with each requested operation.
    pub capability_id: String,
    /// Zone within which the token is valid.
    pub zone_id: String,
    /// Running connector instance to which the token is bound.
    ///
    /// Native event streams and other bound-verifier paths require this
    /// claim. Obtain the instance from the connector's prepared session;
    /// restarting the connector requires issuing a token for its new instance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_id: Option<InstanceId>,
    /// Principal receiving the capability.
    pub principal_id: String,
    /// Allowed operations. Empty means all operations under the connector.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub operations: Vec<String>,
    /// Token time-to-live in seconds. Defaults to 3600 (1 hour).
    #[serde(default = "default_token_ttl_secs")]
    pub ttl_secs: u64,
    /// Optional not-before delay in seconds (deferred activation).
    /// Must not exceed `MAX_NOT_BEFORE_DELAY_SECS`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_before_delay_secs: Option<u64>,
    /// If set, the token requires a holder proof from this node for replay resistance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holder_node: Option<String>,
    /// Maximum delegation depth. 0 means the token cannot be delegated.
    #[serde(default)]
    pub max_delegation_depth: u32,
    /// Optional resource allow list (URI patterns).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resource_allow: Vec<String>,
    /// Optional resource deny list (URI patterns).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resource_deny: Vec<String>,
    /// Optional call budget.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_calls: Option<u32>,
    /// Optional byte budget.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<u64>,
    /// Allowed credential IDs for secretless egress.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub credential_allow: Vec<CredentialId>,
    /// Preview the issuance without signing. Returns the redacted inspection
    /// but no raw token.
    #[serde(default, skip_serializing_if = "is_false")]
    pub dry_run: bool,
}

const fn default_token_ttl_secs() -> u64 {
    3600
}

const MAX_NOT_BEFORE_DELAY_SECS: u64 = 10 * 365 * 24 * 60 * 60;

fn validated_not_before_delay_secs(delay_secs: u64) -> Result<i64, LifecycleError> {
    if delay_secs > MAX_NOT_BEFORE_DELAY_SECS {
        return Err(LifecycleError::Persistence {
            reason: format!(
                "invalid capability issuance request: not_before_delay_secs {delay_secs} exceeds max {MAX_NOT_BEFORE_DELAY_SECS}"
            ),
        });
    }

    i64::try_from(delay_secs).map_err(|_| LifecycleError::Persistence {
        reason: format!(
            "invalid capability issuance request: not_before_delay_secs {delay_secs} overflows i64 seconds"
        ),
    })
}

fn capability_constraints_from_request(
    request: &CapabilityIssuanceRequest,
) -> CapabilityConstraints {
    let resource_allow = if request.resource_allow.is_empty() {
        vec!["*".to_string()]
    } else {
        request.resource_allow.clone()
    };

    CapabilityConstraints {
        resource_allow,
        resource_deny: request.resource_deny.clone(),
        max_calls: request.max_calls,
        max_bytes: request.max_bytes,
        idempotency_key: None,
        credential_allow: request.credential_allow.clone(),
    }
}

fn capability_grants_from_request(
    request: &CapabilityIssuanceRequest,
) -> Result<Vec<CapabilityGrant>, LifecycleError> {
    let capability = CapabilityId::new(request.capability_id.as_str()).map_err(|error| {
        LifecycleError::Persistence {
            reason: format!(
                "invalid capability issuance request: capability_id '{}' is not canonical: {error}",
                request.capability_id
            ),
        }
    })?;

    if request.operations.is_empty() {
        return Ok(vec![CapabilityGrant {
            capability,
            operation: None,
        }]);
    }

    request
        .operations
        .iter()
        .map(|operation| {
            let operation = OperationId::new(operation.as_str()).map_err(|error| {
                LifecycleError::Persistence {
                    reason: format!(
                        "invalid capability issuance request: operation '{operation}' is not canonical: {error}"
                    ),
                }
            })?;
            Ok(CapabilityGrant {
                capability: capability.clone(),
                operation: Some(operation),
            })
        })
        .collect()
}

fn serialize_capability_constraints(
    constraints: &CapabilityConstraints,
) -> Result<ciborium::Value, LifecycleError> {
    let mut bytes = Vec::new();
    ciborium::into_writer(constraints, &mut bytes).map_err(|error| {
        LifecycleError::Persistence {
            reason: format!("failed to serialize capability constraints: {error}"),
        }
    })?;
    ciborium::from_reader(&bytes[..]).map_err(|error| LifecycleError::Persistence {
        reason: format!("failed to encode capability constraints claim: {error}"),
    })
}

fn serialize_capability_grants(
    grants: &[CapabilityGrant],
) -> Result<ciborium::Value, LifecycleError> {
    let mut bytes = Vec::new();
    ciborium::into_writer(grants, &mut bytes).map_err(|error| LifecycleError::Persistence {
        reason: format!("failed to serialize capability grants: {error}"),
    })?;
    ciborium::from_reader(&bytes[..]).map_err(|error| LifecycleError::Persistence {
        reason: format!("failed to encode capability grants claim: {error}"),
    })
}

fn deserialize_capability_constraints(
    claims: &fcp_crypto::cose::CwtClaims,
) -> Result<CapabilityConstraints, LifecycleError> {
    let Some(encoded_constraints) = claims.get(fcp_crypto::cose::fcp2_claims::CONSTRAINTS) else {
        return Ok(CapabilityConstraints::default());
    };

    let mut bytes = Vec::new();
    ciborium::into_writer(encoded_constraints, &mut bytes).map_err(|error| {
        LifecycleError::Persistence {
            reason: format!("failed to reserialize capability constraints claim: {error}"),
        }
    })?;
    ciborium::from_reader(&bytes[..]).map_err(|error| LifecycleError::Persistence {
        reason: format!("failed to decode capability constraints claim: {error}"),
    })
}

/// Host admin API response after issuing a capability token.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityIssuanceResponse {
    /// Whether this was a preview only.
    #[serde(default, skip_serializing_if = "is_false")]
    pub dry_run: bool,
    /// Unique token identifier (CWT `cti` claim, hex-encoded).
    pub token_id: String,
    /// Raw `COSE_Sign1` token bytes, base64-encoded.
    /// Absent when `dry_run` is true.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_cbor_b64: Option<String>,
    /// Redaction-safe inspection of the issued token.
    pub inspection: CapabilityTokenInspection,
    /// Journal sequence recording this issuance.
    pub journal_sequence: u64,
    /// Timestamp of issuance.
    pub issued_at: DateTime<Utc>,
}

/// Redaction-safe view of a capability token's claims.
///
/// All fields are derived from the token's CWT claims. Sensitive material
/// (signing key, raw COSE bytes) is never exposed here. This type is safe
/// for CLI rendering, audit logs, and diagnostics.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityTokenInspection {
    /// Token identifier (CWT `cti` claim, hex-encoded).
    pub token_id: String,
    /// Issuer identity.
    pub issuer: String,
    /// Subject (principal receiving the capability).
    pub subject: String,
    /// Audience (connector or zone scope).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audience: Option<String>,
    /// Zone this token is valid within.
    pub zone_id: String,
    /// Capability ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capability_id: Option<String>,
    /// Allowed operations.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub operations: Vec<String>,
    /// Holder node binding. When present, requests must include a holder proof.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holder_node: Option<String>,
    /// Maximum delegation depth remaining.
    pub delegation_depth: u32,
    /// Issued-at timestamp (RFC 3339).
    pub issued_at: DateTime<Utc>,
    /// Not-before timestamp (RFC 3339), if deferred.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_before: Option<DateTime<Utc>>,
    /// Expiration timestamp (RFC 3339).
    pub expires_at: DateTime<Utc>,
    /// Whether the token is currently valid (not expired and past nbf).
    pub currently_valid: bool,
    /// Seconds remaining until expiry, or 0 if expired.
    pub seconds_remaining: u64,
    /// Resource allow patterns.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resource_allow: Vec<String>,
    /// Resource deny patterns.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resource_deny: Vec<String>,
    /// Call budget, if constrained.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_calls: Option<u32>,
    /// Byte budget, if constrained.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<u64>,
    /// Credential IDs allowed for secretless egress.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub credential_allow: Vec<CredentialId>,
}

/// Host admin API request for inspecting a capability token without verifying its signature.
///
/// This is a read-only operation that extracts the token's claims into a
/// redaction-safe form for CLI display and diagnostics.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityTokenInspectRequest {
    /// Raw `COSE_Sign1` token bytes, base64-encoded.
    pub token_cbor_b64: String,
}

/// Host admin API request for verifying a capability token against the host's key ring.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityTokenVerifyRequest {
    /// Raw `COSE_Sign1` token bytes, base64-encoded.
    pub token_cbor_b64: String,
    /// Operation being requested (for scope checking).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<String>,
    /// Connector being targeted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connector_id: Option<String>,
}

/// Host admin API response for a capability token verification.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct CapabilityTokenVerifyResponse {
    /// Whether the token's cryptographic signature is valid.
    pub signature_valid: bool,
    /// Whether the token is within its validity window.
    pub temporally_valid: bool,
    /// Whether the token's scope covers the requested operation/connector.
    pub scope_valid: bool,
    /// Combined validity: all three checks pass.
    pub valid: bool,
    /// Redaction-safe inspection of the token.
    pub inspection: CapabilityTokenInspection,
    /// Human-readable rejection reasons, if any.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rejection_reasons: Vec<String>,
}

/// Structured auth envelope that the CLI carries in live requests.
///
/// This is the "transport contract" — the exact shape of auth data that `fwc`
/// must supply in every live request to `fcp-host`. The host verifies each
/// field independently.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveRequestAuth {
    /// `COSE_Sign1` capability token (base64-encoded CBOR).
    pub capability_token_b64: String,
    /// Holder proof binding the token to this request, preventing replay.
    /// Required when the token's `holder_node` claim is set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holder_proof: Option<LiveRequestHolderProof>,
    /// Approval tokens authorizing elevated, declassified, or specifically
    /// approved operations. Each approval is independently verified.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub approval_tokens: Vec<LiveRequestApprovalToken>,
}

/// Holder proof as transported in a live request.
///
/// The holder signs `"FCP2-HOLDER-PROOF-V1" || len(request_id) || request_id ||
/// len(operation_id) || operation_id || len(token_jti) || token_jti` to bind
/// the token to this specific request, preventing replay.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveRequestHolderProof {
    /// Ed25519 signature (hex-encoded, 128 hex chars / 64 bytes).
    pub signature_hex: String,
    /// Node ID of the holder (must match the token's `holder_node` claim).
    pub holder_node: String,
}

/// Approval token as transported in a live request.
///
/// Approval tokens authorize specific actions that exceed the base capability
/// token's grants: elevations, declassifications, and execution-scoped
/// approvals for dangerous operations.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveRequestApprovalToken {
    /// Unique approval token ID.
    pub token_id: String,
    /// Issuer of the approval.
    pub issuer: String,
    /// Zone this approval is valid within.
    pub zone_id: String,
    /// Approval scope kind: `elevation`, `declassification`, or `execution`.
    pub scope_kind: String,
    /// Scope payload (varies by kind).
    pub scope: Value,
    /// Token expiration (Unix epoch ms).
    pub expires_at_ms: u64,
    /// Optional `COSE_Sign1` signature (base64-encoded).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_b64: Option<String>,
}

// ── Structured auth denial types ────────────────────────────────────────────
// These types are returned by preflight, invoke, batch, and simulate when
// auth verification fails. They carry enough detail for the CLI to render
// actionable remediation.

/// Why an auth check failed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthDenialKind {
    /// No capability token was provided.
    MissingToken,
    /// Token could not be parsed or decoded.
    MalformedToken,
    /// Token signature is invalid or unverifiable.
    InvalidSignature,
    /// Token is expired or not yet valid.
    TemporallyInvalid,
    /// Token does not grant the requested operation.
    InsufficientScope,
    /// Token does not cover the target connector.
    WrongConnector,
    /// Token has been revoked by the host.
    Revoked,
    /// Holder proof is required but missing or invalid.
    HolderProofFailed,
    /// An approval token is required but not provided.
    MissingApproval,
    /// An approval token is present but invalid, expired, or wrong scope.
    InvalidApproval,
}

/// Structured denial envelope returned by auth-gated RPC paths.
///
/// This type provides enough information for the CLI to:
/// 1. Display a clear, specific error message
/// 2. Suggest remediation steps
/// 3. Allow agents to branch on the denial kind
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthDenial {
    /// The RPC path that was denied (e.g., "invoke", "simulate", "batch").
    pub rpc: String,
    /// The kind of denial.
    pub kind: AuthDenialKind,
    /// Human-readable denial message.
    pub message: String,
    /// Token inspection (if the token could be parsed at all).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inspection: Option<CapabilityTokenInspection>,
    /// Remediation hints ordered from most to least likely to help.
    pub remediation: Vec<String>,
    /// Unique denial ID for audit trail correlation.
    pub denial_id: String,
    /// When the denial was issued.
    pub denied_at: DateTime<Utc>,
}

/// Build an `AuthDenial` from a verify response that failed.
impl AuthDenial {
    /// Create a denial from a failed verification.
    #[must_use]
    pub fn from_verify_failure(rpc: &str, verify: &CapabilityTokenVerifyResponse) -> Self {
        let kind = if !verify.signature_valid {
            AuthDenialKind::InvalidSignature
        } else if !verify.temporally_valid {
            AuthDenialKind::TemporallyInvalid
        } else if !verify.scope_valid {
            AuthDenialKind::InsufficientScope
        } else if verify
            .rejection_reasons
            .iter()
            .any(|r| r.contains("revoked"))
        {
            AuthDenialKind::Revoked
        } else {
            AuthDenialKind::InsufficientScope
        };

        let message = if verify.rejection_reasons.is_empty() {
            format!("{rpc}: auth verification failed")
        } else {
            format!("{rpc}: {}", verify.rejection_reasons.join("; "))
        };

        let mut remediation = Vec::new();
        match kind {
            AuthDenialKind::TemporallyInvalid => {
                remediation.push(
                    "Re-issue the capability token (the current one is expired or not yet valid)"
                        .to_owned(),
                );
                remediation
                    .push("Check system clock synchronization between host and client".to_owned());
            }
            AuthDenialKind::InsufficientScope => {
                remediation.push("Request a token with the correct operation scope".to_owned());
                remediation.push(
                    "Check that the token covers the target connector and operation".to_owned(),
                );
            }
            AuthDenialKind::Revoked => {
                remediation.push(
                    "Request a new capability token (the previous one was revoked)".to_owned(),
                );
            }
            AuthDenialKind::InvalidSignature => {
                remediation.push("Ensure the token was issued by a trusted authority".to_owned());
                remediation.push("The token may have been tampered with or corrupted".to_owned());
            }
            _ => {}
        }

        Self {
            rpc: rpc.to_owned(),
            kind,
            message,
            inspection: Some(verify.inspection.clone()),
            remediation,
            denial_id: format!("denial-{}-{}", rpc, Utc::now().timestamp_millis()),
            denied_at: Utc::now(),
        }
    }

    /// Create a denial for a missing token.
    #[must_use]
    pub fn missing_token(rpc: &str) -> Self {
        Self {
            rpc: rpc.to_owned(),
            kind: AuthDenialKind::MissingToken,
            message: format!("{rpc}: a capability token is required but none was provided"),
            inspection: None,
            remediation: vec![
                format!(
                    "Issue a capability token: `fwc capabilities issue --connector <id> --operation {rpc}`"
                ),
                "Pass the token via --capability-token or FWC_CAPABILITY_TOKEN".to_owned(),
            ],
            denial_id: format!("denial-{}-{}", rpc, Utc::now().timestamp_millis()),
            denied_at: Utc::now(),
        }
    }

    /// Create a denial for a malformed token that could not be parsed.
    #[must_use]
    pub fn malformed_token(rpc: &str, parse_error: &str) -> Self {
        Self {
            rpc: rpc.to_owned(),
            kind: AuthDenialKind::MalformedToken,
            message: format!("{rpc}: capability token could not be parsed: {parse_error}"),
            inspection: None,
            remediation: vec![
                "Ensure the token is a valid base64-encoded COSE_Sign1 structure".to_owned(),
                "Re-issue the token if it was corrupted".to_owned(),
            ],
            denial_id: format!("denial-{}-{}", rpc, Utc::now().timestamp_millis()),
            denied_at: Utc::now(),
        }
    }

    /// Create a denial for a missing or invalid holder proof.
    #[must_use]
    pub fn holder_proof_failed(rpc: &str, reason: &str) -> Self {
        Self {
            rpc: rpc.to_owned(),
            kind: AuthDenialKind::HolderProofFailed,
            message: format!("{rpc}: holder proof verification failed: {reason}"),
            inspection: None,
            remediation: vec![
                "Include a valid holder proof matching the token's holder_node claim".to_owned(),
                "Sign the request binding with the holder's Ed25519 key".to_owned(),
            ],
            denial_id: format!("denial-{}-{}", rpc, Utc::now().timestamp_millis()),
            denied_at: Utc::now(),
        }
    }

    /// Create a denial for a missing approval token.
    #[must_use]
    pub fn missing_approval(rpc: &str, required_scope: &str) -> Self {
        Self {
            rpc: rpc.to_owned(),
            kind: AuthDenialKind::MissingApproval,
            message: format!(
                "{rpc}: this operation requires an approval token with scope '{required_scope}'"
            ),
            inspection: None,
            remediation: vec![
                format!("Request an approval token with scope '{required_scope}'"),
                "Pass approval tokens via --approval-token".to_owned(),
            ],
            denial_id: format!("denial-{}-{}", rpc, Utc::now().timestamp_millis()),
            denied_at: Utc::now(),
        }
    }
}

// ── Artifact provenance and install source validation ────────────────────────
// These types enforce that only real, provenance-verified artifacts can be
// installed on the live runtime path.

/// What kind of artifact source was provided for install/update.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactSourceKind {
    /// A real registry artifact with full provenance.
    Registry,
    /// A mesh-mirrored copy of a registry artifact, available from a peer node.
    MeshMirror,
    /// A local file path (development/staging).
    LocalPath,
    /// A remote URL (direct download).
    RemoteUrl,
    /// An inline WASM blob (embedded in the request).
    InlineBlob,
}

/// Provenance evidence attached to an artifact for install/update.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactProvenance {
    /// Source kind.
    pub source_kind: ArtifactSourceKind,
    /// Source URI or path.
    pub source_uri: String,
    /// Blake3 hash of the artifact bytes (hex-encoded).
    pub content_hash: String,
    /// Whether the hash was verified by the host.
    pub hash_verified: bool,
    /// Optional supply-chain signature (base64-encoded).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_b64: Option<String>,
    /// Whether a valid supply-chain signature was verified.
    #[serde(default)]
    pub signature_verified: bool,
    /// The manifest version from the artifact's embedded metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_version: Option<String>,
    /// Size of the artifact in bytes.
    pub size_bytes: u64,
}

/// Why an artifact was rejected by the host's provenance gates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactRejectionKind {
    /// The artifact has a placeholder hash (e.g., `PLACEHOLDER_HASH`).
    PlaceholderHash,
    /// The artifact has a zero-length or empty content hash.
    EmptyHash,
    /// The content hash does not match the actual artifact bytes.
    HashMismatch,
    /// The artifact is a known demo/stub bundle (synthetic identity).
    DemoBundle,
    /// The artifact has no embedded manifest or an invalid manifest.
    InvalidManifest,
    /// The supply-chain signature is missing when policy requires it.
    MissingSignature,
    /// The supply-chain signature failed verification.
    InvalidSignature,
    /// The artifact exceeds the maximum allowed size.
    OversizedArtifact,
    /// The source URI is not allowed by the host's install policy.
    DisallowedSource,
}

/// Structured rejection envelope for artifact install/update failures.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactRejection {
    /// The connector being installed/updated.
    pub connector_id: String,
    /// The kind of rejection.
    pub kind: ArtifactRejectionKind,
    /// Human-readable rejection message.
    pub message: String,
    /// Provenance details of the rejected artifact (if available).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<ArtifactProvenance>,
    /// Remediation hints.
    pub remediation: Vec<String>,
    /// Policy gate that triggered the rejection.
    pub policy_gate: String,
}

/// Persisted host-admin metadata describing the runtime artifact currently
/// associated with a connector.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectorArtifactMetadata {
    /// Provenance evidence for the artifact accepted by the host.
    pub provenance: ArtifactProvenance,
    /// Optional placement hint captured alongside the artifact metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub placement: Option<ObjectPlacementPolicy>,
    /// When the host recorded this metadata.
    pub recorded_at: DateTime<Utc>,
    /// Optional initiating actor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recorded_by: Option<String>,
}

/// Response for the host-admin artifact metadata read path.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectorArtifactMetadataResponse {
    /// Connector identifier.
    pub connector_id: ConnectorId,
    /// Persisted artifact/admin metadata, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact: Option<ConnectorArtifactMetadata>,
    /// Timestamp when the response was evaluated.
    pub evaluated_at: DateTime<Utc>,
}

/// Request for registering connector artifact/admin provenance metadata through
/// the host control plane.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectorArtifactRegistrationRequest {
    /// Preview the result without persisting the metadata.
    #[serde(default, skip_serializing_if = "is_false")]
    pub dry_run: bool,
    /// Provenance evidence supplied for the artifact.
    pub provenance: ArtifactProvenance,
    /// Optional placement hint to persist alongside the artifact metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub placement: Option<ObjectPlacementPolicy>,
    /// Whether host policy requires a verified signature for this registration.
    #[serde(default, skip_serializing_if = "is_false")]
    pub require_signature: bool,
    /// Optional host policy size limit for the artifact.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_size_bytes: Option<u64>,
    /// Optional initiating actor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initiated_by: Option<String>,
}

/// Response from the host-admin artifact provenance registration path.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectorArtifactRegistrationResponse {
    /// Connector identifier.
    pub connector_id: ConnectorId,
    /// Whether this was a preview only.
    #[serde(default, skip_serializing_if = "is_false")]
    pub dry_run: bool,
    /// Whether the registration was accepted by host policy.
    pub accepted: bool,
    /// Previous persisted metadata, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous: Option<ConnectorArtifactMetadata>,
    /// Current metadata after acceptance or preview.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current: Option<ConnectorArtifactMetadata>,
    /// Structured rejection details when the request was denied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rejection: Option<ArtifactRejection>,
    /// Journal sequence recorded for accepted persisted updates.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub journal_sequence: Option<u64>,
    /// Timestamp when the host evaluated the request.
    pub evaluated_at: DateTime<Utc>,
}

/// Known placeholder hashes that must be rejected on the live install path.
pub const KNOWN_PLACEHOLDER_HASHES: &[&str] = &[
    "PLACEHOLDER_HASH",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", // SHA-256 of empty
    "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262", // Blake3 of empty
];

/// Check whether a hash looks like a placeholder or demo hash.
#[must_use]
pub fn is_placeholder_hash(hash: &str) -> bool {
    if hash.is_empty() {
        return true;
    }
    let normalized = hash.trim().to_lowercase();
    KNOWN_PLACEHOLDER_HASHES
        .iter()
        .any(|p| normalized == p.to_lowercase())
}

/// Validate an artifact's provenance before allowing install/update.
///
/// Returns `None` if the artifact passes all gates, or `Some(rejection)` if
/// it should be rejected.
#[must_use]
pub fn validate_artifact_provenance(
    connector_id: &str,
    provenance: &ArtifactProvenance,
    require_signature: bool,
    max_size_bytes: Option<u64>,
) -> Option<ArtifactRejection> {
    // Gate 1: Placeholder hash
    if is_placeholder_hash(&provenance.content_hash) {
        return Some(ArtifactRejection {
            connector_id: connector_id.to_owned(),
            kind: ArtifactRejectionKind::PlaceholderHash,
            message: format!(
                "Artifact for '{}' has a placeholder hash '{}'. \
                 Real artifacts must have computed content hashes.",
                connector_id, provenance.content_hash
            ),
            provenance: Some(provenance.clone()),
            remediation: vec![
                "Build the connector with `fwc package` to compute a real content hash".to_owned(),
                "Use `with_computed_hash()` in tests to generate valid hashes".to_owned(),
            ],
            policy_gate: "provenance.hash.no_placeholder".to_owned(),
        });
    }

    // Gate 2: Hash verification
    if !provenance.hash_verified {
        return Some(ArtifactRejection {
            connector_id: connector_id.to_owned(),
            kind: ArtifactRejectionKind::HashMismatch,
            message: format!(
                "Artifact for '{connector_id}' has an unverified content hash. \
                 The host could not confirm the hash matches the artifact bytes."
            ),
            provenance: Some(provenance.clone()),
            remediation: vec![
                "Ensure the artifact is not corrupted during transfer".to_owned(),
                "Re-download or re-package the connector".to_owned(),
            ],
            policy_gate: "provenance.hash.verified".to_owned(),
        });
    }

    // Gate 3: Signature required but missing
    if require_signature && provenance.signature_b64.is_none() {
        return Some(ArtifactRejection {
            connector_id: connector_id.to_owned(),
            kind: ArtifactRejectionKind::MissingSignature,
            message: format!(
                "Artifact for '{connector_id}' has no supply-chain signature. \
                 This host's policy requires signed artifacts."
            ),
            provenance: Some(provenance.clone()),
            remediation: vec![
                "Sign the artifact with `fwc package --sign`".to_owned(),
                "Contact your supply-chain administrator for signing keys".to_owned(),
            ],
            policy_gate: "provenance.signature.required".to_owned(),
        });
    }

    // Gate 4: Signature present but invalid
    if provenance.signature_b64.is_some() && !provenance.signature_verified {
        return Some(ArtifactRejection {
            connector_id: connector_id.to_owned(),
            kind: ArtifactRejectionKind::InvalidSignature,
            message: format!(
                "Artifact for '{connector_id}' has an invalid supply-chain signature."
            ),
            provenance: Some(provenance.clone()),
            remediation: vec![
                "Re-sign the artifact with a trusted key".to_owned(),
                "The artifact may have been modified after signing".to_owned(),
            ],
            policy_gate: "provenance.signature.valid".to_owned(),
        });
    }

    // Gate 5: Size limit
    if let Some(max) = max_size_bytes.filter(|&max| provenance.size_bytes > max) {
        return Some(ArtifactRejection {
            connector_id: connector_id.to_owned(),
            kind: ArtifactRejectionKind::OversizedArtifact,
            message: format!(
                "Artifact for '{connector_id}' is {} bytes, exceeding the {max} byte limit.",
                provenance.size_bytes
            ),
            provenance: Some(provenance.clone()),
            remediation: vec![
                "Optimize the connector binary size".to_owned(),
                "Request a size limit increase from the host administrator".to_owned(),
            ],
            policy_gate: "provenance.size.max".to_owned(),
        });
    }

    None
}

/// Summary of an issued token tracked by the host for revocation and audit.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IssuedTokenRecord {
    /// Token identifier (hex-encoded CWT `cti`).
    pub token_id: String,
    /// Connector the token is scoped to.
    pub connector_id: String,
    /// Principal that received the token.
    pub principal_id: String,
    /// Zone the token is valid within.
    pub zone_id: String,
    /// Token creation timestamp.
    pub issued_at: DateTime<Utc>,
    /// Token expiration timestamp.
    pub expires_at: DateTime<Utc>,
    /// Whether the token has been revoked.
    #[serde(default)]
    pub revoked: bool,
    /// Revocation reason, if revoked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation_reason: Option<String>,
    /// Revocation timestamp, if revoked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<DateTime<Utc>>,
}

/// Host admin API request for revoking a previously issued token.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenRevocationRequest {
    /// Token identifier to revoke.
    pub token_id: String,
    /// Reason for revocation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Host admin API response after revoking a token.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenRevocationResponse {
    /// Whether the token was found and revoked.
    pub revoked: bool,
    /// Token identifier.
    pub token_id: String,
    /// Human-readable message.
    pub message: String,
    /// Journal sequence recording this revocation.
    pub journal_sequence: u64,
}

/// Host admin API request for listing issued tokens.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IssuedTokenQueryRequest {
    /// Optional connector ID filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connector_id: Option<String>,
    /// Optional principal ID filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal_id: Option<String>,
    /// Only include active (non-revoked, non-expired) tokens.
    #[serde(default)]
    pub active_only: bool,
    /// Maximum number of tokens to return.
    #[serde(default = "default_journal_limit")]
    pub limit: usize,
}

/// Host admin API response for a token query.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IssuedTokenQueryResponse {
    /// Matching token records.
    pub tokens: Vec<IssuedTokenRecord>,
    /// Total number of tracked tokens.
    pub total_tokens: usize,
    /// Number of currently active tokens.
    pub active_count: usize,
}

/// Desired connector runtime state persisted by the host admin plane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DesiredRuntimeState {
    /// No desired runtime target has been recorded yet.
    #[default]
    Unspecified,
    /// Connector should be enabled and eligible for execution.
    Enabled,
    /// Connector should remain installed but disabled.
    Disabled,
    /// Connector should be removed from active use.
    Uninstalled,
}

impl DesiredRuntimeState {
    const fn from_lifecycle_state(state: LifecycleState) -> Self {
        match state {
            LifecycleState::Disabled => Self::Disabled,
            LifecycleState::Uninstalled => Self::Uninstalled,
            LifecycleState::Pending
            | LifecycleState::Installing
            | LifecycleState::Canary
            | LifecycleState::Production
            | LifecycleState::RolledBack => Self::Enabled,
        }
    }
}

/// Observed connector runtime state persisted by the host admin plane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ObservedRuntimeState {
    /// The host has not yet observed a concrete runtime state.
    #[default]
    Unknown,
    /// Connector is starting or installing.
    Starting,
    /// Connector is running and currently receiving traffic.
    Running,
    /// Connector is available but degraded or recently rolled back.
    Degraded,
    /// Connector is stopped by policy or operator action.
    Stopped,
    /// Connector artifacts or runtime process are missing.
    Missing,
}

impl ObservedRuntimeState {
    const fn from_lifecycle_state(state: LifecycleState) -> Self {
        match state {
            LifecycleState::Pending | LifecycleState::Installing => Self::Starting,
            LifecycleState::Canary | LifecycleState::Production => Self::Running,
            LifecycleState::RolledBack => Self::Degraded,
            LifecycleState::Disabled => Self::Stopped,
            LifecycleState::Uninstalled => Self::Missing,
        }
    }
}

/// A single connector config revision recorded by the host admin plane.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigRevisionRecord {
    /// Monotonic revision identifier.
    pub revision_id: u64,
    /// Previous active revision for this connector, when present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_revision_id: Option<u64>,
    /// Revision creation timestamp.
    pub created_at: DateTime<Utc>,
    /// Optional actor or subsystem that created the revision.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_by: Option<String>,
    /// Optional summary or mutation reason.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub change_reason: Option<String>,
    /// Export-safe connector config payload with inline secrets redacted.
    pub payload: Value,
    /// Stable digest of the serialized payload.
    pub payload_digest: String,
    /// JSON pointer paths where inline secret material was redacted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redacted_fields: Vec<String>,
    /// Secretless credential references preserved in persisted config state.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub credential_references: Vec<CredentialReferenceRecord>,
    /// Whether the original payload contained inline secret material.
    #[serde(default, skip_serializing_if = "is_false")]
    pub contains_inline_secrets: bool,
}

impl ConfigRevisionRecord {
    fn new(
        revision_id: u64,
        previous_revision_id: Option<u64>,
        payload: Value,
        created_by: Option<String>,
        change_reason: Option<String>,
    ) -> Result<Self, LifecycleError> {
        let payload_digest = config_payload_digest(&payload)?;
        let sanitized_payload = sanitize_config_payload(payload);
        Ok(Self {
            revision_id,
            previous_revision_id,
            created_at: Utc::now(),
            created_by,
            change_reason,
            payload: sanitized_payload.payload,
            payload_digest,
            redacted_fields: sanitized_payload.redacted_fields,
            credential_references: sanitized_payload.credential_references,
            contains_inline_secrets: sanitized_payload.contains_inline_secrets,
        })
    }

    /// Obtain the exact recorded configuration for rollback.
    ///
    /// # Errors
    /// Refuses redacted history and payloads inconsistent with the retained digest.
    pub fn replay_payload(&self) -> Result<&Value, LifecycleError> {
        if !self.is_replayable() {
            return Err(LifecycleError::Persistence {
                reason: format!("config revision '{}' contains redacted inline secrets and cannot be replayed safely", self.revision_id),
            });
        }
        if config_payload_digest(&self.payload)? != self.payload_digest {
            return Err(LifecycleError::Persistence {
                reason: format!("config revision '{}' does not match its retained payload digest", self.revision_id),
            });
        }
        Ok(&self.payload)
    }

    /// Whether this recorded revision can be safely replayed back into the host.
    #[must_use]
    pub const fn is_replayable(&self) -> bool {
        !self.contains_inline_secrets
    }
}

/// Sanitized connector config payload safe for host responses and audit trails.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanitizedConnectorConfig {
    /// Export-safe config payload with inline secrets redacted.
    pub payload: Value,
    /// Stable digest of the raw serialized payload.
    pub payload_digest: String,
    /// JSON pointer paths where inline secret material was redacted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redacted_fields: Vec<String>,
    /// Secretless credential references preserved in the payload.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub credential_references: Vec<CredentialReferenceRecord>,
    /// Whether the original payload contained inline secret material.
    #[serde(default, skip_serializing_if = "is_false")]
    pub contains_inline_secrets: bool,
}

impl SanitizedConnectorConfig {
    /// Build a sanitized config view from a raw payload.
    ///
    /// # Errors
    ///
    /// Returns an error if the payload cannot be serialized for digesting.
    pub fn from_payload(payload: Value) -> Result<Self, LifecycleError> {
        let payload_digest = config_payload_digest(&payload)?;
        let sanitized_payload = sanitize_config_payload(payload);
        Ok(Self {
            payload: sanitized_payload.payload,
            payload_digest,
            redacted_fields: sanitized_payload.redacted_fields,
            credential_references: sanitized_payload.credential_references,
            contains_inline_secrets: sanitized_payload.contains_inline_secrets,
        })
    }

    fn diff_candidate(&self, raw: &Value, digest: &str) -> Result<Vec<ConfigDiffEntry>, LifecycleError> {
        if self.payload_digest == digest {
            return Ok(Vec::new());
        }
        diff_sanitized_config_values(&self.payload, raw)
    }

    /// Whether this sanitized payload can be safely replayed back into the host.
    #[must_use]
    pub const fn is_replayable(&self) -> bool {
        !self.contains_inline_secrets
    }
}

impl From<&ConfigRevisionRecord> for SanitizedConnectorConfig {
    fn from(revision: &ConfigRevisionRecord) -> Self {
        Self {
            payload: revision.payload.clone(),
            payload_digest: revision.payload_digest.clone(),
            redacted_fields: revision.redacted_fields.clone(),
            credential_references: revision.credential_references.clone(),
            contains_inline_secrets: revision.contains_inline_secrets,
        }
    }
}

/// Source of the current host-visible config snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectorConfigSnapshotSource {
    /// Current config is backed by the active admin-state revision.
    ActiveRevision,
    /// Current config comes from the managed inventory but has not yet been
    /// checkpointed into config revision history.
    ManagedInventory,
}

/// Host-visible current config snapshot for one connector.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectorConfigSnapshot {
    /// Connector identifier.
    pub connector_id: ConnectorId,
    /// Current sanitized config payload.
    pub current: SanitizedConnectorConfig,
    /// Where the current payload came from.
    pub source: ConnectorConfigSnapshotSource,
    /// Active config revision id, if one exists.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_revision_id: Option<u64>,
    /// Active revision metadata, when present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_revision: Option<ConfigRevisionRecord>,
    /// Total config revisions tracked for the connector.
    pub revision_count: usize,
    /// Latest journal sequence touching this connector.
    pub last_journal_sequence: u64,
}

/// Host-visible config revision history for one connector.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectorConfigRevisionsResponse {
    /// Connector identifier.
    pub connector_id: ConnectorId,
    /// Currently active revision id, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_revision_id: Option<u64>,
    /// Total revisions in history.
    pub revision_count: usize,
    /// Latest journal sequence touching this connector.
    pub last_journal_sequence: u64,
    /// Recorded config revisions in creation order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub revisions: Vec<ConfigRevisionRecord>,
}

/// Diff request comparing a candidate config payload against the current config
/// or a specific prior revision.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectorConfigDiffRequest {
    /// Candidate raw config payload.
    pub payload: Value,
    /// Optional baseline revision id. Defaults to the current config snapshot.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revision_id: Option<u64>,
}

/// Diff classification for one changed config path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigDiffKind {
    /// Path was added in the candidate payload.
    Added,
    /// Path was removed from the candidate payload.
    Removed,
    /// Path existed in both payloads but changed value.
    Changed,
}

/// One changed config path between two payloads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigDiffEntry {
    /// JSON pointer path (`/` for the root payload).
    pub path: String,
    /// Change classification.
    pub kind: ConfigDiffKind,
    /// Previous value when present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub before: Option<Value>,
    /// Candidate value when present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub after: Option<Value>,
}

/// Host-visible diff response for one config candidate.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectorConfigDiffResponse {
    /// Connector identifier.
    pub connector_id: ConnectorId,
    /// Baseline revision id when diffing against revision history.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_revision_id: Option<u64>,
    /// Sanitized baseline payload.
    pub base: SanitizedConnectorConfig,
    /// Sanitized candidate payload.
    pub candidate: SanitizedConnectorConfig,
    /// Whether any paths changed.
    pub changed: bool,
    /// Detailed changed paths.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entries: Vec<ConfigDiffEntry>,
}

/// Validate a candidate config payload against the live host registry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectorConfigValidateRequest {
    /// Candidate raw config payload.
    pub payload: Value,
    /// Optional optimistic concurrency guard.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_active_revision_id: Option<u64>,
}

/// Validation result for a candidate config payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectorConfigValidateResponse {
    /// Connector identifier.
    pub connector_id: ConnectorId,
    /// Whether the host accepted the candidate in preview mode.
    pub valid: bool,
    /// Current active revision id when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_active_revision_id: Option<u64>,
    /// Current sanitized config payload.
    pub current: SanitizedConnectorConfig,
    /// Candidate sanitized config payload.
    pub candidate: SanitizedConnectorConfig,
    /// Detailed changed paths between current and candidate.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diff: Vec<ConfigDiffEntry>,
    /// Preview of the live registry reconciliation when validation succeeded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preview: Option<ConnectorInventoryApplyReport>,
    /// Validation failure when `valid=false`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Apply a candidate config payload through the live host admin plane.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectorConfigApplyRequest {
    /// Candidate raw config payload.
    pub payload: Value,
    /// Optional optimistic concurrency guard.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_active_revision_id: Option<u64>,
    /// Optional actor/subsystem label recorded in revision history.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_by: Option<String>,
    /// Optional change summary recorded in revision history.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub change_reason: Option<String>,
}

/// One typed component of an incremental connector-config path.
///
/// Field names are literal, including names containing dots or slashes. Array
/// indices are distinct from numeric object keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectorConfigPathSegment {
    /// A literal JSON object key.
    Field(String),
    /// A zero-based JSON array index.
    Index(usize),
}

/// A single mutation applied to the host's private configuration payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum ConnectorConfigPatchOperation {
    /// Set a field or array element, creating missing containers as needed.
    /// Arrays may be appended to at their current length; sparse growth is rejected.
    Set {
        /// Nonempty typed path, with at most 64 components.
        path: Vec<ConnectorConfigPathSegment>,
        /// The new value. Other values, including private siblings, are retained.
        value: Value,
    },
    /// Remove a field or array element. A missing path is an unchanged result.
    Unset {
        /// Nonempty typed path, with at most 64 components.
        path: Vec<ConnectorConfigPathSegment>,
    },
}

impl ConnectorConfigPatchOperation {
    /// Apply one bounded mutation without modifying the input on any error.
    /// Existing scalar values are never implicitly converted into containers.
    ///
    /// # Errors
    ///
    /// Rejects empty/deep paths, oversized fields or payloads, sparse array
    /// growth and container-type mismatches. Errors contain no payload values.
    pub fn apply_to(&self, current: &Value) -> HostResult<Value> {
        let path = match self {
            Self::Set { path, .. } | Self::Unset { path } => path,
        };
        if path.is_empty() || path.len() > 64 {
            return Err(invalid_config_patch(
                "config patch requires between 1 and 64 path components",
            ));
        }
        for segment in path {
            match segment {
                ConnectorConfigPathSegment::Field(name) if name.len() > 1024 => {
                    return Err(invalid_config_patch(
                        "config patch field exceeds 1024 bytes",
                    ));
                }
                ConnectorConfigPathSegment::Index(index) if *index > 4095 => {
                    return Err(invalid_config_patch(
                        "config patch array index exceeds 4095",
                    ));
                }
                _ => {}
            }
        }
        let mut candidate = current.clone();
        match self {
            Self::Set { value, .. } => set_config_patch_value(&mut candidate, path, value)?,
            Self::Unset { .. } => unset_config_patch_value(&mut candidate, path)?,
        }
        let encoded = serde_json::to_vec(&candidate)
            .map_err(|_| invalid_config_patch("config patch result cannot be serialized"))?;
        if encoded.len() > 2 * 1024 * 1024 {
            return Err(invalid_config_patch("config patch result exceeds 2 MiB"));
        }
        Ok(candidate)
    }
}

fn invalid_config_patch(message: &str) -> HostError {
    HostError::InvalidFilter(message.to_owned())
}

fn new_config_patch_container(next: &ConnectorConfigPathSegment) -> Value {
    match next {
        ConnectorConfigPathSegment::Field(_) => Value::Object(serde_json::Map::new()),
        ConnectorConfigPathSegment::Index(_) => Value::Array(Vec::new()),
    }
}

fn set_config_patch_value(
    target: &mut Value,
    path: &[ConnectorConfigPathSegment],
    value: &Value,
) -> HostResult<()> {
    let (first, rest) = path
        .split_first()
        .ok_or_else(|| invalid_config_patch("config patch path is empty"))?;
    match first {
        ConnectorConfigPathSegment::Field(name) => {
            let object = target.as_object_mut().ok_or_else(|| {
                invalid_config_patch("config patch field requires an object container")
            })?;
            if rest.is_empty() {
                object.insert(name.clone(), value.clone());
            } else {
                let child = object
                    .entry(name.clone())
                    .or_insert_with(|| new_config_patch_container(&rest[0]));
                set_config_patch_value(child, rest, value)?;
            }
        }
        ConnectorConfigPathSegment::Index(index) => {
            let array = target.as_array_mut().ok_or_else(|| {
                invalid_config_patch("config patch index requires an array container")
            })?;
            if *index > array.len() {
                return Err(invalid_config_patch(
                    "config patch cannot create sparse array elements",
                ));
            }
            if rest.is_empty() {
                if *index == array.len() {
                    array.push(value.clone());
                } else {
                    array[*index] = value.clone();
                }
            } else {
                if *index == array.len() {
                    array.push(new_config_patch_container(&rest[0]));
                }
                set_config_patch_value(&mut array[*index], rest, value)?;
            }
        }
    }
    Ok(())
}

fn unset_config_patch_value(
    target: &mut Value,
    path: &[ConnectorConfigPathSegment],
) -> HostResult<()> {
    let (first, rest) = path
        .split_first()
        .ok_or_else(|| invalid_config_patch("config patch path is empty"))?;
    match first {
        ConnectorConfigPathSegment::Field(name) => {
            let object = target.as_object_mut().ok_or_else(|| {
                invalid_config_patch("config patch field requires an object container")
            })?;
            if rest.is_empty() {
                object.remove(name);
            } else if let Some(child) = object.get_mut(name) {
                unset_config_patch_value(child, rest)?;
            }
        }
        ConnectorConfigPathSegment::Index(index) => {
            let array = target.as_array_mut().ok_or_else(|| {
                invalid_config_patch("config patch index requires an array container")
            })?;
            if *index < array.len() {
                if rest.is_empty() {
                    array.remove(*index);
                } else {
                    unset_config_patch_value(&mut array[*index], rest)?;
                }
            }
        }
    }
    Ok(())
}

/// Preview or apply an incremental mutation without fetching private config.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectorConfigPatchRequest {
    /// Required exact digest from the current sanitized host snapshot. The
    /// digest covers the raw payload, so secret rotations also invalidate it.
    pub expected_payload_digest: String,
    /// Optional additional revision guard; the payload guard is always required.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_active_revision_id: Option<u64>,
    /// Exactly one typed mutation. All other private values stay on the host.
    pub operation: ConnectorConfigPatchOperation,
    /// Optional actor/subsystem label recorded in revision history.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_by: Option<String>,
    /// Optional change summary recorded in revision history.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub change_reason: Option<String>,
}

#[cfg(test)]
mod config_patch_tests {
    use super::*;

    fn field(name: &str) -> ConnectorConfigPathSegment {
        ConnectorConfigPathSegment::Field(name.to_owned())
    }

    fn index(value: usize) -> ConnectorConfigPathSegment {
        ConnectorConfigPathSegment::Index(value)
    }

    #[test]
    fn config_patch_set_preserves_private_siblings_and_literal_keys() {
        let original = serde_json::json!({
            "api_key": "private-original",
            "settings": {"secret": "private-nested", "timeout": 10},
            "literal.key/with~escapes": false
        });
        let candidate = ConnectorConfigPatchOperation::Set {
            path: vec![field("settings"), field("timeout")],
            value: serde_json::json!(30),
        }
        .apply_to(&original)
        .unwrap();
        assert_eq!(candidate["api_key"], "private-original");
        assert_eq!(candidate["settings"]["secret"], "private-nested");
        assert_eq!(candidate["settings"]["timeout"], 30);
        assert_eq!(original["settings"]["timeout"], 10);

        let candidate = ConnectorConfigPatchOperation::Set {
            path: vec![field("literal.key/with~escapes")],
            value: serde_json::json!(true),
        }
        .apply_to(&candidate)
        .unwrap();
        assert_eq!(candidate["literal.key/with~escapes"], true);
        assert_eq!(candidate["api_key"], original["api_key"]);
    }

    #[test]
    fn config_patch_set_builds_missing_containers_and_appends_contiguous_arrays() {
        let candidate = ConnectorConfigPatchOperation::Set {
            path: vec![field("regions"), index(0), field("name")],
            value: serde_json::json!("west"),
        }
        .apply_to(&serde_json::json!({}))
        .unwrap();
        assert_eq!(
            candidate,
            serde_json::json!({"regions": [{"name": "west"}]})
        );
        let candidate = ConnectorConfigPatchOperation::Set {
            path: vec![field("regions"), index(1)],
            value: serde_json::json!({"name": "east"}),
        }
        .apply_to(&candidate)
        .unwrap();
        assert_eq!(candidate["regions"].as_array().unwrap().len(), 2);
        assert_eq!(candidate["regions"][1]["name"], "east");
    }

    #[test]
    fn config_patch_type_errors_and_sparse_growth_are_atomic_and_sanitized() {
        for original in [
            serde_json::json!({"settings": "sensitive-scalar"}),
            serde_json::json!({"settings": null}),
            serde_json::json!({"settings": []}),
        ] {
            let before = original.clone();
            let error = ConnectorConfigPatchOperation::Set {
                path: vec![field("settings"), field("child")],
                value: serde_json::json!("sensitive-new-value"),
            }
            .apply_to(&original)
            .unwrap_err();
            assert_eq!(original, before);
            assert!(!error.to_string().contains("sensitive"));
        }
        let original = serde_json::json!({});
        let error = ConnectorConfigPatchOperation::Set {
            path: vec![field("new"), field("array"), index(2)],
            value: serde_json::json!(1),
        }
        .apply_to(&original)
        .unwrap_err();
        assert!(error.to_string().contains("sparse"));
        assert_eq!(original, serde_json::json!({}));
    }

    #[test]
    fn config_patch_unset_removes_fields_and_compacts_arrays() {
        let original = serde_json::json!({
            "api_key": "private-original",
            "items": [{"label": "first"}, {"label": "second"}, {"label": "third"}],
            "options": {"enabled": true, "keep": 7}
        });
        let candidate = ConnectorConfigPatchOperation::Unset {
            path: vec![field("items"), index(1)],
        }
        .apply_to(&original)
        .unwrap();
        assert_eq!(
            candidate["items"],
            serde_json::json!([{"label": "first"}, {"label": "third"}])
        );
        let candidate = ConnectorConfigPatchOperation::Unset {
            path: vec![field("options"), field("enabled")],
        }
        .apply_to(&candidate)
        .unwrap();
        assert_eq!(candidate["options"], serde_json::json!({"keep": 7}));
        assert_eq!(candidate["api_key"], "private-original");
        assert_eq!(original["items"].as_array().unwrap().len(), 3);
    }

    #[test]
    fn config_patch_unset_missing_paths_is_unchanged_but_wrong_types_fail() {
        let original = serde_json::json!({"items": [1], "scalar": "private-value"});
        for path in [
            vec![field("missing"), field("child")],
            vec![field("items"), index(3), field("child")],
        ] {
            assert_eq!(
                ConnectorConfigPatchOperation::Unset { path }
                    .apply_to(&original)
                    .unwrap(),
                original
            );
        }
        let error = ConnectorConfigPatchOperation::Unset {
            path: vec![field("scalar"), field("child")],
        }
        .apply_to(&original)
        .unwrap_err();
        assert!(!error.to_string().contains("private-value"));
    }

    #[test]
    fn config_patch_rejects_unbounded_paths_and_results() {
        for path in [
            Vec::new(),
            vec![field("nested"); 65],
            vec![field(&"x".repeat(1025))],
            vec![index(4096)],
        ] {
            assert!(
                ConnectorConfigPatchOperation::Unset { path }
                    .apply_to(&serde_json::json!({}))
                    .is_err()
            );
        }
        assert!(
            ConnectorConfigPatchOperation::Set {
                path: vec![field("large")],
                value: Value::String("x".repeat(2 * 1024 * 1024)),
            }
            .apply_to(&serde_json::json!({}))
            .is_err()
        );
    }

    #[test]
    fn config_patch_request_requires_digest_and_rejects_unknown_fields() {
        let request = serde_json::json!({
            "expected_payload_digest": "blake3-256:current",
            "operation": {"op": "set", "path": [{"field": "timeout"}], "value": 30}
        });
        let parsed: ConnectorConfigPatchRequest = serde_json::from_value(request.clone()).unwrap();
        assert_eq!(parsed.expected_active_revision_id, None);
        assert_eq!(
            parsed.operation.apply_to(&serde_json::json!({})).unwrap(),
            serde_json::json!({"timeout": 30})
        );
        let mut missing = request.clone();
        missing
            .as_object_mut()
            .unwrap()
            .remove("expected_payload_digest");
        assert!(serde_json::from_value::<ConnectorConfigPatchRequest>(missing).is_err());
        let mut unknown = request;
        unknown["operation"]["unexpected"] = serde_json::json!("private-value");
        assert!(serde_json::from_value::<ConnectorConfigPatchRequest>(unknown).is_err());
    }
}

/// Apply response for a host-backed config mutation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectorConfigApplyResponse {
    /// Connector identifier.
    pub connector_id: ConnectorId,
    /// Whether the requested payload changed anything materially.
    #[serde(default, skip_serializing_if = "is_false")]
    pub changed: bool,
    /// Previous active revision id when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_active_revision_id: Option<u64>,
    /// Current active revision id when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_active_revision_id: Option<u64>,
    /// Previous sanitized config payload.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous: Option<SanitizedConnectorConfig>,
    /// Current sanitized config payload after the mutation.
    pub current: SanitizedConnectorConfig,
    /// Detailed changed paths between previous and current.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diff: Vec<ConfigDiffEntry>,
    /// Newly recorded active revision when a write occurred.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revision: Option<ConfigRevisionRecord>,
    /// Live registry reconciliation report.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub apply: Option<ConnectorInventoryApplyReport>,
    /// Admin-state reconciliation summary after the live registry changed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub admin_state: Option<StartupReconciliationReport>,
}

/// Roll back to a previous config revision by re-applying its sanitized payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectorConfigRollbackRequest {
    /// Revision to re-apply as the new active config.
    pub revision_id: u64,
    /// Optional optimistic concurrency guard.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_active_revision_id: Option<u64>,
    /// Optional actor/subsystem label recorded in the new revision.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_by: Option<String>,
    /// Optional change summary recorded in the new revision.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub change_reason: Option<String>,
}

/// Compute a stable path-level diff between two config payloads.
#[must_use]
pub fn diff_config_values(before: &Value, after: &Value) -> Vec<ConfigDiffEntry> {
    let mut entries = Vec::new();
    diff_config_values_inner("", Some(before), Some(after), &mut entries);
    entries.sort_by(|left, right| left.path.cmp(&right.path));
    entries
}

/// Compute a path-level diff while redacting any inline secret values.
///
/// The raw payloads are still compared first, so secret rotations remain
/// visible as changed paths even though the returned values are sanitized.
///
/// # Errors
///
/// Returns an error if any changed value cannot be serialized during
/// sanitization.
pub fn diff_sanitized_config_values(
    before: &Value,
    after: &Value,
) -> Result<Vec<ConfigDiffEntry>, LifecycleError> {
    diff_config_values(before, after)
        .into_iter()
        .map(|entry| {
            Ok(ConfigDiffEntry {
                path: entry.path.clone(),
                kind: entry.kind,
                before: sanitize_diff_value(&entry.path, entry.before)?,
                after: sanitize_diff_value(&entry.path, entry.after)?,
            })
        })
        .collect()
}

fn diff_config_values_inner(
    path: &str,
    before: Option<&Value>,
    after: Option<&Value>,
    entries: &mut Vec<ConfigDiffEntry>,
) {
    match (before, after) {
        (Some(left), Some(right)) if left == right => {}
        (None, Some(right)) => entries.push(ConfigDiffEntry {
            path: config_diff_path(path),
            kind: ConfigDiffKind::Added,
            before: None,
            after: Some(right.clone()),
        }),
        (Some(left), None) => entries.push(ConfigDiffEntry {
            path: config_diff_path(path),
            kind: ConfigDiffKind::Removed,
            before: Some(left.clone()),
            after: None,
        }),
        (Some(Value::Object(left)), Some(Value::Object(right))) => {
            let keys = left
                .keys()
                .chain(right.keys())
                .cloned()
                .collect::<BTreeSet<_>>();
            for key in keys {
                let child_path = join_json_pointer(path, &key);
                diff_config_values_inner(&child_path, left.get(&key), right.get(&key), entries);
            }
        }
        (Some(Value::Array(left)), Some(Value::Array(right))) => {
            let max_len = left.len().max(right.len());
            for index in 0..max_len {
                let child_path = join_json_pointer(path, &index.to_string());
                diff_config_values_inner(&child_path, left.get(index), right.get(index), entries);
            }
        }
        (Some(left), Some(right)) => entries.push(ConfigDiffEntry {
            path: config_diff_path(path),
            kind: ConfigDiffKind::Changed,
            before: Some(left.clone()),
            after: Some(right.clone()),
        }),
        (None, None) => {}
    }
}

fn sanitize_diff_value(path: &str, value: Option<Value>) -> Result<Option<Value>, LifecycleError> {
    value
        .map(|value| sanitize_diff_value_inner(path, value))
        .transpose()
}

fn sanitize_diff_value_inner(path: &str, value: Value) -> Result<Value, LifecycleError> {
    if path != "/" {
        // A diff may descend into a secret object/array even though the
        // snapshot redacts that whole subtree. Every ancestor must therefore
        // retain the same secrecy boundary, including escaped literal keys.
        let keys = path
            .split('/')
            .skip(1)
            .map(|key| key.replace("~1", "/").replace("~0", "~"))
            .collect::<Vec<_>>();
        if keys.iter().enumerate().any(|(index, key)| {
            should_redact_config_key(key)
                && !(index + 1 == keys.len()
                    && is_credential_reference_key(key)
                    && is_credential_reference_value(&value))
        }) {
            return Ok(Value::String(REDACTED_CONFIG_VALUE.to_string()));
        }
    }

    SanitizedConnectorConfig::from_payload(value).map(|value| value.payload)
}

fn config_diff_path(path: &str) -> String {
    if path.is_empty() {
        "/".to_string()
    } else {
        path.to_string()
    }
}

fn join_json_pointer(path: &str, segment: &str) -> String {
    let escaped = segment.replace('~', "~0").replace('/', "~1");
    if path.is_empty() {
        format!("/{escaped}")
    } else {
        format!("{path}/{escaped}")
    }
}

/// Resolution state for a persisted secretless credential reference.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretReferenceStatus {
    /// The host has not checked the reference since it was persisted.
    #[default]
    Unknown,
    /// The reference is currently resolvable.
    Available,
    /// The underlying secret material rotated since the last known-good check.
    Rotated,
    /// The referenced credential no longer exists.
    Missing,
    /// The reference exists but could not be accessed.
    Inaccessible,
}

/// Secretless credential reference metadata captured in config revisions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialReferenceRecord {
    /// JSON pointer path to the reference inside the config payload.
    pub path: String,
    /// Credential handle preserved instead of inline secret material.
    pub credential_id: CredentialId,
    /// Latest known resolution state for this reference.
    #[serde(default)]
    pub status: SecretReferenceStatus,
    /// Most recent resolution attempt timestamp, when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_checked_at: Option<DateTime<Utc>>,
    /// Most recent resolution error, redacted and operator-safe.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// Mutation recorded in the host admin-state journal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AdminStateMutation {
    /// Lifecycle record was upserted.
    LifecycleRecordSaved {
        /// Version currently represented by the lifecycle record.
        version: Version,
        /// Current lifecycle state after the save.
        state: LifecycleState,
    },
    /// A verified runtime rollback durably denied execution before retirement.
    RuntimeRollbackStarted {
        /// Deployment selected for replacement.
        from_version: Version,
        /// Explicit verified deployment selected for restoration.
        to_version: Version,
    },
    /// The verified target was published before lifecycle and pin finalization.
    RuntimeRollbackCompleted {
        /// Deployment replaced by the rollback.
        from_version: Version,
        /// Restored deployment and new version pin.
        to_version: Version,
        /// Execution intent after restoring the target.
        desired_state: DesiredRuntimeState,
    },
    /// Durable execution denial began a local Telegram polling restart.
    TelegramPollingRestartStarted {
        /// Digest of the exact admitted managed configuration.
        config_digest: String,
    },
    /// The native checkpoint is durable before retiring its source process.
    TelegramPollingRestartCheckpointed {
        /// Native Telegram checkpoint content identity.
        checkpoint_id: String,
    },
    /// The exact source child exited after its checkpoint became durable.
    TelegramPollingRestartSourceExited,
    /// A replacement may exist; recorded before spawning the process.
    TelegramPollingRestartCandidateStarting,
    /// The exact retained replacement child has physically exited.
    TelegramPollingRestartCandidateExited,
    /// A restored replacement was published before enabling execution.
    TelegramPollingRestartCompleted {
        /// Native checkpoint restored into the replacement.
        checkpoint_id: String,
    },
    /// Durable ownership advanced through a native checkpoint handoff.
    NativeCheckpointChanged {
        /// Stable handoff identity.
        custody_id: fcp_core::Uuid,
        /// Verified process/checkpoint ownership phase.
        phase: NativeCheckpointPhase,
    },
    /// An exact paused restoration was verified before execution was granted.
    NativeCheckpointRestored {
        /// Stable handoff identity.
        custody_id: fcp_core::Uuid,
        /// Durable checkpoint restored into the replacement.
        checkpoint_id: String,
        /// Fresh authenticated target instance selected by the runtime guard.
        target_instance_id: InstanceId,
    },
    /// Desired runtime state changed.
    DesiredStateSet {
        /// New desired runtime target.
        desired_state: DesiredRuntimeState,
    },
    /// Observed runtime state changed.
    ObservedStateSet {
        /// New observed runtime state.
        observed_state: ObservedRuntimeState,
    },
    /// Connector pin state changed.
    PinSet {
        /// Version pinned for the connector.
        version: Version,
    },
    /// Connector pin state was cleared.
    PinCleared,
    /// Config revision was appended and made active.
    ConfigRevisionAppended {
        /// Newly assigned revision identifier.
        revision_id: u64,
        /// Stable payload digest for diff/audit linkage.
        payload_digest: String,
    },
    /// Artifact/admin provenance metadata was updated.
    ArtifactMetadataUpdated {
        /// Source kind accepted by the host.
        source_kind: ArtifactSourceKind,
        /// Source URI or path recorded for the artifact.
        source_uri: String,
        /// Stable content digest recorded for the artifact.
        content_hash: String,
        /// Manifest version from the artifact metadata, when known.
        manifest_version: Option<String>,
        /// Whether placement metadata was recorded alongside the artifact.
        placement_present: bool,
    },
}

/// A monotonic admin-state journal entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminStateJournalEntry {
    /// Monotonic sequence number for total ordering.
    pub sequence: u64,
    /// Connector affected by the mutation.
    pub connector_id: ConnectorId,
    /// Timestamp of the mutation.
    pub occurred_at: DateTime<Utc>,
    /// Mutation detail.
    pub mutation: AdminStateMutation,
    /// Optional initiating actor.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub initiated_by: Option<String>,
}

/// Canonical persisted admin state for a single connector.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ConnectorAdminState {
    /// Latest persisted lifecycle record.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lifecycle: Option<LifecycleRecord>,
    /// Desired runtime target.
    #[serde(default)]
    pub desired_state: DesiredRuntimeState,
    /// Latest host-observed runtime state.
    #[serde(default)]
    pub observed_state: ObservedRuntimeState,
    /// Optional pinned version.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pinned_version: Option<Version>,
    /// Recorded config revisions for this connector.
    #[serde(default)]
    pub config_revisions: Vec<ConfigRevisionRecord>,
    /// Currently active config revision id.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_config_revision_id: Option<u64>,
    /// Optional persisted runtime artifact/admin provenance metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact: Option<ConnectorArtifactMetadata>,
    /// Pending native Telegram state custody independently denies execution.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telegram_polling_restart: Option<TelegramPollingRestartCustody>,
    /// Pending generic native checkpoint custody independently denies execution.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_checkpoint: Option<NativeCheckpointCustody>,
    /// Last journal sequence that mutated this connector.
    #[serde(default)]
    pub last_journal_sequence: u64,
}

impl ConnectorAdminState {
    /// Preserve unresolved physical custody when observing a dormant inventory.
    ///
    /// A host restart can reconstruct configuration without retaining the old
    /// child handle. That absence cannot prove that an interrupted source or
    /// replacement exited; only committed checkpoint and exit evidence can.
    #[must_use]
    pub fn constrain_runtime_observation(
        &self,
        observed: ObservedRuntimeState,
    ) -> ObservedRuntimeState {
        if matches!(
            observed,
            ObservedRuntimeState::Stopped | ObservedRuntimeState::Missing
        ) && (self
            .telegram_polling_restart
            .as_ref()
            .is_some_and(|custody| {
                custody.checkpoint.is_none()
                    || !custody.source_exited
                    || custody.candidate_may_exist
            })
            || self.native_checkpoint.as_ref().is_some_and(|custody| {
                custody.checkpoint.is_none()
                    || !custody.source_exited
                    || custody.candidate_may_exist
            }))
        {
            ObservedRuntimeState::Unknown
        } else {
            observed
        }
    }

    /// Return the active config revision, if any.
    #[must_use]
    pub fn active_config_revision(&self) -> Option<&ConfigRevisionRecord> {
        let revision_id = self.active_config_revision_id?;
        self.config_revisions
            .iter()
            .find(|revision| revision.revision_id == revision_id)
    }

    /// Return a specific config revision by id, if present.
    #[must_use]
    pub fn config_revision(&self, revision_id: u64) -> Option<&ConfigRevisionRecord> {
        self.config_revisions
            .iter()
            .find(|revision| revision.revision_id == revision_id)
    }

    const fn apply_lifecycle_projection(&mut self, record: &LifecycleRecord) {
        // Rollout evaluation can save a Production/Canary record observed
        // before an operator disabled the connector. Health bookkeeping and
        // automatic promotion must never silently lift that execution gate.
        // Explicit lifecycle actions publish Enabled through set_desired_state.
        if !matches!(
            self.desired_state,
            DesiredRuntimeState::Disabled | DesiredRuntimeState::Uninstalled
        ) {
            self.desired_state = DesiredRuntimeState::from_lifecycle_state(record.state);
        }
        self.observed_state = ObservedRuntimeState::from_lifecycle_state(record.state);
    }
}

const STARTUP_RECONCILIATION_ACTOR: &str = "host-startup-reconcile";
const STARTUP_RECONCILIATION_STUCK_SECS: i64 = 300;

/// Recommended next action when connector state has drifted from intent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryAction {
    /// Restart the connector runtime.
    RestartConnector,
    /// Repair configuration or health before retrying.
    RepairConnector,
    /// Reinstall or restore connector artifacts.
    ReinstallConnector,
    /// Finish an in-flight rollout decision.
    CompleteRollout,
    /// Disable or uninstall the connector to match policy.
    DisableConnector,
    /// Manual operator investigation is required.
    Investigate,
}

/// Drift category for desired-versus-observed connector state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectorDriftKind {
    /// Connector should be enabled but is not running.
    EnabledButNotRunning,
    /// Connector should be enabled but the artifact/runtime is missing.
    EnabledButMissing,
    /// Connector is enabled but degraded.
    EnabledButDegraded,
    /// Connector is disabled but still active.
    DisabledButRunning,
    /// Connector should be absent but is still present.
    UninstalledButPresent,
    /// Installation appears to be stuck.
    InstallStuck,
    /// Canary rollout is overdue for promotion or rollback.
    CanaryStuck,
}

/// Human/audit-friendly drift detail.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectorDriftStatus {
    /// Classified drift kind.
    pub kind: ConnectorDriftKind,
    /// Suggested recovery action for the operator or agent.
    pub recovery_action: RecoveryAction,
    /// Stable human-readable summary.
    pub message: String,
}

/// Host-visible connector status after reconciliation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectorAdminStatus {
    /// Connector identifier.
    pub connector_id: ConnectorId,
    /// Desired runtime target.
    pub desired_state: DesiredRuntimeState,
    /// Latest observed runtime state.
    pub observed_state: ObservedRuntimeState,
    /// Lifecycle/rollout status when available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lifecycle: Option<LifecycleStatus>,
    /// Optional pinned version.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pinned_version: Option<Version>,
    /// Active config revision id, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_config_revision_id: Option<u64>,
    /// Persisted runtime artifact/admin provenance metadata, when available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub artifact: Option<ConnectorArtifactMetadata>,
    /// Pending local Telegram restart phase, without deployment or cursor payloads.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telegram_polling_restart: Option<TelegramPollingRestartStatus>,
    /// Pending native handoff phase, without checkpoint or configuration payloads.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_checkpoint: Option<NativeCheckpointStatus>,
    /// Total config revisions tracked for this connector.
    pub config_revision_count: usize,
    /// Latest journal sequence touching this connector.
    pub last_journal_sequence: u64,
    /// Drift/recovery diagnosis when desired and observed state diverge.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub drift: Option<ConnectorDriftStatus>,
    /// Timestamp when this view was evaluated.
    pub evaluated_at: DateTime<Utc>,
}

/// Result row for one connector during startup reconciliation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StartupReconciliationEntry {
    /// Connector identifier.
    pub connector_id: ConnectorId,
    /// Whether the connector received a fresh admin-state row.
    pub created_admin_state: bool,
    /// Desired runtime state after reconciliation.
    pub desired_state: DesiredRuntimeState,
    /// Observed state before reconciliation.
    pub observed_state_before: ObservedRuntimeState,
    /// Observed state after reconciliation.
    pub observed_state_after: ObservedRuntimeState,
    /// Whether persistence state changed during reconciliation.
    pub updated: bool,
    /// Drift classification after reconciliation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub drift: Option<ConnectorDriftStatus>,
}

/// Whether an exact runtime owner has new evidence to publish.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeStateObservation {
    /// A new observation of this exact runtime owner.
    Observed(ObservedRuntimeState),
    /// Retain the current observation of an unchanged runtime owner.
    ///
    /// The caller must prove physical owner identity, not just connector id or
    /// configuration equality. The existing state is read inside the mutation.
    PreserveExisting,
}

/// A host-owned observation captured from one exact runtime inventory generation.
///
/// This is intentionally not a wire payload. A disabled configuration or an
/// unavailable health RPC alone is not proof that a process or guest has exited.
#[derive(Debug, Clone)]
pub struct ConnectorRuntimeObservation {
    /// Inventory metadata captured with the runtime ownership observation.
    pub summary: ConnectorSummary,
    /// New evidence, or preservation of an unchanged owner's current evidence.
    pub observed_state: RuntimeStateObservation,
}

/// Aggregate startup reconciliation report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StartupReconciliationReport {
    /// Timestamp of the reconciliation pass.
    pub reconciled_at: DateTime<Utc>,
    /// Total tracked connectors after reconciliation.
    pub tracked_connectors: usize,
    /// Number of connector admin-state rows created.
    pub created_connectors: usize,
    /// Number of observed-state updates applied.
    pub observed_updates: usize,
    /// Number of connectors still in drift after reconciliation.
    pub drifted_connectors: usize,
    /// Per-connector outcomes.
    pub entries: Vec<StartupReconciliationEntry>,
}

const fn desired_state_from_summary(summary: &ConnectorSummary) -> DesiredRuntimeState {
    if summary.enabled {
        DesiredRuntimeState::Enabled
    } else {
        DesiredRuntimeState::Disabled
    }
}

const fn observed_state_from_summary(summary: &ConnectorSummary) -> ObservedRuntimeState {
    if !summary.enabled {
        return ObservedRuntimeState::Stopped;
    }

    match &summary.health {
        ConnectorHealth::Healthy => ObservedRuntimeState::Running,
        ConnectorHealth::Degraded { .. } => ObservedRuntimeState::Degraded,
        // Failure to answer a health request does not prove physical exit.
        ConnectorHealth::Unavailable { .. } => ObservedRuntimeState::Degraded,
    }
}

fn install_stuck(record: &LifecycleRecord, now: DateTime<Utc>) -> bool {
    matches!(
        record.state,
        LifecycleState::Pending | LifecycleState::Installing
    ) && now
        .signed_duration_since(record.state_changed_at)
        .num_seconds()
        >= STARTUP_RECONCILIATION_STUCK_SECS
}

fn canary_stuck(record: &LifecycleRecord, now: DateTime<Utc>) -> bool {
    record.state == LifecycleState::Canary && record.canary_expires_in_secs_at(now) == Some(0)
}

fn connector_drift_status(
    state: &ConnectorAdminState,
    now: DateTime<Utc>,
) -> Option<ConnectorDriftStatus> {
    if let Some(record) = state.lifecycle.as_ref() {
        if install_stuck(record, now) {
            return Some(ConnectorDriftStatus {
                kind: ConnectorDriftKind::InstallStuck,
                recovery_action: RecoveryAction::Investigate,
                message: "connector install/startup has remained pending long enough to require operator investigation".to_string(),
            });
        }

        if canary_stuck(record, now) {
            return Some(ConnectorDriftStatus {
                kind: ConnectorDriftKind::CanaryStuck,
                recovery_action: RecoveryAction::CompleteRollout,
                message: "connector canary has exceeded its maximum duration and needs promotion or rollback".to_string(),
            });
        }
    }

    match state.desired_state {
        DesiredRuntimeState::Enabled => match state.observed_state {
            ObservedRuntimeState::Degraded => Some(ConnectorDriftStatus {
                kind: ConnectorDriftKind::EnabledButDegraded,
                recovery_action: RecoveryAction::RepairConnector,
                message: "connector should be enabled but health or self-check results are degraded".to_string(),
            }),
            ObservedRuntimeState::Stopped => Some(ConnectorDriftStatus {
                kind: ConnectorDriftKind::EnabledButNotRunning,
                recovery_action: RecoveryAction::RestartConnector,
                message: "connector should be enabled but is not currently running".to_string(),
            }),
            ObservedRuntimeState::Missing => Some(ConnectorDriftStatus {
                kind: ConnectorDriftKind::EnabledButMissing,
                recovery_action: RecoveryAction::ReinstallConnector,
                message: "connector should be enabled but no live runtime or artifact was found".to_string(),
            }),
            ObservedRuntimeState::Unknown | ObservedRuntimeState::Starting => Some(
                ConnectorDriftStatus {
                    kind: ConnectorDriftKind::EnabledButNotRunning,
                    recovery_action: RecoveryAction::Investigate,
                    message: "connector should be enabled but the host has not yet observed a stable running state".to_string(),
                },
            ),
            ObservedRuntimeState::Running => None,
        },
        DesiredRuntimeState::Disabled => match state.observed_state {
            ObservedRuntimeState::Running | ObservedRuntimeState::Degraded => {
                Some(ConnectorDriftStatus {
                    kind: ConnectorDriftKind::DisabledButRunning,
                    recovery_action: RecoveryAction::DisableConnector,
                    message: "connector should be disabled but still appears active".to_string(),
                })
            }
            _ => None,
        },
        DesiredRuntimeState::Uninstalled => match state.observed_state {
            ObservedRuntimeState::Running
            | ObservedRuntimeState::Degraded
            | ObservedRuntimeState::Stopped
            | ObservedRuntimeState::Starting => Some(ConnectorDriftStatus {
                kind: ConnectorDriftKind::UninstalledButPresent,
                recovery_action: RecoveryAction::DisableConnector,
                message: "connector should be uninstalled but host state still shows it present".to_string(),
            }),
            ObservedRuntimeState::Unknown | ObservedRuntimeState::Missing => None,
        },
        DesiredRuntimeState::Unspecified => None,
    }
}

fn connector_admin_status_from_state(
    connector_id: &ConnectorId,
    state: &ConnectorAdminState,
    now: DateTime<Utc>,
) -> ConnectorAdminStatus {
    ConnectorAdminStatus {
        connector_id: connector_id.clone(),
        desired_state: state.desired_state,
        observed_state: state.observed_state,
        lifecycle: state
            .lifecycle
            .as_ref()
            .map(|record| LifecycleStatus::from_record(record, now, false)),
        pinned_version: state.pinned_version.clone(),
        active_config_revision_id: state.active_config_revision_id,
        artifact: state.artifact.clone(),
        telegram_polling_restart: state
            .telegram_polling_restart
            .as_ref()
            .map(TelegramPollingRestartStatus::from),
        native_checkpoint: state
            .native_checkpoint
            .as_ref()
            .map(NativeCheckpointStatus::from),
        config_revision_count: state.config_revisions.len(),
        last_journal_sequence: state.last_journal_sequence,
        drift: connector_drift_status(state, now),
        evaluated_at: now,
    }
}

/// Entire persisted admin-state snapshot for the host.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostAdminStateSnapshot {
    #[serde(default = "host_admin_state_snapshot_version")]
    schema_version: u32,
    #[serde(default)]
    connectors: HashMap<ConnectorId, ConnectorAdminState>,
    #[serde(default)]
    journal: Vec<AdminStateJournalEntry>,
    #[serde(default = "initial_revision_id")]
    next_config_revision_id: u64,
    #[serde(default = "initial_journal_sequence")]
    next_journal_sequence: u64,
    #[serde(default)]
    events: Vec<HostEvent>,
    #[serde(default)]
    next_event_sequence: u64,
    #[serde(default)]
    logs: Vec<HostLogEntry>,
    #[serde(default)]
    next_log_sequence: u64,
    #[serde(default)]
    issued_tokens: Vec<IssuedTokenRecord>,
    #[serde(default)]
    next_token_sequence: u64,
    #[serde(default)]
    last_observed_time_ms: i64,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    issuer_verifying_keys: HashMap<String, fcp_crypto::ed25519::Ed25519VerifyingKey>,
    #[serde(default)]
    receipts: Vec<ReceiptSummary>,
    #[serde(default)]
    simulate_receipts: Vec<SimulateReceipt>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    invocations: Vec<InvocationRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    mesh_invocations: Vec<MeshInvocationRecord>,
    #[serde(default, skip_serializing_if = "RetainedDeployments::is_empty")]
    retained_deployments: RetainedDeployments,
    #[serde(default, skip_serializing_if = "CapabilityUsageLedger::is_empty")]
    capability_usage: CapabilityUsageLedger,
    #[serde(
        default,
        skip_serializing_if = "crate::budget::BudgetTracker::is_empty"
    )]
    zone_budget_usage: crate::budget::BudgetTracker,
    #[serde(
        default = "initial_invocation_attempt_id",
        skip_serializing_if = "is_initial_invocation_attempt_id"
    )]
    next_invocation_attempt_id: u64,
}

const fn initial_invocation_attempt_id() -> u64 {
    1
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_initial_invocation_attempt_id(value: &u64) -> bool {
    *value == initial_invocation_attempt_id()
}

impl Default for HostAdminStateSnapshot {
    fn default() -> Self {
        Self {
            schema_version: HOST_ADMIN_STATE_SNAPSHOT_VERSION,
            connectors: HashMap::new(),
            journal: Vec::new(),
            next_config_revision_id: initial_revision_id(),
            next_journal_sequence: initial_journal_sequence(),
            events: Vec::new(),
            next_event_sequence: 1,
            logs: Vec::new(),
            next_log_sequence: 1,
            issued_tokens: Vec::new(),
            next_token_sequence: 1,
            last_observed_time_ms: 0,
            issuer_verifying_keys: HashMap::new(),
            receipts: Vec::new(),
            simulate_receipts: Vec::new(),
            invocations: Vec::new(),
            mesh_invocations: Vec::new(),
            retained_deployments: RetainedDeployments::default(),
            capability_usage: CapabilityUsageLedger::default(),
            zone_budget_usage: crate::budget::BudgetTracker::default(),
            next_invocation_attempt_id: initial_invocation_attempt_id(),
        }
    }
}

impl HostAdminStateSnapshot {
    fn redact_legacy_config_revisions(&mut self) -> bool {
        let mut changed = false;
        for state in self.connectors.values_mut() {
            for revision in &mut state.config_revisions {
                let sanitized = sanitize_config_payload(revision.payload.clone());
                if revision.payload != sanitized.payload {
                    revision.payload = sanitized.payload;
                    changed = true;
                }
                for path in sanitized.redacted_fields {
                    if !revision.redacted_fields.contains(&path) {
                        revision.redacted_fields.push(path);
                        changed = true;
                    }
                }
                if !revision.redacted_fields.is_empty() && !revision.contains_inline_secrets {
                    revision.contains_inline_secrets = true;
                    changed = true;
                }
            }
        }
        changed
    }

    fn needs_managed_config_revision(&self, id: &ConnectorId, digest: &str) -> bool {
        self.connectors.get(id).is_some_and(|state| {
            state.telegram_polling_restart.is_none()
                && state.native_checkpoint.is_none()
                && state.active_config_revision().is_none_or(|record| record.payload_digest != digest)
        })
    }

    fn append_config_revision(
        &mut self,
        connector_id: &ConnectorId,
        payload: Value,
        created_by: Option<String>,
        change_reason: Option<String>,
    ) -> Result<ConfigRevisionRecord, LifecycleError> {
        let previous_revision_id = self
            .connectors
            .get(connector_id)
            .and_then(|state| state.active_config_revision_id);
        let revision_id = self.next_config_revision_id();
        let revision = ConfigRevisionRecord::new(
            revision_id,
            previous_revision_id,
            payload,
            created_by.clone(),
            change_reason,
        )?;
        let sequence = self.append_journal(
            connector_id,
            AdminStateMutation::ConfigRevisionAppended {
                revision_id,
                payload_digest: revision.payload_digest.clone(),
            },
            created_by,
        );
        let state = self.connector_state_mut(connector_id);
        state.config_revisions.push(revision.clone());
        state.active_config_revision_id = Some(revision_id);
        state.last_journal_sequence = sequence;
        Ok(revision)
    }

    fn recover_invocations_after_restart(&mut self, now: DateTime<Utc>) -> HostResult<bool> {
        if self
            .invocations
            .len()
            .saturating_add(self.mesh_invocations.len())
            > MAX_RETAINED_INVOCATIONS
        {
            return Err(HostError::Internal(
                "persisted invocation history exceeds its retention bound".to_string(),
            ));
        }
        let mut generations = HashSet::new();
        let mut scoped_effects = HashMap::new();
        let mut unresolved_scopes = HashSet::new();
        let mut unresolved_operations = HashSet::new();
        let mut changed = false;
        for record in &mut self.invocations {
            if let Some(budget) = &record.capability_response {
                budget.validate()?;
                if budget.is_settled()
                    && record.terminal.as_ref().is_none_or(|terminal| {
                        !matches!(
                            terminal.outcome,
                            InvocationOutcome::Succeeded | InvocationOutcome::ConnectorError
                        )
                    })
                {
                    return Err(HostError::Internal(
                        "persisted response settlement has no definite source observation"
                            .to_owned(),
                    ));
                }
            }
            if record.budget_usage_digest.as_ref().is_some_and(|digest| {
                record.terminal.is_none()
                    || digest.len() != 64
                    || !digest
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            }) {
                return Err(HostError::Internal(
                    "persisted invocation budget settlement is inconsistent".to_owned(),
                ));
            }
            if record.ticket.operation_id != record.admission.operation_id
                || record.ticket.attempt_id == 0
                || record.ticket.attempt_id >= self.next_invocation_attempt_id
                || !generations.insert(record.ticket.attempt_id)
            {
                return Err(HostError::Internal(
                    "persisted invocation attempt identities are inconsistent".to_string(),
                ));
            }
            if record.terminal.is_none() {
                record.terminal = Some(InvocationTerminal {
                    outcome: InvocationOutcome::OutcomeUnknown,
                    receipt_id: None,
                    duration_ms: u64::try_from(
                        now.signed_duration_since(record.admitted_at)
                            .num_milliseconds(),
                    )
                    .unwrap_or(0),
                    http_status: 503,
                });
                record.finished_at = Some(now);
                changed = true;
            }
            if record.is_unresolved()
                && !unresolved_operations.insert(record.ticket.operation_id.clone())
            {
                return Err(HostError::Internal(
                    "persisted invocation identifier has overlapping unresolved attempts"
                        .to_string(),
                ));
            }
            if let Some(binding) = &record.admission.idempotency {
                binding.validate().map_err(|_| {
                    HostError::Internal(
                        "persisted invocation idempotency binding is invalid".to_string(),
                    )
                })?;
                if scoped_effects
                    .insert(binding.scope_digest.clone(), binding.effect_digest.clone())
                    .is_some_and(|previous| previous != binding.effect_digest)
                {
                    return Err(HostError::Internal(
                        "persisted invocation idempotency effects are inconsistent".to_string(),
                    ));
                }
                if record.is_unresolved() && !unresolved_scopes.insert(binding.scope_digest.clone())
                {
                    return Err(HostError::Internal(
                        "persisted invocation idempotency scope has overlapping unresolved attempts"
                            .to_string(),
                    ));
                }
            }
            if let Some(binding) = &record.admission.transport_idempotency {
                if record.admission.idempotency.is_none() {
                    return Err(HostError::Internal(
                        "persisted local transport alias has no principal-scoped binding"
                            .to_string(),
                    ));
                }
                mesh_invocations::recover_transport_idempotency(
                    binding,
                    record.is_unresolved(),
                    &mut scoped_effects,
                    &mut unresolved_scopes,
                )?;
            }
        }
        changed |= self.recover_mesh_invocations_after_restart(
            now,
            &mut generations,
            &mut scoped_effects,
            &mut unresolved_scopes,
            &mut unresolved_operations,
        )?;
        if self.next_invocation_attempt_id == 0 {
            return Err(HostError::Internal(
                "persisted invocation attempt generation is invalid".to_string(),
            ));
        }
        Ok(changed)
    }

    fn connector_state_mut(&mut self, connector_id: &ConnectorId) -> &mut ConnectorAdminState {
        self.connectors.entry(connector_id.clone()).or_default()
    }

    const fn next_config_revision_id(&mut self) -> u64 {
        let revision_id = self.next_config_revision_id;
        self.next_config_revision_id = self.next_config_revision_id.saturating_add(1);
        revision_id
    }

    fn append_journal(
        &mut self,
        connector_id: &ConnectorId,
        mutation: AdminStateMutation,
        initiated_by: Option<String>,
    ) -> u64 {
        let sequence = self.next_journal_sequence;
        self.next_journal_sequence = self.next_journal_sequence.saturating_add(1);
        self.journal.push(AdminStateJournalEntry {
            sequence,
            connector_id: connector_id.clone(),
            occurred_at: Utc::now(),
            mutation,
            initiated_by,
        });
        sequence
    }

    fn from_legacy(legacy: LegacyHostLifecycleSnapshot) -> Self {
        let mut snapshot = Self::default();
        for (connector_id, record) in legacy.records {
            let state = snapshot.connector_state_mut(&connector_id);
            state.apply_lifecycle_projection(&record);
            state.lifecycle = Some(record);
        }
        for (connector_id, pinned_version) in legacy.pinned_versions {
            snapshot.connector_state_mut(&connector_id).pinned_version = Some(pinned_version);
        }
        snapshot
    }
}

fn set_snapshot_desired_state(
    snapshot: &mut HostAdminStateSnapshot,
    connector_id: &ConnectorId,
    desired_state: DesiredRuntimeState,
    initiated_by: Option<&str>,
) -> bool {
    let current = snapshot
        .connectors
        .get(connector_id)
        .map_or(DesiredRuntimeState::Unspecified, |state| {
            state.desired_state
        });
    if current == desired_state {
        return false;
    }

    let sequence = snapshot.append_journal(
        connector_id,
        AdminStateMutation::DesiredStateSet { desired_state },
        initiated_by.map(ToOwned::to_owned),
    );
    let state = snapshot.connector_state_mut(connector_id);
    state.desired_state = desired_state;
    state.last_journal_sequence = sequence;
    true
}

fn set_snapshot_observed_state(
    snapshot: &mut HostAdminStateSnapshot,
    connector_id: &ConnectorId,
    observed_state: ObservedRuntimeState,
    initiated_by: Option<&str>,
) -> bool {
    let observed_state = snapshot
        .connectors
        .get(connector_id)
        .map_or(observed_state, |state| {
            state.constrain_runtime_observation(observed_state)
        });
    let current = snapshot
        .connectors
        .get(connector_id)
        .map_or(ObservedRuntimeState::Unknown, |state| state.observed_state);
    if current == observed_state {
        return false;
    }

    let sequence = snapshot.append_journal(
        connector_id,
        AdminStateMutation::ObservedStateSet { observed_state },
        initiated_by.map(ToOwned::to_owned),
    );
    let state = snapshot.connector_state_mut(connector_id);
    state.observed_state = observed_state;
    state.last_journal_sequence = sequence;
    true
}

fn reconcile_registered_connector(
    snapshot: &mut HostAdminStateSnapshot,
    summary: &ConnectorSummary,
    observation: RuntimeStateObservation,
    now: DateTime<Utc>,
) -> (StartupReconciliationEntry, bool) {
    let connector_id = &summary.id;
    let created_admin_state = !snapshot.connectors.contains_key(connector_id);
    if created_admin_state {
        let _ = snapshot.connector_state_mut(connector_id);
    }

    let observed_state_before = snapshot
        .connectors
        .get(connector_id)
        .map_or(ObservedRuntimeState::Unknown, |state| state.observed_state);
    let mut updated = false;

    if created_admin_state
        || snapshot
            .connectors
            .get(connector_id)
            .is_some_and(|state| state.desired_state == DesiredRuntimeState::Unspecified)
    {
        updated |= set_snapshot_desired_state(
            snapshot,
            connector_id,
            desired_state_from_summary(summary),
            Some(STARTUP_RECONCILIATION_ACTOR),
        );
    }

    let observed_state = match observation {
        RuntimeStateObservation::Observed(observed) => observed,
        RuntimeStateObservation::PreserveExisting => observed_state_before,
    };
    let observed_updated = set_snapshot_observed_state(
        snapshot,
        connector_id,
        observed_state,
        Some(STARTUP_RECONCILIATION_ACTOR),
    );
    updated |= observed_updated;

    let state = snapshot
        .connectors
        .get(connector_id)
        .expect("connector state must exist after reconciliation");
    (
        StartupReconciliationEntry {
            connector_id: connector_id.clone(),
            created_admin_state,
            desired_state: state.desired_state,
            observed_state_before,
            observed_state_after: state.observed_state,
            updated,
            drift: connector_drift_status(state, now),
        },
        observed_updated,
    )
}

fn reconcile_missing_connector(
    snapshot: &mut HostAdminStateSnapshot,
    connector_id: &ConnectorId,
    now: DateTime<Utc>,
) -> (StartupReconciliationEntry, bool) {
    let observed_state_before = snapshot
        .connectors
        .get(connector_id)
        .map_or(ObservedRuntimeState::Unknown, |state| state.observed_state);
    let observed_updated = set_snapshot_observed_state(
        snapshot,
        connector_id,
        ObservedRuntimeState::Missing,
        Some(STARTUP_RECONCILIATION_ACTOR),
    );
    let state = snapshot
        .connectors
        .get(connector_id)
        .expect("persisted connector state should still exist");
    (
        StartupReconciliationEntry {
            connector_id: connector_id.clone(),
            created_admin_state: false,
            desired_state: state.desired_state,
            observed_state_before,
            observed_state_after: state.observed_state,
            updated: observed_updated,
            drift: connector_drift_status(state, now),
        },
        observed_updated,
    )
}

const fn host_admin_state_snapshot_version() -> u32 {
    HOST_ADMIN_STATE_SNAPSHOT_VERSION
}

const fn initial_revision_id() -> u64 {
    1
}

const fn initial_journal_sequence() -> u64 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LegacyHostLifecycleSnapshot {
    #[serde(default = "host_admin_state_snapshot_version")]
    schema_version: u32,
    #[serde(default)]
    records: HashMap<ConnectorId, LifecycleRecord>,
    #[serde(default)]
    pinned_versions: HashMap<ConnectorId, Version>,
}

/// Process-local fence for capability revocations after verified admission.
///
/// Capture before verifying persisted token authority, then require it again
/// after verification and immediately before execution. It carries no token or
/// payload, and does not change when unrelated admin records are written.
#[derive(Clone, Debug)]
pub struct CapabilityRevocationFence {
    generation: Arc<AtomicU64>,
    admitted_generation: u64,
}

impl CapabilityRevocationFence {
    /// Whether no token revocation began after this fence was captured.
    #[must_use]
    pub fn is_current(&self) -> bool {
        self.admitted_generation != u64::MAX
            && self.generation.load(Ordering::Acquire) == self.admitted_generation
    }

    /// Refuse stale or uncertain revocation authority without exposing a token.
    ///
    /// # Errors
    /// Returns a preflight failure if the admitted generation is no longer current.
    pub fn require_current(&self) -> HostResult<()> {
        if self.is_current() {
            Ok(())
        } else {
            Err(HostError::PreflightFailed(
                "capability revocation authority changed after admission".to_string(),
            ))
        }
    }
}

/// A connector's persisted lifecycle authority retained through execution waits.
///
/// Capture before admission, then require it immediately before selecting an
/// effect. Disabling or uninstalling a connector retires that admission even if
/// the connector is enabled again before the queued work resumes. This fence
/// makes no assertion that an already selected effect or process has stopped.
#[derive(Clone, Debug)]
pub struct ConnectorExecutionFence {
    generation: Arc<AtomicU64>,
    persistence_failed: Arc<AtomicBool>,
    admitted_generation: u64,
}

impl ConnectorExecutionFence {
    /// Whether the captured lifecycle authority still permits execution.
    ///
    /// This performs only atomic reads and is safe at a runtime's final command
    /// selection boundary. Odd generations permit execution; even generations
    /// and the reserved maximum generation refuse it.
    #[must_use]
    pub fn is_current(&self) -> bool {
        self.admitted_generation != u64::MAX
            && self.admitted_generation & 1 == 1
            && !self.persistence_failed.load(Ordering::Acquire)
            && self.generation.load(Ordering::Acquire) == self.admitted_generation
    }

    /// Reject a disabled connector, an old admission or uncertain durable state.
    ///
    /// # Errors
    /// Returns a preflight failure when this admission no longer permits work.
    pub fn require_current(&self) -> HostResult<()> {
        if self.is_current() {
            Ok(())
        } else {
            Err(HostError::PreflightFailed(
                "connector lifecycle execution authority changed after admission".to_string(),
            ))
        }
    }
}

const fn desired_state_allows_execution(desired: DesiredRuntimeState) -> bool {
    // Inventory-only and remote-only connectors may not have an admin record
    // yet. Their existing inventory, capability and policy gates still apply.
    !matches!(
        desired,
        DesiredRuntimeState::Disabled | DesiredRuntimeState::Uninstalled
    )
}

fn snapshot_desired_state(
    snapshot: &HostAdminStateSnapshot,
    connector_id: &ConnectorId,
) -> DesiredRuntimeState {
    snapshot
        .connectors
        .get(connector_id)
        .map_or(DesiredRuntimeState::Unspecified, |state| {
            state.desired_state
        })
}

fn snapshot_allows_connector_execution(
    snapshot: &HostAdminStateSnapshot,
    connector_id: &ConnectorId,
) -> bool {
    desired_state_allows_execution(snapshot_desired_state(snapshot, connector_id))
        && snapshot.connectors.get(connector_id).is_none_or(|state| {
            state.telegram_polling_restart.is_none() && state.native_checkpoint.is_none()
        })
}

/// Durable host-side admin-state store.
pub struct HostAdminStateStore {
    state: RwLock<HostAdminStateSnapshot>,
    state_path: Option<PathBuf>,
    // A failed write may already have replaced the on-disk snapshot. Continuing
    // from the older RAM image could reuse an admitted generation or erase it.
    persistence_failed: Arc<AtomicBool>,
    capability_revocation_generation: Arc<AtomicU64>,
    // Weak entries retain epochs only while an admission actually uses them.
    // Invalid remote connector IDs cannot grow this process-local map forever.
    connector_execution_generations:
        std::sync::Mutex<HashMap<ConnectorId, std::sync::Weak<AtomicU64>>>,
}

impl Default for HostAdminStateStore {
    fn default() -> Self {
        Self::new()
    }
}

impl HostAdminStateStore {
    /// Create an in-memory store without filesystem persistence.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: RwLock::new(HostAdminStateSnapshot::default()),
            state_path: None,
            persistence_failed: Arc::new(AtomicBool::new(false)),
            capability_revocation_generation: Arc::new(AtomicU64::new(0)),
            connector_execution_generations: std::sync::Mutex::new(HashMap::new()),
        }
    }

    /// Create a store using the default admin-state path from the environment.
    ///
    /// The current implementation reuses the existing host lifecycle state file
    /// path so the extracted library store can consume previously persisted host
    /// snapshots.
    ///
    /// # Errors
    ///
    /// Returns an error if the configured path is invalid or the persisted
    /// snapshot cannot be loaded.
    pub fn from_env() -> HostResult<Self> {
        let state_path = Self::persistence_path_from_env()?;
        Self::with_state_path_opt(state_path)
    }

    /// Resolve persistence configuration without loading or recovering state.
    ///
    /// Hosts can acquire their durable audit writer before recovery mutates an
    /// interrupted admission. Pass the returned path to `with_state_path_opt`
    /// so initialization uses exactly the configuration whose ownership was
    /// acquired. An explicitly empty environment value selects memory storage.
    ///
    /// # Errors
    ///
    /// Returns an error when the configured path is not valid Unicode.
    pub fn persistence_path_from_env() -> HostResult<Option<PathBuf>> {
        resolve_admin_state_path()
    }

    /// Create a store persisted at a specific path.
    ///
    /// # Errors
    ///
    /// Returns an error if the persisted snapshot cannot be loaded.
    pub fn with_state_path(state_path: PathBuf) -> HostResult<Self> {
        Self::with_state_path_opt(Some(state_path))
    }

    /// Create a store with an explicit optional persistence path.
    ///
    /// # Errors
    ///
    /// Returns an error if the persisted snapshot cannot be loaded.
    pub fn with_state_path_opt(state_path: Option<PathBuf>) -> HostResult<Self> {
        let mut state = match state_path.as_deref() {
            Some(path) => load_admin_state_snapshot(path)?,
            None => HostAdminStateSnapshot::default(),
        };
        state.capability_usage.validate()?;
        state.zone_budget_usage.validate_persisted()?;
        telegram_restart::validate_persisted_restarts(&state)?;
        native_checkpoint::validate_persisted_checkpoints(&state)?;
        // No executor job survives constructing a fresh store. Never silently
        // replay an admission that has no committed terminal observation.
        let recovered_invocations = state.recover_invocations_after_restart(Utc::now())?;
        let redacted_revisions = state.redact_legacy_config_revisions();
        if recovered_invocations || redacted_revisions {
            persist_admin_state_snapshot(state_path.as_deref(), &state)
                .map_err(|error| HostError::Unavailable(error.to_string()))?;
        }
        Ok(Self {
            state: RwLock::new(state),
            state_path,
            persistence_failed: Arc::new(AtomicBool::new(false)),
            capability_revocation_generation: Arc::new(AtomicU64::new(0)),
            connector_execution_generations: std::sync::Mutex::new(HashMap::new()),
        })
    }

    /// Capture before persisted capability verification, not after it.
    #[must_use]
    pub fn capability_revocation_fence(&self) -> CapabilityRevocationFence {
        CapabilityRevocationFence {
            generation: Arc::clone(&self.capability_revocation_generation),
            admitted_generation: self
                .capability_revocation_generation
                .load(Ordering::Acquire),
        }
    }

    /// Capture fresh persisted lifecycle authority before admitting connector work.
    ///
    /// Explicit disabled and uninstalled states refuse local and forwarded
    /// execution. Other admission checks remain independently required. Retain
    /// this fence through all queue, persistence, refresh and transport waits;
    /// recapturing it after a wait would allow an old request to survive a
    /// disable/enable cycle.
    ///
    /// # Errors
    /// Returns a preflight failure for disabled/uninstalled connectors, or an
    /// unavailable error when durable authority cannot be established.
    pub async fn connector_execution_fence(
        &self,
        connector_id: &ConnectorId,
    ) -> HostResult<ConnectorExecutionFence> {
        let state = self.state.read().await;
        if self.persistence_failed.load(Ordering::Acquire) {
            return Err(HostError::Unavailable(
                "connector lifecycle authority is unavailable after an admin-state persistence failure"
                    .to_string(),
            ));
        }
        if !snapshot_allows_connector_execution(&state, connector_id) {
            return Err(HostError::PreflightFailed(format!(
                "connector `{connector_id}` is disabled, uninstalled, or awaiting a durable polling restart"
            )));
        }
        let mut generations = self.connector_execution_generations.lock().map_err(|_| {
            HostError::Unavailable("connector lifecycle authority lock is unavailable".to_string())
        })?;
        generations.retain(|_, generation| generation.strong_count() != 0);
        let generation = generations
            .get(connector_id)
            .and_then(std::sync::Weak::upgrade)
            .unwrap_or_else(|| {
                let generation = Arc::new(AtomicU64::new(1));
                generations.insert(connector_id.clone(), Arc::downgrade(&generation));
                generation
            });
        let fence = ConnectorExecutionFence {
            admitted_generation: generation.load(Ordering::Acquire),
            generation,
            persistence_failed: Arc::clone(&self.persistence_failed),
        };
        fence.require_current()?;
        Ok(fence)
    }

    fn fence_connector_transitions(
        &self,
        previous: &HostAdminStateSnapshot,
        next: &HostAdminStateSnapshot,
    ) -> Result<Vec<(Arc<AtomicU64>, u64)>, LifecycleError> {
        let generations = self.connector_execution_generations.lock().map_err(|_| {
            invocation_state_error("connector lifecycle authority lock is unavailable")
        })?;
        let mut publications = Vec::new();
        for (connector_id, weak) in generations.iter() {
            let desired = snapshot_desired_state(next, connector_id);
            let allows_execution = snapshot_allows_connector_execution(next, connector_id);
            if desired == snapshot_desired_state(previous, connector_id)
                && allows_execution == snapshot_allows_connector_execution(previous, connector_id)
            {
                continue;
            }
            let Some(generation) = weak.upgrade() else {
                continue;
            };
            let current = generation.load(Ordering::Acquire);
            let Some(retired) = (current & !1)
                .checked_add(2)
                .filter(|value| *value < u64::MAX - 1)
            else {
                generation.store(u64::MAX, Ordering::Release);
                return Err(invocation_state_error(
                    "connector lifecycle execution generation exhausted",
                ));
            };
            // Retire old admissions before any persistence begins. Publication
            // of newly enabled authority waits for durable commit below.
            generation.store(retired, Ordering::Release);
            let published = if allows_execution {
                retired | 1
            } else {
                retired
            };
            publications.push((generation, published));
        }
        Ok(publications)
    }

    async fn apply_mutation<T, F>(&self, mutate: F) -> Result<T, LifecycleError>
    where
        F: FnOnce(&mut HostAdminStateSnapshot) -> Result<T, LifecycleError>,
    {
        self.apply_mutation_with_revocation_fence(mutate, false)
            .await
    }

    async fn apply_mutation_with_revocation_fence<T, F>(
        &self,
        mutate: F,
        revokes_authority: bool,
    ) -> Result<T, LifecycleError>
    where
        F: FnOnce(&mut HostAdminStateSnapshot) -> Result<T, LifecycleError>,
    {
        // The write guard serializes read-modify-persist-commit. It is taken
        // by the only `.await` in this function and never held across another
        // one: asupersync guards are `!Send`, and the `async_trait` lifecycle
        // futures that call this must stay `Send`.
        let mut state = self.state.write().await;
        if self.persistence_failed.load(Ordering::Acquire) {
            if revokes_authority {
                self.capability_revocation_generation
                    .store(u64::MAX, Ordering::Release);
            }
            return Err(invocation_state_error(
                "admin-state writes are fenced after a persistence failure; reopen the store before admitting more work",
            ));
        }
        let mut snapshot = state.clone();
        let result = mutate(&mut snapshot)?;
        telegram_restart::revoke_changed_restart_intent(&state, &mut snapshot);
        native_checkpoint::revoke_changed_checkpoint_intent(&state, &mut snapshot);

        if revokes_authority
            && self
                .capability_revocation_generation
                .fetch_update(Ordering::AcqRel, Ordering::Acquire, |generation| {
                    generation.checked_add(1).filter(|next| *next != u64::MAX)
                })
                .is_err()
        {
            self.capability_revocation_generation
                .store(u64::MAX, Ordering::Release);
            return Err(invocation_state_error(
                "capability revocation generation exhausted",
            ));
        }

        let execution_publications = self.fence_connector_transitions(&state, &snapshot)?;

        // There is no await after mutation begins: caller cancellation cannot
        // interrupt file sync, replacement, directory sync or RAM publication.
        if let Err(error) = persist_admin_state_snapshot(self.state_path.as_deref(), &snapshot) {
            self.persistence_failed.store(true, Ordering::Release);
            if revokes_authority {
                self.capability_revocation_generation
                    .store(u64::MAX, Ordering::Release);
            }
            return Err(error);
        }

        *state = snapshot;
        for (generation, published) in execution_publications {
            generation.store(published, Ordering::Release);
        }
        Ok(result)
    }

    /// Return the persisted connector admin state, if present.
    pub async fn connector_state(&self, connector_id: &ConnectorId) -> Option<ConnectorAdminState> {
        self.state
            .read()
            .await
            .connectors
            .get(connector_id)
            .cloned()
    }

    fn require_runtime_rollback_store(&self) -> Result<(), LifecycleError> {
        if self.state_path.is_none() {
            return Err(invocation_state_error(
                "runtime rollback requires persistent admin state so execution denial survives a host restart",
            ));
        }
        if self.persistence_failed.load(Ordering::Acquire) {
            return Err(invocation_state_error(
                "runtime rollback is fenced after an admin-state persistence failure",
            ));
        }
        Ok(())
    }

    /// Capture the current rollout revision before verifying a rollback target.
    /// This does not mutate lifecycle state, pins, or runtime ownership.
    ///
    /// # Errors
    ///
    /// Refuses missing or failed persistence, an ineligible rollout, a target
    /// other than its recorded previous version, or an exhausted journal.
    pub async fn validate_runtime_rollback(
        &self,
        connector_id: &ConnectorId,
        to_version: &Version,
    ) -> Result<ConnectorRollbackPreparation, LifecycleError> {
        let snapshot = self.state.read().await;
        self.require_runtime_rollback_store()?;
        let state =
            snapshot
                .connectors
                .get(connector_id)
                .ok_or_else(|| LifecycleError::NotFound {
                    connector_id: connector_id.clone(),
                })?;
        let record = state
            .lifecycle
            .as_ref()
            .ok_or_else(|| LifecycleError::NotFound {
                connector_id: connector_id.clone(),
            })?;
        if !record.state.can_rollback() {
            return Err(LifecycleError::InvalidTransition {
                from: record.state,
                to: LifecycleState::RolledBack,
            });
        }
        if record.connector_id != *connector_id
            || record.previous_version.as_ref() != Some(to_version)
            || record.version == *to_version
        {
            return Err(LifecycleError::NoRollbackTarget);
        }
        if snapshot.next_journal_sequence >= u64::MAX - 1 {
            return Err(invocation_state_error(
                "runtime rollback requires two available admin journal sequences",
            ));
        }
        Ok(ConnectorRollbackPreparation {
            connector_id: connector_id.clone(),
            from_version: record.version.clone(),
            to_version: to_version.clone(),
            lifecycle_state: record.state,
            original_desired_state: state.desired_state,
            expected_journal_sequence: state.last_journal_sequence,
            store_identity: Arc::clone(&self.persistence_failed),
        })
    }

    /// Check the original authority after target admission ran outside inventory
    /// ownership, before constructing a guest or starting a native process.
    ///
    /// # Errors
    /// Returns an error if the store or connector revision no longer matches.
    pub async fn revalidate_runtime_rollback(
        &self,
        preparation: &ConnectorRollbackPreparation,
    ) -> Result<(), LifecycleError> {
        let snapshot = self.state.read().await;
        self.require_runtime_rollback_store()?;
        if !Arc::ptr_eq(&preparation.store_identity, &self.persistence_failed) {
            return Err(invocation_state_error(
                "runtime rollback preparation belongs to a different admin store",
            ));
        }
        preparation.require_snapshot(
            &snapshot,
            preparation.expected_journal_sequence,
            preparation.original_desired_state,
        )?;
        Ok(())
    }

    /// Durably deny execution before the host retires the selected runtime.
    ///
    /// The caller holds its inventory transaction and has already verified and
    /// prepared the target. Failure after this point must leave the connector
    /// denied until explicit recovery or successful guarded finalization.
    ///
    /// # Errors
    ///
    /// Refuses a token from another store, intervening connector mutations, or
    /// persistence failure. It never changes the deployment version or pin.
    pub async fn begin_runtime_rollback(
        &self,
        preparation: &ConnectorRollbackPreparation,
        reason: Option<String>,
    ) -> Result<ConnectorRollbackGuard, LifecycleError> {
        self.require_runtime_rollback_store()?;
        if !Arc::ptr_eq(&preparation.store_identity, &self.persistence_failed) {
            return Err(invocation_state_error(
                "runtime rollback preparation belongs to a different admin store",
            ));
        }
        self.apply_mutation(|snapshot| {
            preparation.require_snapshot(
                snapshot,
                preparation.expected_journal_sequence,
                preparation.original_desired_state,
            )?;
            if snapshot.next_journal_sequence >= u64::MAX - 1 {
                return Err(invocation_state_error(
                    "runtime rollback requires two available admin journal sequences",
                ));
            }
            let sequence = snapshot.append_journal(
                &preparation.connector_id,
                AdminStateMutation::RuntimeRollbackStarted {
                    from_version: preparation.from_version.clone(),
                    to_version: preparation.to_version.clone(),
                },
                Some("verified-runtime-rollback".to_owned()),
            );
            let state = snapshot.connector_state_mut(&preparation.connector_id);
            state.desired_state = DesiredRuntimeState::Disabled;
            state.last_journal_sequence = sequence;
            Ok(ConnectorRollbackGuard {
                preparation: preparation.clone(),
                expected_journal_sequence: sequence,
                reason,
            })
        })
        .await
    }

    /// Finalize metadata only after the host published the exact verified target.
    ///
    /// The caller retains the inventory transaction through runtime retirement,
    /// managed-file persistence, target publication and this call. The complete
    /// metadata change is one durable mutation: version, pin, rollout result and
    /// execution authority cannot be acknowledged separately. Existing disabled
    /// or uninstalled intent remains denied, with a dormant restored deployment.
    ///
    /// # Errors
    ///
    /// Refuses a foreign or replayed guard, any intervening connector metadata
    /// mutation, exhausted journal sequences, or failed persistence. A refusal
    /// cannot reauthorize execution or claim that the target version is active.
    pub async fn finalize_runtime_rollback(
        &self,
        guard: &ConnectorRollbackGuard,
    ) -> Result<LifecycleRecord, LifecycleError> {
        self.require_runtime_rollback_store()?;
        if !Arc::ptr_eq(&guard.preparation.store_identity, &self.persistence_failed) {
            return Err(invocation_state_error(
                "runtime rollback guard belongs to a different admin store",
            ));
        }
        self.apply_mutation(|snapshot| {
            let preparation = &guard.preparation;
            let mut record = preparation
                .require_snapshot(
                    snapshot,
                    guard.expected_journal_sequence,
                    DesiredRuntimeState::Disabled,
                )?
                .clone();
            record.transition(
                LifecycleState::RolledBack,
                TransitionReason::ManualRollback {
                    reason: guard.reason.clone(),
                },
            )?;
            record.version = preparation.to_version.clone();
            record.previous_version = None;
            record.health = Default::default();
            record.deployed_at = Utc::now();
            let (desired_state, observed_state) = if preparation.should_activate() {
                (DesiredRuntimeState::Enabled, ObservedRuntimeState::Degraded)
            } else {
                (
                    preparation.original_desired_state,
                    ObservedRuntimeState::Stopped,
                )
            };
            let sequence = snapshot.append_journal(
                &preparation.connector_id,
                AdminStateMutation::RuntimeRollbackCompleted {
                    from_version: preparation.from_version.clone(),
                    to_version: preparation.to_version.clone(),
                    desired_state,
                },
                Some("verified-runtime-rollback".to_owned()),
            );
            let state = snapshot.connector_state_mut(&preparation.connector_id);
            state.lifecycle = Some(record.clone());
            state.pinned_version = Some(preparation.to_version.clone());
            state.desired_state = desired_state;
            state.observed_state = observed_state;
            // Neither the failed deployment's provenance nor its settings
            // revision attests to this operator-supplied target. Managed
            // inventory is the current config source until a new checkpoint.
            state.artifact = None;
            state.active_config_revision_id = None;
            state.last_journal_sequence = sequence;
            Ok(record)
        })
        .await
    }

    /// Return the full admin-state journal or only the entries for one connector.
    pub async fn journal(&self, connector_id: Option<&ConnectorId>) -> Vec<AdminStateJournalEntry> {
        self.state
            .read()
            .await
            .journal
            .iter()
            .filter(|entry| connector_id.is_none_or(|id| &entry.connector_id == id))
            .cloned()
            .collect()
    }

    /// Export the current admin-state snapshot as JSON safe for CLI rendering,
    /// logs, fixtures, and diagnostics.
    ///
    /// Inline secret values are redacted before persistence, while
    /// credential-reference metadata remains available for safe inspection.
    ///
    /// # Errors
    ///
    /// Returns an error if the snapshot cannot be serialized.
    pub async fn export_snapshot_json(&self) -> Result<Value, LifecycleError> {
        let mut snapshot = self.state.read().await.clone();
        // Rollback artifact locations and settings fingerprints stay private
        // to durable custody and must not enter admin diagnostics or logs.
        snapshot.retained_deployments = RetainedDeployments::default();
        let mut exported = serde_json::to_value(snapshot).map_err(|err| {
            LifecycleError::Persistence {
                reason: format!("could not serialize admin state export: {err}"),
            }
        })?;
        // Generic checkpoint state is opaque connector-owned data. Keep the
        // custody identity visible, but never echo its payload into diagnostics.
        if let Some(connectors) = exported
            .get_mut("connectors")
            .and_then(Value::as_object_mut)
        {
            for connector in connectors.values_mut() {
                if let Some(payload) = connector.pointer_mut("/native_checkpoint/checkpoint/state")
                {
                    *payload = Value::String(REDACTED_CONFIG_VALUE.to_owned());
                }
            }
        }
        Ok(exported)
    }

    /// Persist a desired runtime target for one connector.
    ///
    /// # Errors
    ///
    /// Returns an error if the snapshot cannot be persisted.
    pub async fn set_desired_state(
        &self,
        connector_id: &ConnectorId,
        desired_state: DesiredRuntimeState,
        initiated_by: Option<String>,
    ) -> Result<(), LifecycleError> {
        self.apply_mutation(|snapshot| {
            if desired_state_allows_execution(desired_state)
                && snapshot.connectors.get(connector_id).is_some_and(|state| {
                    state.telegram_polling_restart.is_some() || state.native_checkpoint.is_some()
                })
            {
                return Err(invocation_state_error(
                    "restore the pending connector checkpoint before enabling execution",
                ));
            }
            let sequence = snapshot.append_journal(
                connector_id,
                AdminStateMutation::DesiredStateSet { desired_state },
                initiated_by,
            );
            let state = snapshot.connector_state_mut(connector_id);
            state.desired_state = desired_state;
            state.last_journal_sequence = sequence;
            Ok(())
        })
        .await
    }

    /// Persist an observed runtime state for one connector.
    ///
    /// # Errors
    ///
    /// Returns an error if the snapshot cannot be persisted.
    pub async fn set_observed_state(
        &self,
        connector_id: &ConnectorId,
        observed_state: ObservedRuntimeState,
        initiated_by: Option<String>,
    ) -> Result<(), LifecycleError> {
        self.apply_mutation(|snapshot| {
            let observed_state = snapshot
                .connectors
                .get(connector_id)
                .map_or(observed_state, |state| {
                    state.constrain_runtime_observation(observed_state)
                });
            let sequence = snapshot.append_journal(
                connector_id,
                AdminStateMutation::ObservedStateSet { observed_state },
                initiated_by,
            );
            let state = snapshot.connector_state_mut(connector_id);
            state.observed_state = observed_state;
            state.last_journal_sequence = sequence;
            Ok(())
        })
        .await
    }

    /// Append and activate a config revision for one connector.
    ///
    /// # Errors
    ///
    /// Returns an error if the config payload cannot be serialized or the
    /// snapshot cannot be persisted.
    pub async fn append_config_revision(
        &self,
        connector_id: &ConnectorId,
        payload: Value,
        created_by: Option<String>,
        change_reason: Option<String>,
    ) -> Result<ConfigRevisionRecord, LifecycleError> {
        self.apply_mutation(|snapshot| {
            snapshot.append_config_revision(connector_id, payload, created_by, change_reason)
        })
        .await
    }

    /// Record the admitted configuration seen on startup or file reload. New
    /// baselines and interrupted publications share one durable snapshot write.
    /// A pending checkpoint owns its journal sequence until custody is resolved.
    ///
    /// # Errors
    /// Returns an error if a digest or the resulting journal cannot be persisted.
    pub async fn reconcile_managed_config_revisions(
        &self,
        configs: HashMap<ConnectorId, Value>,
    ) -> Result<usize, LifecycleError> {
        let mut observations = configs
            .into_iter()
            .map(|(id, payload)| Ok((id, config_payload_digest(&payload)?, payload)))
            .collect::<Result<Vec<_>, LifecycleError>>()?;
        // Global revision numbers must not depend on registry hash iteration.
        observations.sort_unstable_by(|(left, ..), (right, ..)| left.as_str().cmp(right.as_str()));
        {
            let current = self.state.read().await;
            if observations.iter().all(|(id, digest, _)| {
                !current.needs_managed_config_revision(id, digest)
            }) {
                return Ok(0);
            }
        }
        self.apply_mutation(move |snapshot| {
            let mut changed = 0;
            for (id, digest, payload) in observations {
                if snapshot.needs_managed_config_revision(&id, &digest) {
                    snapshot.append_config_revision(
                        &id,
                        payload,
                        Some("managed-inventory".to_owned()),
                        Some("Observed admitted host configuration".to_owned()),
                    )?;
                    changed += 1;
                }
            }
            Ok(changed)
        })
        .await
    }

    /// Return a point-in-time config snapshot for one connector.
    ///
    /// Returns `None` when the connector has no persisted admin state.
    pub async fn get_config_snapshot(
        &self,
        connector_id: &ConnectorId,
    ) -> Option<ConnectorConfigSnapshot> {
        let guard = self.state.read().await;
        let state = guard.connectors.get(connector_id)?;
        let active_revision = state.active_config_revision();
        let (current, source) = active_revision.map_or_else(
            || {
                (
                    SanitizedConnectorConfig {
                        payload: Value::Null,
                        payload_digest: String::new(),
                        redacted_fields: Vec::new(),
                        credential_references: Vec::new(),
                        contains_inline_secrets: false,
                    },
                    ConnectorConfigSnapshotSource::ManagedInventory,
                )
            },
            |revision| {
                (
                    SanitizedConnectorConfig {
                        payload: revision.payload.clone(),
                        payload_digest: revision.payload_digest.clone(),
                        redacted_fields: revision.redacted_fields.clone(),
                        credential_references: revision.credential_references.clone(),
                        contains_inline_secrets: revision.contains_inline_secrets,
                    },
                    ConnectorConfigSnapshotSource::ActiveRevision,
                )
            },
        );
        Some(ConnectorConfigSnapshot {
            connector_id: connector_id.clone(),
            current,
            source,
            active_revision_id: state.active_config_revision_id,
            active_revision: active_revision.cloned(),
            revision_count: state.config_revisions.len(),
            last_journal_sequence: state.last_journal_sequence,
        })
    }

    /// Return the config revision history for one connector.
    ///
    /// Returns `None` when the connector has no persisted admin state.
    pub async fn config_revisions(
        &self,
        connector_id: &ConnectorId,
    ) -> Option<ConnectorConfigRevisionsResponse> {
        let guard = self.state.read().await;
        let state = guard.connectors.get(connector_id)?;
        Some(ConnectorConfigRevisionsResponse {
            connector_id: connector_id.clone(),
            active_revision_id: state.active_config_revision_id,
            revision_count: state.config_revisions.len(),
            last_journal_sequence: state.last_journal_sequence,
            revisions: state.config_revisions.clone(),
        })
    }

    /// Validate a candidate config against the current state.
    ///
    /// Returns a diff and validation preview without mutating state.
    /// If `expected_active_revision_id` is provided and does not match,
    /// the response indicates a stale-revision conflict.
    ///
    /// # Errors
    /// Returns `LifecycleError` if the config is invalid or the connector cannot be validated.
    pub async fn validate_config(
        &self,
        connector_id: &ConnectorId,
        request: &ConnectorConfigValidateRequest,
    ) -> Result<ConnectorConfigValidateResponse, LifecycleError> {
        let guard = self.state.read().await;
        let state = guard
            .connectors
            .get(connector_id)
            .ok_or_else(|| LifecycleError::NotFound {
                connector_id: connector_id.clone(),
            })?;

        let current_sanitized = current_sanitized_config(state);

        // Optimistic concurrency check.
        if let Some(expected) = request.expected_active_revision_id
            && state.active_config_revision_id != Some(expected)
        {
            return Ok(ConnectorConfigValidateResponse {
                connector_id: connector_id.clone(),
                valid: false,
                current_active_revision_id: state.active_config_revision_id,
                current: current_sanitized,
                candidate: SanitizedConnectorConfig::from_payload(request.payload.clone())?,
                diff: Vec::new(),
                preview: None,
                error: Some(format!(
                    "stale revision: expected {expected}, found {:?}",
                    state.active_config_revision_id
                )),
            });
        }

        let candidate = SanitizedConnectorConfig::from_payload(request.payload.clone())?;
        let diff = current_sanitized.diff_candidate(&request.payload, &candidate.payload_digest)?;

        Ok(ConnectorConfigValidateResponse {
            connector_id: connector_id.clone(),
            valid: true,
            current_active_revision_id: state.active_config_revision_id,
            current: current_sanitized,
            candidate,
            diff,
            preview: None,
            error: None,
        })
    }

    /// Apply a candidate config as a new revision with optimistic concurrency.
    ///
    /// # Errors
    ///
    /// Returns `LifecycleError::NotFound` if the connector is unknown.
    /// Returns `LifecycleError::Persistence` if `expected_active_revision_id`
    /// does not match (stale-revision conflict).
    pub async fn apply_config(
        &self,
        connector_id: &ConnectorId,
        request: &ConnectorConfigApplyRequest,
    ) -> Result<ConnectorConfigApplyResponse, LifecycleError> {
        let cid = connector_id.clone();
        self.apply_mutation(|snapshot| {
            let state = snapshot
                .connectors
                .get(&cid)
                .ok_or_else(|| LifecycleError::NotFound {
                    connector_id: cid.clone(),
                })?;

            // Optimistic concurrency guard.
            if let Some(expected) = request.expected_active_revision_id
                && state.active_config_revision_id != Some(expected)
            {
                return Err(LifecycleError::Persistence {
                    reason: format!(
                        "stale revision: expected {expected}, found {:?}",
                        state.active_config_revision_id,
                    ),
                });
            }

            let previous_active_revision_id = state.active_config_revision_id;
            let previous = current_sanitized_config(state);
            let revision = snapshot.append_config_revision(
                &cid,
                request.payload.clone(),
                request.created_by.clone(),
                request.change_reason.clone(),
            )?;
            let current = SanitizedConnectorConfig::from(&revision);
            let changed = previous.payload_digest != current.payload_digest;
            let diff = previous.diff_candidate(&request.payload, &current.payload_digest)?;

            Ok(ConnectorConfigApplyResponse {
                connector_id: cid.clone(),
                changed,
                previous_active_revision_id,
                current_active_revision_id: Some(revision.revision_id),
                previous: Some(previous),
                current,
                diff,
                revision: Some(revision),
                apply: None,
                admin_state: None,
            })
        })
        .await
    }

    /// Rollback config to a previous revision with optimistic concurrency.
    ///
    /// # Errors
    ///
    /// Returns `LifecycleError::NotFound` if the connector or target revision
    /// is unknown.  Returns `LifecycleError::Persistence` if
    /// `expected_active_revision_id` does not match.
    pub async fn rollback_config(
        &self,
        connector_id: &ConnectorId,
        request: &ConnectorConfigRollbackRequest,
    ) -> Result<ConnectorConfigApplyResponse, LifecycleError> {
        let cid = connector_id.clone();
        self.apply_mutation(|snapshot| {
            let state = snapshot
                .connectors
                .get(&cid)
                .ok_or_else(|| LifecycleError::NotFound {
                    connector_id: cid.clone(),
                })?;

            // Optimistic concurrency guard.
            if let Some(expected) = request.expected_active_revision_id
                && state.active_config_revision_id != Some(expected)
            {
                return Err(LifecycleError::Persistence {
                    reason: format!(
                        "stale revision: expected {expected}, found {:?}",
                        state.active_config_revision_id,
                    ),
                });
            }

            // Find the target revision to roll back to.
            let target = state
                .config_revision(request.revision_id)
                .ok_or_else(|| LifecycleError::NotFound {
                    connector_id: cid.clone(),
                })?
                .clone();

            let previous_active_revision_id = state.active_config_revision_id;
            let previous = current_sanitized_config(state);
            let raw = target.replay_payload()?;
            let diff = previous.diff_candidate(raw, &target.payload_digest)?;
            let changed = previous.payload_digest != target.payload_digest;
            let revision = snapshot.append_config_revision(
                &cid,
                raw.clone(),
                request.created_by.clone(),
                request.change_reason.clone(),
            )?;
            let current = SanitizedConnectorConfig::from(&revision);

            Ok(ConnectorConfigApplyResponse {
                connector_id: cid.clone(),
                changed,
                previous_active_revision_id,
                current_active_revision_id: Some(revision.revision_id),
                previous: Some(previous),
                current,
                diff,
                revision: Some(revision),
                apply: None,
                admin_state: None,
            })
        })
        .await
    }

    /// Pin a specific connector version.
    ///
    /// # Errors
    ///
    /// Returns an error if the snapshot cannot be persisted.
    pub async fn pin(
        &self,
        connector_id: &ConnectorId,
        version: Version,
    ) -> Result<(), LifecycleError> {
        self.apply_mutation(|snapshot| {
            let sequence = snapshot.append_journal(
                connector_id,
                AdminStateMutation::PinSet {
                    version: version.clone(),
                },
                None,
            );
            let state = snapshot.connector_state_mut(connector_id);
            state.pinned_version = Some(version);
            state.last_journal_sequence = sequence;
            Ok(())
        })
        .await
    }

    /// Remove a connector version pin, returning the previous pin if present.
    ///
    /// # Errors
    ///
    /// Returns an error if the snapshot cannot be persisted.
    pub async fn unpin(
        &self,
        connector_id: &ConnectorId,
    ) -> Result<Option<Version>, LifecycleError> {
        self.apply_mutation(|snapshot| {
            let removed = snapshot
                .connectors
                .get(connector_id)
                .and_then(|state| state.pinned_version.clone());
            let sequence =
                snapshot.append_journal(connector_id, AdminStateMutation::PinCleared, None);
            let state = snapshot.connector_state_mut(connector_id);
            state.pinned_version = None;
            state.last_journal_sequence = sequence;
            Ok(removed)
        })
        .await
    }

    /// Return the current pinned version, if any.
    pub async fn pinned_version(&self, connector_id: &ConnectorId) -> Option<Version> {
        self.state
            .read()
            .await
            .connectors
            .get(connector_id)
            .and_then(|state| state.pinned_version.clone())
    }

    /// Return a host-facing desired-versus-observed status view for one
    /// connector.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleError::NotFound`] when the connector has no persisted
    /// admin state.
    pub async fn connector_status(
        &self,
        connector_id: &ConnectorId,
    ) -> Result<ConnectorAdminStatus, LifecycleError> {
        self.connector_status_at(connector_id, Utc::now()).await
    }

    async fn connector_status_at(
        &self,
        connector_id: &ConnectorId,
        now: DateTime<Utc>,
    ) -> Result<ConnectorAdminStatus, LifecycleError> {
        let state = self.state.read().await;
        let connector_state =
            state
                .connectors
                .get(connector_id)
                .ok_or_else(|| LifecycleError::NotFound {
                    connector_id: connector_id.clone(),
                })?;
        Ok(connector_admin_status_from_state(
            connector_id,
            connector_state,
            now,
        ))
    }

    /// Return the current artifact/admin provenance metadata for one connector.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleError::NotFound`] when the connector has no persisted
    /// admin state.
    pub async fn connector_artifact_metadata(
        &self,
        connector_id: &ConnectorId,
    ) -> Result<ConnectorArtifactMetadataResponse, LifecycleError> {
        self.connector_artifact_metadata_at(connector_id, Utc::now())
            .await
    }

    async fn connector_artifact_metadata_at(
        &self,
        connector_id: &ConnectorId,
        now: DateTime<Utc>,
    ) -> Result<ConnectorArtifactMetadataResponse, LifecycleError> {
        let state = self.state.read().await;
        let connector_state =
            state
                .connectors
                .get(connector_id)
                .ok_or_else(|| LifecycleError::NotFound {
                    connector_id: connector_id.clone(),
                })?;
        Ok(ConnectorArtifactMetadataResponse {
            connector_id: connector_id.clone(),
            artifact: connector_state.artifact.clone(),
            evaluated_at: now,
        })
    }

    /// Validate and optionally persist connector artifact/admin provenance
    /// metadata through the host control plane.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleError::NotFound`] when the connector has no persisted
    /// admin state. Validation denials are returned in the response payload so
    /// callers can inspect precise rejection reasons without parsing host
    /// transport errors.
    pub async fn register_connector_artifact(
        &self,
        connector_id: &ConnectorId,
        request: &ConnectorArtifactRegistrationRequest,
    ) -> Result<ConnectorArtifactRegistrationResponse, LifecycleError> {
        self.register_connector_artifact_at(connector_id, request, Utc::now())
            .await
    }

    async fn register_connector_artifact_at(
        &self,
        connector_id: &ConnectorId,
        request: &ConnectorArtifactRegistrationRequest,
        now: DateTime<Utc>,
    ) -> Result<ConnectorArtifactRegistrationResponse, LifecycleError> {
        let previous = {
            let state = self.state.read().await;
            let connector_state =
                state
                    .connectors
                    .get(connector_id)
                    .ok_or_else(|| LifecycleError::NotFound {
                        connector_id: connector_id.clone(),
                    })?;
            connector_state.artifact.clone()
        };

        if let Some(rejection) = validate_artifact_provenance(
            connector_id.as_str(),
            &request.provenance,
            request.require_signature,
            request.max_size_bytes,
        ) {
            return Ok(ConnectorArtifactRegistrationResponse {
                connector_id: connector_id.clone(),
                dry_run: request.dry_run,
                accepted: false,
                previous,
                current: None,
                rejection: Some(rejection),
                journal_sequence: None,
                evaluated_at: now,
            });
        }

        let current = ConnectorArtifactMetadata {
            provenance: request.provenance.clone(),
            placement: request.placement.clone(),
            recorded_at: now,
            recorded_by: request.initiated_by.clone(),
        };

        if request.dry_run {
            return Ok(ConnectorArtifactRegistrationResponse {
                connector_id: connector_id.clone(),
                dry_run: true,
                accepted: true,
                previous,
                current: Some(current),
                rejection: None,
                journal_sequence: None,
                evaluated_at: now,
            });
        }

        let current_for_snapshot = current.clone();
        let initiated_by = request.initiated_by.clone();
        let (previous, journal_sequence) = self
            .apply_mutation(|snapshot| {
                if !snapshot.connectors.contains_key(connector_id) {
                    return Err(LifecycleError::NotFound {
                        connector_id: connector_id.clone(),
                    });
                }

                let previous = snapshot
                    .connectors
                    .get(connector_id)
                    .and_then(|state| state.artifact.clone());
                let journal_sequence = snapshot.append_journal(
                    connector_id,
                    AdminStateMutation::ArtifactMetadataUpdated {
                        source_kind: current_for_snapshot.provenance.source_kind.clone(),
                        source_uri: current_for_snapshot.provenance.source_uri.clone(),
                        content_hash: current_for_snapshot.provenance.content_hash.clone(),
                        manifest_version: current_for_snapshot.provenance.manifest_version.clone(),
                        placement_present: current_for_snapshot.placement.is_some(),
                    },
                    initiated_by.clone(),
                );
                if let Some(state) = snapshot.connectors.get_mut(connector_id) {
                    state.artifact = Some(current_for_snapshot.clone());
                    state.last_journal_sequence = journal_sequence;
                }
                Ok((previous, journal_sequence))
            })
            .await?;

        Ok(ConnectorArtifactRegistrationResponse {
            connector_id: connector_id.clone(),
            dry_run: false,
            accepted: true,
            previous,
            current: Some(current),
            rejection: None,
            journal_sequence: Some(journal_sequence),
            evaluated_at: now,
        })
    }

    /// Execute a lifecycle transition and return the resulting state.
    ///
    /// The transition atomically updates desired state, journals the mutation,
    /// and optionally delegates to the [`LifecycleManager`] trait for promote
    /// operations. Dry-run mode returns the projected state without persisting.
    ///
    /// # Errors
    ///
    /// Returns an error if the connector is not tracked or if the transition
    /// is invalid for the current state.
    pub async fn execute_lifecycle_transition(
        &self,
        connector_id: &ConnectorId,
        request: &LifecycleTransitionRequest,
    ) -> Result<LifecycleTransitionResponse, LifecycleError> {
        let now = Utc::now();

        // Read current state first (for dry-run and validation).
        let (previous_desired, observed, current_lifecycle_status, current_seq) = {
            let state = self.state.read().await;
            let cs =
                state
                    .connectors
                    .get(connector_id)
                    .ok_or_else(|| LifecycleError::NotFound {
                        connector_id: connector_id.clone(),
                    })?;
            if request.dry_run && request.action == LifecycleAction::Promote {
                // Exercise the same transition as live promotion on a private
                // copy. A preview must reject missing or ineligible deployment
                // records without changing lifecycle history or durable state.
                let mut projected =
                    cs.lifecycle
                        .clone()
                        .ok_or_else(|| LifecycleError::NotFound {
                            connector_id: connector_id.clone(),
                        })?;
                let health_score = projected.health.success_rate.min(100);
                projected.transition(
                    LifecycleState::Production,
                    TransitionReason::AutoPromotion { health_score },
                )?;
            }
            let lifecycle_status = cs.lifecycle.as_ref().map(|record| LifecycleStatus {
                connector_id: connector_id.clone(),
                state: record.state,
                version: record.version.clone(),
                health: record.health.clone(),
                auto_promote_pending: false,
                auto_rollback_pending: false,
                canary_expires_in_secs: None,
                crash_loop_detected: false,
                rollback_target_version: record.previous_version.clone(),
            });
            (
                cs.desired_state,
                cs.observed_state,
                lifecycle_status,
                cs.last_journal_sequence,
            )
        };

        let target_desired = match request.action {
            LifecycleAction::Enable | LifecycleAction::Restart | LifecycleAction::Reload => {
                DesiredRuntimeState::Enabled
            }
            LifecycleAction::Disable => DesiredRuntimeState::Disabled,
            LifecycleAction::Uninstall => DesiredRuntimeState::Uninstalled,
            LifecycleAction::Promote => DesiredRuntimeState::Enabled,
        };

        if request.dry_run {
            return Ok(LifecycleTransitionResponse {
                connector_id: connector_id.to_string(),
                action: request.action,
                dry_run: true,
                previous_desired_state: previous_desired,
                current_desired_state: target_desired,
                observed_state: observed,
                lifecycle_status: current_lifecycle_status,
                journal_sequence: current_seq,
                transitioned_at: now,
            });
        }

        // For promote, delegate to the LifecycleManager trait implementation.
        let lifecycle_status = if request.action == LifecycleAction::Promote {
            match self.promote(connector_id).await {
                Ok(record) => {
                    let status = LifecycleStatus {
                        connector_id: connector_id.clone(),
                        state: record.state,
                        version: record.version.clone(),
                        health: record.health.clone(),
                        auto_promote_pending: false,
                        auto_rollback_pending: false,
                        canary_expires_in_secs: None,
                        crash_loop_detected: false,
                        rollback_target_version: record.previous_version,
                    };
                    Some(status)
                }
                Err(e) => return Err(e),
            }
        } else {
            current_lifecycle_status
        };

        // Apply desired state mutation.
        self.set_desired_state(
            connector_id,
            target_desired,
            request
                .initiated_by
                .clone()
                .or_else(|| Some("admin-api".to_string())),
        )
        .await?;

        let new_seq = {
            let state = self.state.read().await;
            state
                .connectors
                .get(connector_id)
                .map_or(0, |cs| cs.last_journal_sequence)
        };

        Ok(LifecycleTransitionResponse {
            connector_id: connector_id.to_string(),
            action: request.action,
            dry_run: false,
            previous_desired_state: previous_desired,
            current_desired_state: target_desired,
            observed_state: observed,
            lifecycle_status,
            journal_sequence: new_seq,
            transitioned_at: now,
        })
    }

    /// Query the admin state journal with optional filtering.
    pub async fn query_journal(&self, request: &JournalQueryRequest) -> JournalQueryResponse {
        let state = self.state.read().await;
        let all_entries = &state.journal;
        let total_entries = all_entries.len();
        let latest_sequence = all_entries.last().map_or(0, |e| e.sequence);

        let filtered: Vec<AdminStateJournalEntry> = all_entries
            .iter()
            .filter(|e| e.sequence > request.after_sequence)
            .filter(|e| {
                request
                    .connector_id
                    .as_ref()
                    .is_none_or(|filter_id| e.connector_id.as_str() == filter_id.as_str())
            })
            .take(request.limit.min(10_000))
            .cloned()
            .collect();

        JournalQueryResponse {
            entries: filtered,
            total_entries,
            latest_sequence,
        }
    }

    /// Append a log entry to the host log buffer.
    pub async fn append_log(
        &self,
        connector_id: Option<&str>,
        severity: LogSeverity,
        message: String,
        fields: BTreeMap<String, Value>,
    ) {
        self.apply_mutation(|snapshot| {
            let seq = snapshot.next_log_sequence;
            snapshot.next_log_sequence = snapshot.next_log_sequence.saturating_add(1);
            snapshot.logs.push(HostLogEntry {
                sequence: seq,
                connector_id: connector_id.map(String::from),
                severity,
                message,
                fields,
                timestamp: Utc::now(),
            });
            Ok(())
        })
        .await
        .ok();
    }

    /// Query host logs with optional filtering.
    pub async fn query_logs(&self, request: &LogQueryRequest) -> LogQueryResponse {
        let state = self.state.read().await;
        let severity_ord = |s: &LogSeverity| match s {
            LogSeverity::Debug => 0,
            LogSeverity::Info => 1,
            LogSeverity::Warn => 2,
            LogSeverity::Error => 3,
        };
        let min_ord = request.min_severity.as_ref().map_or(0, severity_ord);

        let entries: Vec<HostLogEntry> = state
            .logs
            .iter()
            .filter(|e| e.sequence > request.after_sequence)
            .filter(|e| {
                request
                    .connector_id
                    .as_ref()
                    .is_none_or(|cid| e.connector_id.as_deref() == Some(cid.as_str()))
            })
            .filter(|e| severity_ord(&e.severity) >= min_ord)
            .take(request.limit)
            .cloned()
            .collect();
        let latest_sequence = entries.last().map_or(0, |e| e.sequence);
        LogQueryResponse {
            entries,
            latest_sequence,
        }
    }

    /// Emit a host control-plane event.
    pub async fn emit_event(
        &self,
        kind: HostEventKind,
        connector_id: Option<&str>,
        summary: String,
        payload: Option<Value>,
    ) {
        self.apply_mutation(|snapshot| {
            let seq = snapshot.next_event_sequence;
            snapshot.next_event_sequence += 1;
            snapshot.events.push(HostEvent {
                event_id: format!("evt-{seq}"),
                kind,
                connector_id: connector_id.map(String::from),
                summary,
                payload,
                timestamp: Utc::now(),
                acknowledged: false,
            });
            Ok(())
        })
        .await
        .ok();
    }

    /// Query host events with optional filtering.
    pub async fn query_events(&self, request: &EventQueryRequest) -> EventQueryResponse {
        let state = self.state.read().await;
        let events: Vec<HostEvent> = state
            .events
            .iter()
            .filter(|e| {
                request
                    .connector_id
                    .as_ref()
                    .is_none_or(|cid| e.connector_id.as_deref() == Some(cid.as_str()))
            })
            .filter(|e| request.kind.is_none_or(|k| e.kind == k))
            .filter(|e| !request.unacknowledged_only || !e.acknowledged)
            .take(request.limit)
            .cloned()
            .collect();
        let unacknowledged_count = state.events.iter().filter(|e| !e.acknowledged).count();
        EventQueryResponse {
            events,
            unacknowledged_count,
        }
    }

    /// Query a bounded event page without repeatedly transferring old history.
    ///
    /// Cursor lookup precedes filtering so a cursor remains valid when its
    /// event is acknowledged or does not match this query. Every response is
    /// computed under one snapshot read lock. Missing cursors return no events;
    /// callers must explicitly choose a new starting point instead of losing
    /// evidence of a journal gap.
    pub async fn query_events_page(
        &self,
        request: &EventPageQueryRequest,
    ) -> EventPageQueryResponse {
        let state = self.state.read().await;
        let cursor_index = request.after_event_id.as_deref().and_then(|cursor| {
            // Emitted IDs are evt-N, starting at one. Validate the positional
            // hint before using it; restored or compacted journals can have
            // different positions and opaque IDs remain valid via exact lookup.
            cursor
                .strip_prefix("evt-")
                .and_then(|sequence| sequence.parse::<usize>().ok())
                .and_then(|sequence| sequence.checked_sub(1))
                .filter(|&index| {
                    state
                        .events
                        .get(index)
                        .is_some_and(|event| event.event_id == cursor)
                })
                .or_else(|| {
                    state
                        .events
                        .iter()
                        .rposition(|event| event.event_id == cursor)
                })
        });
        let cursor_found = request
            .after_event_id
            .as_ref()
            .map(|_| cursor_index.is_some());
        if cursor_found == Some(false) {
            return EventPageQueryResponse {
                events: Vec::new(),
                after_event_id: request.after_event_id.clone(),
                cursor_found,
                next_cursor: request.after_event_id.clone(),
                has_more: false,
            };
        }

        let start = cursor_index.map_or(0, |index| index + 1);
        let query = &request.query;
        let mut matching = state.events[start..].iter().filter(|event| {
            query
                .connector_id
                .as_ref()
                .is_none_or(|id| event.connector_id.as_deref() == Some(id.as_str()))
                && query.kind.is_none_or(|kind| event.kind == kind)
                && (!query.unacknowledged_only || !event.acknowledged)
        });
        let events: Vec<_> = matching
            .by_ref()
            .take(query.limit.clamp(1, 1_000))
            .cloned()
            .collect();
        let has_more = matching.next().is_some();
        let next_cursor = if has_more {
            events.last()
        } else {
            state.events.last()
        }
        .map(|event| event.event_id.clone())
        .or_else(|| request.after_event_id.clone());

        EventPageQueryResponse {
            events,
            after_event_id: request.after_event_id.clone(),
            cursor_found,
            next_cursor,
            has_more,
        }
    }

    /// Acknowledge events by ID after committing the updated snapshot.
    ///
    /// # Errors
    ///
    /// Returns an error if persistence fails or earlier uncertain persistence
    /// has fenced this store. No acknowledgement count is reported until the
    /// mutation has been committed.
    pub async fn acknowledge_events(
        &self,
        request: &EventAcknowledgeRequest,
    ) -> Result<EventAcknowledgeResponse, LifecycleError> {
        self.apply_mutation(|snapshot| {
            let mut acknowledged_count = 0;
            let mut not_found = Vec::new();
            for event_id in &request.event_ids {
                if let Some(event) = snapshot.events.iter_mut().find(|e| e.event_id == *event_id) {
                    if !event.acknowledged {
                        event.acknowledged = true;
                        acknowledged_count += 1;
                    }
                } else {
                    not_found.push(event_id.clone());
                }
            }
            Ok(EventAcknowledgeResponse {
                acknowledged_count,
                not_found,
            })
        })
        .await
    }

    // ── Capability issuance and token management ────────────────────────────

    /// Issue a new capability token.
    ///
    /// The host generates a `COSE_Sign1` token signed with the provided signing key,
    /// records the issuance in the journal, and tracks the token for revocation.
    ///
    /// # Errors
    ///
    /// Returns an error if token construction or persistence fails.
    #[allow(clippy::too_many_lines)]
    pub async fn issue_capability_token(
        &self,
        request: &CapabilityIssuanceRequest,
        signing_key: &fcp_crypto::ed25519::Ed25519SigningKey,
    ) -> Result<CapabilityIssuanceResponse, LifecycleError> {
        let now = Utc::now();
        let ttl = i64::try_from(request.ttl_secs).unwrap_or(3600);
        let expires = now + chrono::Duration::seconds(ttl);
        let not_before = request
            .not_before_delay_secs
            .map(validated_not_before_delay_secs)
            .transpose()?
            .map(|delay| now + chrono::Duration::seconds(delay));
        let grants = capability_grants_from_request(request)?;
        let constraints = capability_constraints_from_request(request);

        // Generate token ID from timestamp + hash of request fields.
        let token_id_bytes: [u8; 16] = {
            let mut buf = [0u8; 16];
            let ts = now.timestamp_nanos_opt().unwrap_or(0);
            buf[..8].copy_from_slice(&ts.to_le_bytes());
            let digest = hash(
                format!("{}:{}:{}", request.connector_id, request.principal_id, ts).as_bytes(),
            );
            buf[8..16].copy_from_slice(&digest.as_bytes()[..8]);
            buf
        };
        let token_id_hex = hex::encode(token_id_bytes);

        // Build CWT claims.
        let issuer_verifying_key = signing_key.verifying_key();
        let issuer_key_id = issuer_verifying_key.key_id().to_hex();
        let issuer_id = format!("host:{issuer_key_id}");
        let mut claims = fcp_crypto::cose::CwtClaims::new()
            .issuer(&issuer_id)
            .subject(&request.principal_id)
            .audience(&request.zone_id)
            .zone_id(&request.zone_id)
            .capability_id(&request.capability_id)
            .issued_at(now)
            .expiration(expires)
            .token_id(&token_id_bytes)
            .principal_id(&request.principal_id);

        if let Some(nbf) = not_before {
            claims = claims.not_before(nbf);
        }

        if let Some(instance_id) = request.instance_id.as_ref() {
            claims = claims.target_instance(instance_id.as_str());
        }

        if !request.operations.is_empty() {
            let ops_refs: Vec<&str> = request.operations.iter().map(String::as_str).collect();
            claims = claims.operations(&ops_refs);
        }

        if let Some(ref holder) = request.holder_node {
            claims = claims.holder_node(holder);
        }

        claims = claims.custom(
            fcp_crypto::cose::fcp2_claims::DELEGATION_DEPTH,
            ciborium::Value::Integer(request.max_delegation_depth.into()),
        );
        claims = claims.custom(
            fcp_crypto::cose::fcp2_claims::GRANTS,
            serialize_capability_grants(&grants)?,
        );
        claims = claims.custom(
            fcp_crypto::cose::fcp2_claims::CONSTRAINTS,
            serialize_capability_constraints(&constraints)?,
        );

        // Build redaction-safe inspection.
        let inspection = CapabilityTokenInspection {
            token_id: token_id_hex.clone(),
            issuer: issuer_id.clone(),
            subject: request.principal_id.clone(),
            audience: Some(request.zone_id.clone()),
            zone_id: request.zone_id.clone(),
            capability_id: Some(request.capability_id.clone()),
            operations: request.operations.clone(),
            holder_node: request.holder_node.clone(),
            delegation_depth: request.max_delegation_depth,
            issued_at: now,
            not_before,
            expires_at: expires,
            currently_valid: not_before.is_none_or(|nbf| now >= nbf) && now < expires,
            seconds_remaining: u64::try_from((expires - now).num_seconds().max(0)).unwrap_or(0),
            resource_allow: constraints.resource_allow.clone(),
            resource_deny: constraints.resource_deny.clone(),
            max_calls: constraints.max_calls,
            max_bytes: constraints.max_bytes,
            credential_allow: constraints.credential_allow.clone(),
        };

        // Sign the token (unless dry run).
        let token_cbor_b64 = if request.dry_run {
            None
        } else {
            let cose_token =
                fcp_crypto::cose::CoseToken::sign(signing_key, &claims).map_err(|e| {
                    LifecycleError::Persistence {
                        reason: format!("failed to sign capability token: {e}"),
                    }
                })?;
            let cbor_bytes = cose_token
                .to_cbor()
                .map_err(|e| LifecycleError::Persistence {
                    reason: format!("failed to serialize capability token: {e}"),
                })?;
            Some(base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                &cbor_bytes,
            ))
        };

        // Record in journal and token registry.
        let auth_connector_id = ConnectorId::from_static("fcp.auth:utility:1.0.0");
        let journal_sequence = self
            .apply_mutation(|snapshot| {
                let seq = snapshot.append_journal(
                    &auth_connector_id,
                    AdminStateMutation::DesiredStateSet {
                        desired_state: DesiredRuntimeState::Enabled,
                    },
                    Some(format!("token_issue:{token_id_hex}")),
                );

                if !request.dry_run {
                    snapshot.issued_tokens.push(IssuedTokenRecord {
                        token_id: token_id_hex.clone(),
                        connector_id: request.connector_id.clone(),
                        principal_id: request.principal_id.clone(),
                        zone_id: request.zone_id.clone(),
                        issued_at: now,
                        expires_at: expires,
                        revoked: false,
                        revocation_reason: None,
                        revoked_at: None,
                    });
                    snapshot.next_token_sequence = snapshot.next_token_sequence.saturating_add(1);
                    snapshot
                        .issuer_verifying_keys
                        .insert(issuer_key_id.clone(), issuer_verifying_key.clone());
                }

                Ok(seq)
            })
            .await?;

        Ok(CapabilityIssuanceResponse {
            dry_run: request.dry_run,
            token_id: token_id_hex,
            token_cbor_b64,
            inspection,
            journal_sequence,
            issued_at: now,
        })
    }

    /// Inspect a capability token's claims without verifying its signature.
    ///
    /// Parses the base64-encoded `COSE_Sign1` token and extracts a redaction-safe
    /// view of its CWT claims.
    ///
    /// # Errors
    ///
    /// Returns an error if the token cannot be parsed.
    pub fn inspect_capability_token(
        token_cbor_b64: &str,
    ) -> Result<CapabilityTokenInspection, LifecycleError> {
        Self::inspect_capability_token_at(token_cbor_b64, Utc::now())
    }

    fn inspect_capability_token_at(
        token_cbor_b64: &str,
        now: DateTime<Utc>,
    ) -> Result<CapabilityTokenInspection, LifecycleError> {
        let cbor_bytes =
            base64::Engine::decode(&base64::engine::general_purpose::STANDARD, token_cbor_b64)
                .map_err(|e| LifecycleError::Persistence {
                    reason: format!("invalid base64 in capability token: {e}"),
                })?;

        let cose_token = fcp_crypto::cose::CoseToken::from_cbor(&cbor_bytes).map_err(|e| {
            LifecycleError::Persistence {
                reason: format!("invalid COSE token: {e}"),
            }
        })?;

        let claims = cose_token
            .claims_unverified()
            .map_err(|e| LifecycleError::Persistence {
                reason: format!("failed to parse token claims: {e}"),
            })?;

        let iat_ts = claims
            .get(fcp_crypto::cose::cwt_claims::IAT)
            .and_then(|v| match v {
                ciborium::Value::Integer(i) => i64::try_from(*i).ok(),
                _ => None,
            });
        let issued_at = iat_ts
            .and_then(|ts| chrono::DateTime::from_timestamp(ts, 0))
            .unwrap_or(now);

        let expires_at = claims
            .get_expiration()
            .and_then(|ts| chrono::DateTime::from_timestamp(ts, 0))
            .unwrap_or(now);

        let not_before = claims
            .get_not_before()
            .and_then(|ts| chrono::DateTime::from_timestamp(ts, 0));

        let currently_valid = not_before.is_none_or(|nbf| now >= nbf) && now < expires_at;
        let seconds_remaining = u64::try_from((expires_at - now).num_seconds().max(0)).unwrap_or(0);

        let token_id = claims.get_jti().map(hex::encode).unwrap_or_default();

        let operations = claims
            .get(fcp_crypto::cose::fcp2_claims::OPERATIONS)
            .and_then(|v| match v {
                ciborium::Value::Array(arr) => Some(
                    arr.iter()
                        .filter_map(|item| match item {
                            ciborium::Value::Text(s) => Some(s.clone()),
                            _ => None,
                        })
                        .collect(),
                ),
                _ => None,
            })
            .unwrap_or_default();

        let delegation_depth = claims
            .get(fcp_crypto::cose::fcp2_claims::DELEGATION_DEPTH)
            .and_then(|v| match v {
                ciborium::Value::Integer(i) => u32::try_from(i64::try_from(*i).unwrap_or(0)).ok(),
                _ => None,
            })
            .unwrap_or(0);
        let constraints = deserialize_capability_constraints(&claims)?;

        Ok(CapabilityTokenInspection {
            token_id,
            issuer: claims.get_issuer().unwrap_or("unknown").to_string(),
            subject: claims
                .get_subject()
                .or_else(
                    || match claims.get(fcp_crypto::cose::fcp2_claims::PRINCIPAL_ID) {
                        Some(ciborium::Value::Text(principal)) => Some(principal.as_str()),
                        _ => None,
                    },
                )
                .unwrap_or("unknown")
                .to_string(),
            audience: claims
                .get(fcp_crypto::cose::cwt_claims::AUD)
                .and_then(|v| match v {
                    ciborium::Value::Text(s) => Some(s.clone()),
                    _ => None,
                }),
            zone_id: claims.get_zone_id().unwrap_or("unknown").to_string(),
            capability_id: claims.get_capability_id().map(String::from),
            operations,
            holder_node: claims.get_holder_node().map(String::from),
            delegation_depth,
            issued_at,
            not_before,
            expires_at,
            currently_valid,
            seconds_remaining,
            resource_allow: constraints.resource_allow,
            resource_deny: constraints.resource_deny,
            max_calls: constraints.max_calls,
            max_bytes: constraints.max_bytes,
            credential_allow: constraints.credential_allow,
        })
    }

    /// Verify a capability token against the host's state.
    ///
    /// Performs three independent checks:
    /// 1. **Signature**: Verifies the `COSE_Sign1` signature against the host's
    ///    persisted issuer key ring using the token's COSE `kid`.
    /// 2. **Temporal**: Is the token currently within its not-before/expiration window?
    /// 3. **Scope**: If an `operation_id` or `connector_id` is provided, does the
    ///    token's grant cover them?
    ///
    /// Additionally checks the host's revocation ledger — a structurally valid
    /// token that has been revoked is reported as invalid.
    ///
    /// # Errors
    ///
    /// Returns an error if the token cannot be parsed at all.
    pub async fn verify_capability_token(
        &self,
        request: &CapabilityTokenVerifyRequest,
    ) -> Result<CapabilityTokenVerifyResponse, LifecycleError> {
        self.verify_capability_token_at(request, Utc::now()).await
    }

    async fn verify_capability_token_at(
        &self,
        request: &CapabilityTokenVerifyRequest,
        observed_now: DateTime<Utc>,
    ) -> Result<CapabilityTokenVerifyResponse, LifecycleError> {
        let effective_now = self.effective_verification_time(observed_now).await?;
        let inspection = Self::inspect_capability_token_at(&request.token_cbor_b64, effective_now)?;
        let mut rejection_reasons = Vec::new();

        // 1. Cryptographic signature validity against the host issuer key ring.
        let token_bytes = base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            &request.token_cbor_b64,
        )
        .map_err(|e| LifecycleError::Persistence {
            reason: format!("invalid base64 in capability token: {e}"),
        })?;
        let token = fcp_crypto::cose::CoseToken::from_cbor(&token_bytes).map_err(|e| {
            LifecycleError::Persistence {
                reason: format!("invalid COSE token: {e}"),
            }
        })?;
        let token_key_id = token
            .get_key_id()
            .ok()
            .and_then(|raw| fcp_crypto::kid::KeyId::try_from_slice(&raw).ok())
            .map(|kid| kid.to_hex());
        let verifying_key = if let Some(ref key_id) = token_key_id {
            let state = self.state.read().await;
            state.issuer_verifying_keys.get(key_id).cloned()
        } else {
            None
        };
        let signature_valid = verifying_key
            .as_ref()
            .is_some_and(|key| token.verify(key).is_ok());
        match (
            token_key_id.as_deref(),
            verifying_key.as_ref(),
            signature_valid,
        ) {
            (None, _, _) => rejection_reasons.push("Token is missing a COSE key ID (kid)".into()),
            (Some(key_id), None, _) => {
                rejection_reasons.push(format!("No verifying key found for token key ID {key_id}"));
            }
            (Some(_), Some(_), false) => {
                rejection_reasons.push("Token signature verification failed".into());
            }
            _ => {}
        }

        // 2. Temporal validity
        let temporally_valid = inspection.currently_valid;
        if !temporally_valid {
            if inspection.seconds_remaining == 0 {
                rejection_reasons.push(format!("Token expired at {}", inspection.expires_at));
            }
            if let Some(nbf) = inspection.not_before
                && effective_now < nbf
            {
                rejection_reasons.push(format!("Token not yet valid (not-before: {nbf})"));
            }
        }

        // 3. Scope validity
        let operation_scope_valid = Self::check_scope_validity(
            &inspection,
            request.operation_id.as_deref(),
            None,
            &mut rejection_reasons,
        );
        let connector_scope_valid = self
            .check_connector_scope_validity(
                &inspection,
                request.connector_id.as_deref(),
                &mut rejection_reasons,
            )
            .await;
        let scope_valid = operation_scope_valid && connector_scope_valid;

        // 4. Revocation check
        let revoked = self.is_token_revoked(&inspection.token_id).await;
        if revoked {
            rejection_reasons.push(format!("Token {} has been revoked", inspection.token_id));
        }

        let valid = signature_valid && temporally_valid && scope_valid && !revoked;

        Ok(CapabilityTokenVerifyResponse {
            signature_valid,
            temporally_valid,
            scope_valid,
            valid,
            inspection,
            rejection_reasons,
        })
    }

    async fn effective_verification_time(
        &self,
        observed_now: DateTime<Utc>,
    ) -> Result<DateTime<Utc>, LifecycleError> {
        let observed_now_ms = observed_now.timestamp_millis();
        let last_observed_time_ms = self.state.read().await.last_observed_time_ms;
        if observed_now_ms <= last_observed_time_ms {
            return Ok(
                DateTime::from_timestamp_millis(last_observed_time_ms).unwrap_or(observed_now)
            );
        }

        let effective_now_ms = self
            .apply_mutation(|snapshot| {
                snapshot.last_observed_time_ms =
                    snapshot.last_observed_time_ms.max(observed_now_ms);
                Ok(snapshot.last_observed_time_ms)
            })
            .await?;
        Ok(DateTime::from_timestamp_millis(effective_now_ms).unwrap_or(observed_now))
    }

    /// Check whether a token's scope covers the requested operation and connector.
    fn check_scope_validity(
        inspection: &CapabilityTokenInspection,
        operation_id: Option<&str>,
        connector_id: Option<&str>,
        rejection_reasons: &mut Vec<String>,
    ) -> bool {
        let mut scope_ok = true;

        if let Some(op) = operation_id.filter(|op| {
            !inspection.operations.is_empty()
                && !inspection.operations.iter().any(|o| o == *op || o == "*")
        }) {
            scope_ok = false;
            rejection_reasons.push(format!(
                "Token does not grant operation '{op}'. Granted: [{}]",
                inspection.operations.join(", ")
            ));
        }

        if let Some(cid) = connector_id {
            // The token's audience or subject should match the connector
            let audience_match = inspection
                .audience
                .as_deref()
                .is_some_and(|aud| aud == cid || aud == "*");
            let subject_match = inspection.subject == cid || inspection.subject == "*";

            if !audience_match && !subject_match {
                scope_ok = false;
                rejection_reasons.push(format!(
                    "Token not scoped for connector '{cid}'. \
                     Subject: '{}', Audience: {:?}",
                    inspection.subject, inspection.audience
                ));
            }
        }

        scope_ok
    }

    async fn check_connector_scope_validity(
        &self,
        inspection: &CapabilityTokenInspection,
        connector_id: Option<&str>,
        rejection_reasons: &mut Vec<String>,
    ) -> bool {
        let Some(cid) = connector_id else {
            return true;
        };

        let audience_match = inspection
            .audience
            .as_deref()
            .is_some_and(|aud| aud == cid || aud == "*");
        let subject_match = inspection.subject == cid || inspection.subject == "*";
        if audience_match || subject_match {
            return true;
        }

        let state = self.state.read().await;
        let issued_connector = state
            .issued_tokens
            .iter()
            .find(|token| token.token_id == inspection.token_id)
            .map(|token| token.connector_id.as_str());
        if issued_connector.is_some_and(|scoped_connector| scoped_connector == cid) {
            return true;
        }

        rejection_reasons.push(format!(
            "Token not scoped for connector '{cid}'. Subject: '{}', Audience: {:?}, Issued connector: {}",
            inspection.subject,
            inspection.audience,
            issued_connector.unwrap_or("<unknown>")
        ));
        false
    }

    /// Check whether a token has been revoked in the host's ledger.
    async fn is_token_revoked(&self, token_id: &str) -> bool {
        if token_id.is_empty() {
            return false;
        }
        let state = self.state.read().await;
        state
            .issued_tokens
            .iter()
            .any(|t| t.token_id == token_id && t.revoked)
    }

    /// Revoke a previously issued token by its ID.
    ///
    /// # Errors
    ///
    /// Returns an error if persistence fails.
    pub async fn revoke_token(
        &self,
        request: &TokenRevocationRequest,
    ) -> Result<TokenRevocationResponse, LifecycleError> {
        let now = Utc::now();
        let auth_connector_id = ConnectorId::from_static("fcp.auth:utility:1.0.0");
        let mut was_revoked = false;

        let journal_sequence = self
            .apply_mutation_with_revocation_fence(
                |snapshot| {
                    if let Some(record) = snapshot
                        .issued_tokens
                        .iter_mut()
                        .find(|t| t.token_id == request.token_id && !t.revoked)
                    {
                        record.revoked = true;
                        record.revocation_reason.clone_from(&request.reason);
                        record.revoked_at = Some(now);
                        was_revoked = true;
                    }

                    Ok(snapshot.append_journal(
                        &auth_connector_id,
                        AdminStateMutation::DesiredStateSet {
                            desired_state: DesiredRuntimeState::Disabled,
                        },
                        Some(format!("token_revoke:{}", request.token_id)),
                    ))
                },
                true,
            )
            .await?;

        let message = if was_revoked {
            format!("Token {} revoked", request.token_id)
        } else {
            format!("Token {} not found or already revoked", request.token_id)
        };

        Ok(TokenRevocationResponse {
            revoked: was_revoked,
            token_id: request.token_id.clone(),
            message,
            journal_sequence,
        })
    }

    /// Query issued token records.
    pub async fn query_issued_tokens(
        &self,
        request: &IssuedTokenQueryRequest,
    ) -> IssuedTokenQueryResponse {
        let snapshot = self.state.read().await;
        let now = Utc::now();

        let tokens: Vec<IssuedTokenRecord> = snapshot
            .issued_tokens
            .iter()
            .filter(|t| {
                request
                    .connector_id
                    .as_ref()
                    .is_none_or(|cid| t.connector_id == *cid)
            })
            .filter(|t| {
                request
                    .principal_id
                    .as_ref()
                    .is_none_or(|pid| t.principal_id == *pid)
            })
            .filter(|t| {
                if request.active_only {
                    !t.revoked && t.expires_at > now
                } else {
                    true
                }
            })
            .take(request.limit)
            .cloned()
            .collect();

        let total_tokens = snapshot.issued_tokens.len();
        let active_count = snapshot
            .issued_tokens
            .iter()
            .filter(|t| !t.revoked && t.expires_at > now)
            .count();

        IssuedTokenQueryResponse {
            tokens,
            total_tokens,
            active_count,
        }
    }

    /// Inspect a verified caller's retained key without claiming a ticket.
    /// Live admission repeats this check under the mutation lock.
    ///
    /// # Errors
    /// Refuses unresolved, conflicting or already successful effects.
    pub async fn check_invocation_key(
        &self,
        request: &fcp_kernel::InvokeRequest,
        verified_principal: &str,
        asserted_principal: Option<&str>,
    ) -> HostResult<()> {
        let Some(binding) = InvocationIdempotency::from_request(request, verified_principal)? else {
            return Ok(());
        };
        let alias = InvocationIdempotency::from_relay_request(request, asserted_principal)?;
        self.state
            .read()
            .await
            .check_invocation_conflicts(&request.id.0, Some(&binding), alias.as_ref())
            .map_err(invocation_admission_error)
    }

    /// Admit one host-owned invocation before dispatching external work.
    ///
    /// This records admission metadata only. Live executor paths use
    /// [`Self::admit_capability_invocation`] to reserve signed usage allowances
    /// in the same transaction as the invocation ticket.
    ///
    /// Filesystem-backed Unix stores synchronize both the new snapshot and its
    /// directory. Explicit in-memory stores remain usable and report
    /// `InvocationRecord::durable == false`.
    ///
    /// # Errors
    ///
    /// Rejects invalid or expired metadata, unresolved attempts using the same
    /// identifier or scoped idempotency key, retained keys with different
    /// effects and keys with an observed success. History exhaustion,
    /// generation overflow and persistence failure
    /// also refuse admission. The refusal identifies the original exact ticket.
    ///
    /// At capacity the oldest confirmed, finalized attempt is evicted; unknown
    /// work is never evicted. An explicit key identifies one intended effect
    /// while its history is retained. Recover private output separately with
    /// the exact ticket and owner authority.
    pub async fn admit_invocation(
        &self,
        admission: InvocationAdmission,
    ) -> HostResult<InvocationTicket> {
        self.admit_invocation_with_usage(admission, None, None)
            .await
    }

    async fn admit_invocation_with_usage(
        &self,
        admission: InvocationAdmission,
        usage: Option<CapabilityUsageScope>,
        zone_budget: Option<&fcp_kernel::UsageBudgetPolicy>,
    ) -> HostResult<InvocationTicket> {
        self.admit_invocation_with_usage_fenced(admission, usage, zone_budget, || Ok(()))
            .await
    }

    async fn admit_invocation_with_usage_fenced<F>(
        &self,
        admission: InvocationAdmission,
        usage: Option<CapabilityUsageScope>,
        zone_budget: Option<&fcp_kernel::UsageBudgetPolicy>,
        check_policy: F,
    ) -> HostResult<InvocationTicket>
    where
        F: FnOnce() -> HostResult<()> + Send,
    {
        for (name, value) in [
            ("operation_id", admission.operation_id.as_str()),
            ("connector_id", admission.connector_id.as_str()),
            ("operation", admission.operation.as_str()),
            ("zone_id", admission.zone_id.as_str()),
            ("principal", admission.principal.as_str()),
        ] {
            validate_invocation_metadata(value, name)?;
        }
        if let Some(correlation_id) = &admission.correlation_id {
            validate_invocation_metadata(correlation_id, "correlation_id")?;
        }
        if let Some(binding) = &admission.idempotency {
            binding.validate()?;
        }
        if let Some(binding) = &admission.transport_idempotency {
            binding.validate()?;
            if admission.idempotency.is_none() {
                return Err(HostError::InvalidFilter(
                    "transport idempotency alias requires a principal-scoped binding".to_string(),
                ));
            }
        }
        let budget_zone = zone_budget
            .map(|policy| {
                crate::budget::validate_usage_budget_policy(policy)
                    .map_err(|error| HostError::PreflightFailed(error.to_string()))?;
                admission
                    .zone_id
                    .parse::<fcp_policy::ZoneId>()
                    .map_err(|_| {
                        HostError::InvalidFilter("invalid invocation budget zone".to_owned())
                    })
            })
            .transpose()?;
        let durable = self.state_path.is_some() && cfg!(unix);
        self.apply_mutation(|snapshot| {
            // Waiting for this lock cannot preserve a superseded policy.
            check_policy().map_err(|error| invocation_state_error(&error.to_string()))?;
            let now = Utc::now();
            if admission.deadline_at <= now {
                return Err(invocation_state_error(
                    "invocation admission deadline expired",
                ));
            }
            // Check every applicable scope before reclaiming history. The
            // opaque alias fences the same token across local and relay paths.
            snapshot.check_invocation_conflicts(
                &admission.operation_id,
                admission.idempotency.as_ref(),
                admission.transport_idempotency.as_ref(),
            )?;
            // Reserve usage in the same synchronized snapshot as the ticket.
            // No side effect can be selected after a lost quota-only write,
            // and concurrent admission cannot spend the same final allowance.
            if let Some(scope) = &usage {
                snapshot.capability_usage.reserve(scope, now)?;
            }
            let budget_requests_reserved = match (budget_zone.as_ref(), zone_budget) {
                (Some(zone), Some(policy)) => snapshot.zone_budget_usage.reserve_request(
                    zone,
                    policy,
                    u64::try_from(now.timestamp()).unwrap_or(0),
                )?,
                _ => false,
            };
            // Local and forwarded work share one bound. Unknown effects and
            // incomplete finalization are never reclaimed to admit more work.
            snapshot.reserve_invocation_history_slot()?;
            let attempt_id = snapshot.next_invocation_attempt_id;
            let next_attempt_id = attempt_id
                .checked_add(1)
                .ok_or_else(|| invocation_state_error("invocation attempt generation exhausted"))?;
            let ticket = InvocationTicket {
                operation_id: admission.operation_id.clone(),
                attempt_id,
            };
            snapshot.invocations.push(InvocationRecord {
                ticket: ticket.clone(),
                admission,
                admitted_at: now,
                terminal: None,
                finished_at: None,
                finalization: None,
                budget_requests_reserved,
                budget_usage_digest: None,
                capability_response: usage
                    .as_ref()
                    .and_then(CapabilityUsageScope::response_budget),
                durable,
            });
            snapshot.next_invocation_attempt_id = next_attempt_id;
            Ok(ticket)
        })
        .await
        .map_err(invocation_admission_error)
    }

    /// Persist an observed connector outcome before follow-on awaits.
    ///
    /// # Errors
    ///
    /// Rejects unknown tickets, conflicting terminal observations, invalid
    /// metadata or persistence failure. Repeating the same observation is safe.
    pub async fn finish_invocation(
        &self,
        ticket: &InvocationTicket,
        terminal: InvocationTerminal,
    ) -> HostResult<()> {
        if !(100..=599).contains(&terminal.http_status) {
            return Err(HostError::InvalidFilter(
                "invocation HTTP status must be in 100..=599".to_string(),
            ));
        }
        if let Some(receipt_id) = &terminal.receipt_id {
            validate_invocation_metadata(receipt_id, "receipt_id")?;
        }
        self.apply_mutation(|snapshot| {
            let record = snapshot
                .invocations
                .iter_mut()
                .find(|record| record.ticket == *ticket)
                .ok_or_else(|| invocation_state_error("unknown invocation attempt ticket"))?;
            if let Some(previous) = &record.terminal {
                if previous == &terminal {
                    return Ok(());
                }
                return Err(invocation_state_error(
                    "refusing to overwrite a recorded invocation outcome",
                ));
            }
            record.terminal = Some(terminal);
            record.finished_at = Some(Utc::now());
            Ok(())
        })
        .await
        .map_err(|error| HostError::Unavailable(error.to_string()))
    }

    /// Record completed finalization steps without changing the source outcome.
    ///
    /// # Errors
    ///
    /// Rejects an unknown or unterminated attempt, conflicting evidence
    /// references or response statuses, invalid metadata, or persistence failure.
    pub async fn record_invocation_finalization(
        &self,
        ticket: &InvocationTicket,
        finalization: InvocationFinalization,
    ) -> HostResult<()> {
        if let Some(audit_event_id) = &finalization.audit_event_id {
            validate_invocation_metadata(audit_event_id, "audit_event_id")?;
        }
        if let Some(child_id) = &finalization.sampling_operation_id {
            validate_invocation_metadata(child_id, "sampling_operation_id")?;
            if child_id == &ticket.operation_id {
                return Err(HostError::InvalidFilter(
                    "sampling child must have a distinct operation identifier".to_string(),
                ));
            }
        }
        if finalization
            .response_http_status
            .is_some_and(|status| !(100..=599).contains(&status))
        {
            return Err(HostError::InvalidFilter(
                "final response HTTP status must be in 100..=599".to_string(),
            ));
        }
        self.apply_mutation(|snapshot| {
            let record = snapshot
                .invocations
                .iter_mut()
                .find(|record| record.ticket == *ticket)
                .ok_or_else(|| invocation_state_error("unknown invocation attempt ticket"))?;
            if record.terminal.is_none() {
                return Err(invocation_state_error(
                    "invocation finalization requires a recorded terminal observation",
                ));
            }
            let previous = record.finalization.get_or_insert_with(Default::default);
            if previous.audit_event_id.is_some()
                && finalization.audit_event_id.is_some()
                && previous.audit_event_id != finalization.audit_event_id
            {
                return Err(invocation_state_error(
                    "refusing to replace invocation audit evidence",
                ));
            }
            if previous.sampling_operation_id.is_some()
                && finalization.sampling_operation_id.is_some()
                && previous.sampling_operation_id != finalization.sampling_operation_id
            {
                return Err(invocation_state_error(
                    "refusing to replace the planned sampling child identifier",
                ));
            }
            if previous.response_http_status.is_some()
                && finalization.response_http_status.is_some()
                && previous.response_http_status != finalization.response_http_status
            {
                return Err(invocation_state_error(
                    "refusing to replace an observed final response status",
                ));
            }
            if previous.response_status.is_some()
                && finalization.response_status.is_some()
                && previous.response_status != finalization.response_status
            {
                return Err(invocation_state_error(
                    "refusing to replace an observed final invoke envelope status",
                ));
            }
            previous.budget_recorded |= finalization.budget_recorded;
            previous.budget_finalized |= finalization.budget_finalized;
            previous.receipt_recorded |= finalization.receipt_recorded;
            if finalization.audit_event_id.is_some() {
                previous.audit_event_id = finalization.audit_event_id;
            }
            if finalization.sampling_operation_id.is_some() {
                previous.sampling_operation_id = finalization.sampling_operation_id;
            }
            previous.sampling_completed =
                match (previous.sampling_completed, finalization.sampling_completed) {
                    (Some(left), Some(right)) => Some(left || right),
                    (left, right) => left.or(right),
                };
            if finalization.response_http_status.is_some() {
                previous.response_http_status = finalization.response_http_status;
            }
            if finalization.response_status.is_some() {
                previous.response_status = finalization.response_status;
            }
            if previous.response_status.is_some()
                && (!previous
                    .response_http_status
                    .is_some_and(|status| (200..=299).contains(&status))
                    || previous.sampling_completed == Some(false))
            {
                return Err(invocation_state_error(
                    "a final invoke envelope requires a successful HTTP response and resolved sampling",
                ));
            }
            Ok(())
        })
        .await
        .map_err(|error| HostError::Unavailable(error.to_string()))
    }

    /// Read one retained local invocation attempt.
    ///
    /// Omitted attempt identity selects the latest admission, not a replay or a
    /// conclusion about effects that were never recorded by this host.
    pub async fn invocation_record(
        &self,
        operation_id: &str,
        attempt_id: Option<u64>,
    ) -> Option<InvocationRecord> {
        self.state
            .read()
            .await
            .invocations
            .iter()
            .rev()
            .find(|record| {
                record.ticket.operation_id == operation_id
                    && attempt_id.is_none_or(|id| record.ticket.attempt_id == id)
            })
            .cloned()
    }

    // ── Receipt tracking ───────────────────────────────────────────────────

    /// Record an operation receipt summary in the admin state.
    ///
    /// Called by the host after a live invoke returns an auditable receipt.
    ///
    /// # Errors
    ///
    /// Returns an error if persistence fails.
    pub async fn record_receipt(&self, receipt: ReceiptSummary) -> Result<u64, LifecycleError> {
        let connector_id: ConnectorId =
            receipt
                .connector_id
                .parse()
                .map_err(|err| LifecycleError::Persistence {
                    reason: format!(
                        "could not parse receipt connector id '{}': {err}",
                        receipt.connector_id
                    ),
                })?;

        self.apply_mutation(|snapshot| {
            let seq = snapshot.append_journal(
                &connector_id,
                AdminStateMutation::DesiredStateSet {
                    desired_state: DesiredRuntimeState::Enabled,
                },
                Some(format!("invoke_receipt:{}", receipt.receipt_id)),
            );
            snapshot.receipts.push(receipt);
            Ok(seq)
        })
        .await
    }

    /// Query operation receipts.
    pub async fn query_receipts(&self, request: &ReceiptQueryRequest) -> ReceiptQueryResponse {
        let snapshot = self.state.read().await;

        let receipts: Vec<ReceiptSummary> = snapshot
            .receipts
            .iter()
            .filter(|r| r.connector_id == request.connector_id)
            .filter(|r| {
                request
                    .operation
                    .as_ref()
                    .is_none_or(|op| r.operation == *op)
            })
            .filter(|r| request.after.is_none_or(|after| r.executed_at > after))
            .take(request.limit)
            .cloned()
            .collect();

        let total_receipts = snapshot
            .receipts
            .iter()
            .filter(|r| r.connector_id == request.connector_id)
            .count();

        ReceiptQueryResponse {
            receipts,
            total_receipts,
        }
    }

    // ── Simulate receipt tracking ───────────────────────────────────────────

    /// Record a simulation receipt in the admin state.
    ///
    /// Called by the host after routing a simulate request to a connector (or
    /// after preflight denies the request).
    ///
    /// # Errors
    ///
    /// Returns an error if persistence fails.
    pub async fn record_simulate_receipt(
        &self,
        receipt: SimulateReceipt,
    ) -> Result<u64, LifecycleError> {
        let auth_connector_id = ConnectorId::from_static("fcp.simulate:utility:1.0.0");
        self.apply_mutation(|snapshot| {
            let seq = snapshot.append_journal(
                &auth_connector_id,
                AdminStateMutation::DesiredStateSet {
                    desired_state: DesiredRuntimeState::Enabled,
                },
                Some(format!("simulate_receipt:{}", receipt.receipt_id)),
            );
            snapshot.simulate_receipts.push(receipt);
            Ok(seq)
        })
        .await
    }

    /// Query simulation receipts.
    pub async fn query_simulate_receipts(
        &self,
        request: &SimulateReceiptQueryRequest,
    ) -> SimulateReceiptQueryResponse {
        let snapshot = self.state.read().await;

        let receipts: Vec<SimulateReceipt> = snapshot
            .simulate_receipts
            .iter()
            .filter(|r| r.connector_id == request.connector_id)
            .filter(|r| {
                request
                    .operation
                    .as_ref()
                    .is_none_or(|op| r.operation == *op)
            })
            .filter(|r| request.after.is_none_or(|after| r.simulated_at > after))
            .take(request.limit)
            .cloned()
            .collect();

        let total_receipts = snapshot
            .simulate_receipts
            .iter()
            .filter(|r| r.connector_id == request.connector_id)
            .count();

        SimulateReceiptQueryResponse {
            receipts,
            total_receipts,
        }
    }

    /// Reconcile persisted admin state against the currently registered
    /// connector inventory.
    ///
    /// Existing desired state remains authoritative. Startup reconciliation only
    /// initializes intent for newly discovered connectors and refreshes observed
    /// runtime state so crashes, missing artifacts, and stuck rollouts surface as
    /// explicit drift instead of stale snapshots.
    /// A disabled summary must describe a runtime already confirmed stopped.
    /// Configuration-only inventories should use
    /// [`Self::reconcile_runtime_observations_guarded`] with explicit custody evidence.
    ///
    /// # Errors
    ///
    /// Returns an error if the reconciled snapshot cannot be persisted.
    pub async fn reconcile_registered_connectors(
        &self,
        registered: &[ConnectorSummary],
    ) -> Result<StartupReconciliationReport, LifecycleError> {
        self.reconcile_registered_connectors_at(registered, Utc::now())
            .await
    }

    async fn reconcile_registered_connectors_at(
        &self,
        registered: &[ConnectorSummary],
        now: DateTime<Utc>,
    ) -> Result<StartupReconciliationReport, LifecycleError> {
        let observations = registered
            .iter()
            .map(|summary| ConnectorRuntimeObservation {
                summary: summary.clone(),
                observed_state: RuntimeStateObservation::Observed(observed_state_from_summary(
                    summary,
                )),
            })
            .collect::<Vec<_>>();
        self.reconcile_runtime_observations_at(&observations, now, || Ok(()))
            .await
    }

    /// Reconcile exact local runtime observations without executing health RPCs.
    ///
    /// The caller must retain the inventory transaction through this operation.
    /// The guard revalidates its captured generation after acquiring the admin
    /// write lock, immediately before the synchronous persistence transaction.
    /// Existing desired lifecycle authority is never replaced by observations.
    ///
    /// # Errors
    ///
    /// Refuses stale inventory, duplicate connector observations, or failed
    /// durable persistence without publishing a partial reconciliation.
    pub async fn reconcile_runtime_observations_guarded<F>(
        &self,
        registered: &[ConnectorRuntimeObservation],
        validate: F,
    ) -> Result<StartupReconciliationReport, LifecycleError>
    where
        F: FnOnce() -> Result<(), LifecycleError>,
    {
        self.reconcile_runtime_observations_at(registered, Utc::now(), validate)
            .await
    }

    /// Reconcile one exact runtime owner without changing other connector rows.
    ///
    /// The caller retains the inventory transaction and validates the captured
    /// owner generation. Preservation and custody normalization both happen
    /// under the admin write lock, and the returned status describes that commit.
    ///
    /// # Errors
    ///
    /// Refuses stale inventory or failed durable persistence.
    pub async fn reconcile_runtime_observation_guarded<F>(
        &self,
        observation: &ConnectorRuntimeObservation,
        validate: F,
    ) -> Result<ConnectorAdminStatus, LifecycleError>
    where
        F: FnOnce() -> Result<(), LifecycleError>,
    {
        let now = Utc::now();
        self.apply_mutation(|snapshot| {
            validate()?;
            let _ = reconcile_registered_connector(
                snapshot,
                &observation.summary,
                observation.observed_state,
                now,
            );
            let connector_id = &observation.summary.id;
            let state = snapshot
                .connectors
                .get(connector_id)
                .expect("reconciled connector state must exist");
            Ok(connector_admin_status_from_state(connector_id, state, now))
        })
        .await
    }

    async fn reconcile_runtime_observations_at<F>(
        &self,
        registered: &[ConnectorRuntimeObservation],
        now: DateTime<Utc>,
        validate: F,
    ) -> Result<StartupReconciliationReport, LifecycleError>
    where
        F: FnOnce() -> Result<(), LifecycleError>,
    {
        self.apply_mutation(|snapshot| {
            validate()?;
            let registered_ids: HashSet<ConnectorId> = registered
                .iter()
                .map(|observation| observation.summary.id.clone())
                .collect();
            if registered_ids.len() != registered.len() {
                return Err(invocation_state_error(
                    "runtime reconciliation contains duplicate connector identities",
                ));
            }
            let missing_connector_ids: Vec<ConnectorId> = snapshot
                .connectors
                .keys()
                .filter(|connector_id| !registered_ids.contains(*connector_id))
                .cloned()
                .collect();

            let mut created_connectors = 0;
            let mut observed_updates = 0;
            let mut entries = Vec::with_capacity(registered.len() + missing_connector_ids.len());

            for observation in registered {
                let (entry, observed_state_changed) = reconcile_registered_connector(
                    snapshot,
                    &observation.summary,
                    observation.observed_state,
                    now,
                );
                if entry.created_admin_state {
                    created_connectors += 1;
                }
                if observed_state_changed {
                    observed_updates += 1;
                }
                entries.push(entry);
            }

            for connector_id in missing_connector_ids {
                let (entry, observed_state_changed) =
                    reconcile_missing_connector(snapshot, &connector_id, now);
                if observed_state_changed {
                    observed_updates += 1;
                }
                entries.push(entry);
            }

            entries
                .sort_by(|left, right| left.connector_id.as_str().cmp(right.connector_id.as_str()));
            let drifted_connectors = entries.iter().filter(|entry| entry.drift.is_some()).count();

            Ok(StartupReconciliationReport {
                reconciled_at: now,
                tracked_connectors: snapshot.connectors.len(),
                created_connectors,
                observed_updates,
                drifted_connectors,
                entries,
            })
        })
        .await
    }
}

#[async_trait::async_trait]
impl LifecycleManager for HostAdminStateStore {
    async fn get(
        &self,
        connector_id: &ConnectorId,
    ) -> Result<Option<LifecycleRecord>, LifecycleError> {
        Ok(self
            .state
            .read()
            .await
            .connectors
            .get(connector_id)
            .and_then(|state| state.lifecycle.clone()))
    }

    async fn save(&self, record: &LifecycleRecord) -> Result<(), LifecycleError> {
        let initiated_by = record
            .transitions
            .last()
            .and_then(|transition| transition.initiated_by.clone());
        self.apply_mutation(|snapshot| {
            let sequence = snapshot.append_journal(
                &record.connector_id,
                AdminStateMutation::LifecycleRecordSaved {
                    version: record.version.clone(),
                    state: record.state,
                },
                initiated_by,
            );
            let state = snapshot.connector_state_mut(&record.connector_id);
            state.apply_lifecycle_projection(record);
            state.lifecycle = Some(record.clone());
            state.last_journal_sequence = sequence;
            Ok(())
        })
        .await
    }

    async fn promote(&self, connector_id: &ConnectorId) -> Result<LifecycleRecord, LifecycleError> {
        self.apply_mutation(|snapshot| {
            let updated_record = {
                let state = snapshot.connector_state_mut(connector_id);
                let record = state
                    .lifecycle
                    .as_mut()
                    .ok_or_else(|| LifecycleError::NotFound {
                        connector_id: connector_id.clone(),
                    })?;
                let health_score = record.health.success_rate.min(100);
                record.transition(
                    LifecycleState::Production,
                    TransitionReason::AutoPromotion { health_score },
                )?;
                let updated_record = record.clone();
                state.apply_lifecycle_projection(&updated_record);
                updated_record
            };
            let sequence = snapshot.append_journal(
                connector_id,
                AdminStateMutation::LifecycleRecordSaved {
                    version: updated_record.version.clone(),
                    state: updated_record.state,
                },
                None,
            );
            snapshot
                .connector_state_mut(connector_id)
                .last_journal_sequence = sequence;
            Ok(updated_record)
        })
        .await
    }

    async fn rollback(
        &self,
        connector_id: &ConnectorId,
        reason: Option<String>,
    ) -> Result<LifecycleRecord, LifecycleError> {
        self.apply_mutation(|snapshot| {
            let updated_record = {
                let state = snapshot.connector_state_mut(connector_id);
                let record = state
                    .lifecycle
                    .as_mut()
                    .ok_or_else(|| LifecycleError::NotFound {
                        connector_id: connector_id.clone(),
                    })?;
                if record.previous_version.is_none() {
                    return Err(LifecycleError::NoRollbackTarget);
                }
                let health_score = record.health.success_rate.min(100);
                let failure_reason = reason.unwrap_or_else(|| "rollback requested".to_string());
                record.transition(
                    LifecycleState::RolledBack,
                    TransitionReason::AutoRollback {
                        health_score,
                        failure_reason,
                    },
                )?;
                let updated_record = record.clone();
                state.apply_lifecycle_projection(&updated_record);
                updated_record
            };
            let sequence = snapshot.append_journal(
                connector_id,
                AdminStateMutation::LifecycleRecordSaved {
                    version: updated_record.version.clone(),
                    state: updated_record.state,
                },
                None,
            );
            snapshot
                .connector_state_mut(connector_id)
                .last_journal_sequence = sequence;
            Ok(updated_record)
        })
        .await
    }

    async fn status(&self, connector_id: &ConnectorId) -> Result<LifecycleStatus, LifecycleError> {
        let state = self.state.read().await;
        let record = state
            .connectors
            .get(connector_id)
            .and_then(|entry| entry.lifecycle.as_ref())
            .ok_or_else(|| LifecycleError::NotFound {
                connector_id: connector_id.clone(),
            })?;
        Ok(LifecycleStatus::from_record(record, Utc::now(), false))
    }
}

fn resolve_admin_state_path() -> HostResult<Option<PathBuf>> {
    match std::env::var("FCP_HOST_LIFECYCLE_STATE_FILE") {
        Ok(value) => {
            let trimmed = value.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                Ok(Some(PathBuf::from(trimmed)))
            }
        }
        Err(std::env::VarError::NotPresent) => Ok(Some(default_admin_state_path())),
        Err(std::env::VarError::NotUnicode(_)) => Err(HostError::InvalidFilter(
            "FCP_HOST_LIFECYCLE_STATE_FILE must be valid unicode".to_string(),
        )),
    }
}

fn default_admin_state_path() -> PathBuf {
    PathBuf::from(".fcp-host").join("lifecycle-state.json")
}

fn load_admin_state_snapshot(path: &Path) -> HostResult<HostAdminStateSnapshot> {
    let source_error = |err: std::io::Error| {
        HostError::Internal(format!(
            "failed to read admin state file '{}': {err}",
            path.display()
        ))
    };
    let Some(mut file) = open_admin_state_snapshot(path).map_err(source_error)? else {
        return Ok(HostAdminStateSnapshot::default());
    };
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(source_error)?;

    let raw: Value = serde_json::from_slice(&bytes).map_err(|err| {
        HostError::Internal(format!(
            "failed to parse admin state file '{}': {err}",
            path.display()
        ))
    })?;

    let raw_object = raw.as_object().ok_or_else(|| {
        HostError::Internal(format!(
            "admin state file '{}' must contain a JSON object",
            path.display()
        ))
    })?;

    let is_legacy_snapshot =
        raw_object.contains_key("records") || raw_object.contains_key("pinned_versions");

    if !is_legacy_snapshot {
        let snapshot: HostAdminStateSnapshot = serde_json::from_value(raw).map_err(|err| {
            HostError::Internal(format!(
                "failed to parse admin state file '{}': {err}",
                path.display()
            ))
        })?;
        if snapshot.schema_version != HOST_ADMIN_STATE_SNAPSHOT_VERSION {
            return Err(HostError::Internal(format!(
                "unsupported admin state schema version {} in '{}'",
                snapshot.schema_version,
                path.display()
            )));
        }
        return Ok(snapshot);
    }

    let legacy: LegacyHostLifecycleSnapshot = serde_json::from_value(raw).map_err(|err| {
        HostError::Internal(format!(
            "failed to parse admin state file '{}': {err}",
            path.display()
        ))
    })?;
    if legacy.schema_version != HOST_ADMIN_STATE_SNAPSHOT_VERSION {
        return Err(HostError::Internal(format!(
            "unsupported legacy admin state schema version {} in '{}'",
            legacy.schema_version,
            path.display()
        )));
    }
    Ok(HostAdminStateSnapshot::from_legacy(legacy))
}

/// Only an absent source means a new host. An inaccessible path or dangling
/// symlink must not reset persisted lifecycle denials or capability usage.
/// Read from one opened regular file; on Unix, refuse a substituted symlink
/// or FIFO at open time as well as during the initial metadata inspection.
/// Parent directory resolution remains the operator's responsibility.
fn open_admin_state_snapshot(path: &Path) -> std::io::Result<Option<std::fs::File>> {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    if !metadata.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "admin state source must be a regular file, not a symbolic link or special file",
        ));
    }

    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    // A source that disappeared after metadata inspection is an error, not
    // evidence that this is the host's first run.
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "admin state source must be a regular file",
        ));
    }
    Ok(Some(file))
}

#[cfg(test)]
mod snapshot_source_tests {
    #[cfg(unix)]
    use std::io::Read;

    use super::{load_admin_state_snapshot, open_admin_state_snapshot};

    #[test]
    fn missing_admin_snapshot_is_the_only_empty_source() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("missing.json");
        assert!(open_admin_state_snapshot(&path).unwrap().is_none());
        assert!(!path.exists(), "reading must not create authority files");

        std::fs::write(&path, b"").unwrap();
        assert!(open_admin_state_snapshot(&path).unwrap().is_some());
        assert!(load_admin_state_snapshot(&path).is_err());
        assert_eq!(std::fs::read(path).unwrap(), b"");
    }

    #[test]
    fn admin_snapshot_directory_and_invalid_parent_are_errors() {
        let directory = tempfile::tempdir().unwrap();
        assert!(open_admin_state_snapshot(directory.path()).is_err());

        let parent_file = directory.path().join("file-not-directory");
        std::fs::write(&parent_file, b"keep this file").unwrap();
        assert!(open_admin_state_snapshot(&parent_file.join("state.json")).is_err());
        assert_eq!(std::fs::read(parent_file).unwrap(), b"keep this file");
    }

    #[cfg(unix)]
    #[test]
    fn admin_snapshot_symlinks_never_create_or_select_authority() {
        use std::os::unix::fs::symlink;

        let directory = tempfile::tempdir().unwrap();
        let target = directory.path().join("target.json");
        let alias = directory.path().join("state.json");
        symlink(&target, &alias).unwrap();
        assert!(open_admin_state_snapshot(&alias).is_err());
        assert!(load_admin_state_snapshot(&alias).is_err());
        assert!(!target.exists(), "a dangling link is not a new host");

        std::fs::write(&target, b"{}").unwrap();
        assert!(open_admin_state_snapshot(&alias).is_err());
        assert!(load_admin_state_snapshot(&alias).is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"{}");
        assert!(std::fs::symlink_metadata(&alias).unwrap().is_symlink());

        let cycle = directory.path().join("cycle.json");
        symlink(&cycle, &cycle).unwrap();
        assert!(open_admin_state_snapshot(&cycle).is_err());
        assert!(load_admin_state_snapshot(&cycle).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn admin_snapshot_opened_file_does_not_switch_to_replacement() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("state.json");
        let replacement = directory.path().join("next.json");
        std::fs::write(&path, b"old authority").unwrap();
        let mut source = open_admin_state_snapshot(&path).unwrap().unwrap();
        std::fs::write(&replacement, b"new authority").unwrap();
        std::fs::rename(&replacement, &path).unwrap();

        let mut bytes = Vec::new();
        source.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, b"old authority");
        assert_eq!(std::fs::read(path).unwrap(), b"new authority");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn admin_snapshot_special_files_are_refused_without_waiting() {
        use rustix::fs::{CWD, FileType, Mode, mknodat};

        let directory = tempfile::tempdir().unwrap();
        let fifo = directory.path().join("state.fifo");
        mknodat(CWD, &fifo, FileType::Fifo, Mode::RUSR | Mode::WUSR, 0).unwrap();
        assert!(open_admin_state_snapshot(&fifo).is_err());
        assert!(load_admin_state_snapshot(&fifo).is_err());
        assert!(open_admin_state_snapshot(std::path::Path::new("/dev/null")).is_err());
    }
}

fn persist_admin_state_snapshot(
    path: Option<&Path>,
    snapshot: &HostAdminStateSnapshot,
) -> Result<(), LifecycleError> {
    let Some(path) = path else {
        return Ok(());
    };

    let payload =
        serde_json::to_vec_pretty(snapshot).map_err(|err| LifecycleError::Persistence {
            reason: format!(
                "could not serialize admin state for '{}': {err}",
                path.display()
            ),
        })?;
    persist_admin_state_bytes(path, &payload).map_err(|err| LifecycleError::Persistence {
        reason: format!(
            "could not persist admin state file '{}': {err}",
            path.display()
        ),
    })
}

/// Publish only a newly created private file, never a predictable staging path
/// that may already name an unrelated inode. The temporary file stays in the
/// destination directory so replacement is atomic on the same filesystem.
/// A failure before replacement preserves the prior snapshot; a failure after
/// replacement remains uncertain and the caller must keep its write fence.
fn persist_admin_state_bytes(path: &Path, payload: &[u8]) -> std::io::Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    #[cfg(unix)]
    let mut new_directories = Vec::new();
    #[cfg(unix)]
    {
        let mut directory = parent;
        while !directory.try_exists()? {
            new_directories.push(directory.to_path_buf());
            directory = directory
                .parent()
                .filter(|ancestor| !ancestor.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
        }
    }
    std::fs::create_dir_all(parent)?;

    // tempfile uses exclusive creation, retries random-name collisions, and
    // defaults to mode 0600 on Unix independently of a permissive process umask.
    // Its owner cleans up only this attempt's staging file on failure. In
    // particular, stale `<state>.tmp` files and aliases are never opened or
    // removed, and an uncertain published snapshot is never rolled back.
    let mut file = tempfile::Builder::new()
        .prefix(".fcp-host-admin-state-")
        .suffix(".tmp")
        .tempfile_in(parent)?;
    file.write_all(payload)?;
    file.write_all(b"\n")?;
    file.as_file().sync_all()?;
    file.persist(path).map_err(|error| error.error)?;
    sync_admin_state_directory(parent)?;
    #[cfg(unix)]
    for directory in &new_directories {
        let ancestor = directory
            .parent()
            .filter(|ancestor| !ancestor.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        sync_admin_state_directory(ancestor)?;
    }
    Ok(())
}

#[cfg(unix)]
fn sync_admin_state_directory(directory: &Path) -> std::io::Result<()> {
    std::fs::File::open(directory).and_then(|file| file.sync_all())
}

#[cfg(not(unix))]
fn sync_admin_state_directory(_directory: &Path) -> std::io::Result<()> {
    // This platform does not advertise crash-durable invocation admission.
    Ok(())
}

#[cfg(test)]
mod snapshot_publication_tests {
    use super::persist_admin_state_bytes;

    fn assert_no_staging_files(directory: &std::path::Path) {
        for entry in std::fs::read_dir(directory).unwrap() {
            assert!(
                !entry
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".fcp-host-admin-state-"),
                "completed publication attempts must release their own staging files"
            );
        }
    }

    #[test]
    fn snapshots_create_parent_directories_and_atomically_replace_contents() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("new/nested/state.json");
        persist_admin_state_bytes(&path, br#"{"generation":1}"#).unwrap();
        let mut prior = std::fs::File::open(&path).unwrap();
        persist_admin_state_bytes(&path, br#"{"generation":2}"#).unwrap();

        assert_eq!(std::fs::read(&path).unwrap(), b"{\"generation\":2}\n");
        let mut previous = String::new();
        std::io::Read::read_to_string(&mut prior, &mut previous).unwrap();
        assert_eq!(previous, "{\"generation\":1}\n");
        assert_no_staging_files(path.parent().unwrap());
    }

    #[test]
    fn snapshots_preserve_stale_predictable_staging_files_and_directories() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("state.json");
        let stale = directory.path().join("state.json.tmp");
        std::fs::write(&stale, b"retained interrupted attempt").unwrap();
        persist_admin_state_bytes(&path, br#"{"generation":1}"#).unwrap();
        assert_eq!(
            std::fs::read(&stale).unwrap(),
            b"retained interrupted attempt"
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"{\"generation\":1}\n");

        let other = directory.path().join("other.json");
        let obstruction = directory.path().join("other.json.tmp");
        std::fs::create_dir(&obstruction).unwrap();
        persist_admin_state_bytes(&other, br#"{"generation":2}"#).unwrap();
        assert!(obstruction.is_dir());
        assert_eq!(std::fs::read(&other).unwrap(), b"{\"generation\":2}\n");
        assert_no_staging_files(directory.path());
    }

    #[cfg(unix)]
    #[test]
    fn snapshots_never_follow_predictable_temporary_symlinks_or_hardlinks() {
        use std::os::unix::fs::{MetadataExt, symlink};

        let directory = tempfile::tempdir().unwrap();
        let target = directory.path().join("unrelated-state");
        std::fs::write(&target, b"must remain intact").unwrap();
        let symlink_path = directory.path().join("symlink.json.tmp");
        symlink(&target, &symlink_path).unwrap();
        let hardlink_path = directory.path().join("hardlink.json.tmp");
        std::fs::hard_link(&target, &hardlink_path).unwrap();
        let inode = std::fs::metadata(&target).unwrap().ino();

        for name in ["symlink.json", "hardlink.json"] {
            let path = directory.path().join(name);
            persist_admin_state_bytes(&path, br#"{"committed":true}"#).unwrap();
            let metadata = std::fs::symlink_metadata(&path).unwrap();
            assert!(metadata.file_type().is_file());
            assert_ne!(metadata.ino(), inode);
            assert_eq!(std::fs::read(&path).unwrap(), b"{\"committed\":true}\n");
            assert_eq!(std::fs::read(&target).unwrap(), b"must remain intact");
        }
        assert_eq!(std::fs::read_link(&symlink_path).unwrap(), target);
        assert_eq!(std::fs::metadata(&hardlink_path).unwrap().ino(), inode);
        assert_no_staging_files(directory.path());
    }

    #[cfg(unix)]
    #[test]
    fn snapshots_use_private_permissions_for_new_and_replaced_files() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("state.json");
        persist_admin_state_bytes(&path, br#"{"generation":1}"#).unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().mode() & 0o077, 0);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
        persist_admin_state_bytes(&path, br#"{"generation":2}"#).unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().mode() & 0o077, 0);
        assert_eq!(std::fs::read(&path).unwrap(), b"{\"generation\":2}\n");
    }

    #[test]
    fn failed_snapshot_replacement_preserves_destination_and_unrelated_files() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("state.json");
        std::fs::create_dir(&path).unwrap();
        let retained = path.join("retained");
        std::fs::write(&retained, b"previous authority").unwrap();
        let stale = directory.path().join("state.json.tmp");
        std::fs::write(&stale, b"unrelated interrupted attempt").unwrap();

        persist_admin_state_bytes(&path, br#"{"generation":2}"#).unwrap_err();
        assert!(path.is_dir());
        assert_eq!(std::fs::read(&retained).unwrap(), b"previous authority");
        assert_eq!(
            std::fs::read(&stale).unwrap(),
            b"unrelated interrupted attempt"
        );
        assert_no_staging_files(directory.path());
    }
}

fn config_payload_digest(payload: &Value) -> Result<String, LifecycleError> {
    let bytes = serde_json::to_vec(payload).map_err(|err| LifecycleError::Persistence {
        reason: format!("could not serialize config revision payload: {err}"),
    })?;
    Ok(hash(&bytes).to_hex().to_string())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SanitizedConfigPayload {
    payload: Value,
    redacted_fields: Vec<String>,
    credential_references: Vec<CredentialReferenceRecord>,
    contains_inline_secrets: bool,
}

/// Extract the current sanitized config from a connector's admin state.
fn current_sanitized_config(state: &ConnectorAdminState) -> SanitizedConnectorConfig {
    state.active_config_revision().map_or_else(
        || SanitizedConnectorConfig {
            payload: Value::Null,
            payload_digest: String::new(),
            redacted_fields: Vec::new(),
            credential_references: Vec::new(),
            contains_inline_secrets: false,
        },
        |revision| SanitizedConnectorConfig {
            payload: revision.payload.clone(),
            payload_digest: revision.payload_digest.clone(),
            redacted_fields: revision.redacted_fields.clone(),
            credential_references: revision.credential_references.clone(),
            contains_inline_secrets: revision.contains_inline_secrets,
        },
    )
}

fn sanitize_config_payload(payload: Value) -> SanitizedConfigPayload {
    let mut redacted_fields = Vec::new();
    let mut credential_references = Vec::new();
    let mut contains_inline_secrets = false;
    let payload = sanitize_config_value(
        payload,
        "",
        &mut redacted_fields,
        &mut credential_references,
        &mut contains_inline_secrets,
    );
    SanitizedConfigPayload {
        payload,
        redacted_fields,
        credential_references,
        contains_inline_secrets,
    }
}

fn sanitize_config_value(
    value: Value,
    path: &str,
    redacted_fields: &mut Vec<String>,
    credential_references: &mut Vec<CredentialReferenceRecord>,
    contains_inline_secrets: &mut bool,
) -> Value {
    match value {
        Value::Object(map) => {
            let mut sanitized = serde_json::Map::new();
            for (key, value) in map {
                let child_path = extend_json_pointer(path, &key);
                let reference = is_credential_reference_key(&key);
                if should_redact_config_key(&key)
                    && !(reference && is_credential_reference_value(&value))
                {
                    *contains_inline_secrets = true;
                    redacted_fields.push(child_path);
                    sanitized.insert(key, Value::String(REDACTED_CONFIG_VALUE.to_string()));
                    continue;
                }

                if reference {
                    collect_credential_references(&child_path, &value, credential_references);
                }
                // A credential ID is public metadata. Objects nested beneath
                // a reference-named field still require normal value redaction.
                sanitized.insert(
                    key,
                    sanitize_config_value(
                        value,
                        &child_path,
                        redacted_fields,
                        credential_references,
                        contains_inline_secrets,
                    ),
                );
            }
            Value::Object(sanitized)
        }
        Value::Array(values) => Value::Array(
            values
                .into_iter()
                .enumerate()
                .map(|(index, value)| {
                    sanitize_config_value(
                        value,
                        &extend_json_pointer(path, &index.to_string()),
                        redacted_fields,
                        credential_references,
                        contains_inline_secrets,
                    )
                })
                .collect(),
        ),
        other => other,
    }
}

fn collect_credential_references(
    path: &str,
    value: &Value,
    credential_references: &mut Vec<CredentialReferenceRecord>,
) {
    match value {
        Value::String(raw) => {
            if let Ok(credential_id) = CredentialId::parse(raw) {
                credential_references.push(CredentialReferenceRecord {
                    path: path.to_string(),
                    credential_id,
                    status: SecretReferenceStatus::Unknown,
                    last_checked_at: None,
                    last_error: None,
                });
            }
        }
        Value::Array(values) => {
            for (index, value) in values.iter().enumerate() {
                collect_credential_references(
                    &extend_json_pointer(path, &index.to_string()),
                    value,
                    credential_references,
                );
            }
        }
        _ => {}
    }
}

fn is_credential_reference_key(key: &str) -> bool {
    let normalized = key.to_ascii_lowercase();
    ["credential_id", "credential_ids"].iter().any(|suffix| {
        normalized.strip_suffix(*suffix).is_some_and(|prefix| prefix.is_empty() || prefix.ends_with('_'))
    })
}

fn is_credential_reference_value(value: &Value) -> bool {
    let is_id = |entry: &Value| entry.as_str().is_some_and(|id| CredentialId::parse(id).is_ok());
    match value {
        Value::Array(values) => values.iter().all(is_id),
        _ => is_id(value),
    }
}

fn should_redact_config_key(key: &str) -> bool {
    let normalized = key.to_ascii_lowercase();

    [
        "token",
        "secret",
        "password",
        "api_key",
        "apikey",
        "access_token",
        "refresh_token",
        "client_secret",
        "private_key",
        "mac_key",
        "object_id_key",
    ]
    .iter()
    .any(|needle| normalized.contains(needle))
}

fn extend_json_pointer(prefix: &str, token: &str) -> String {
    let escaped = token.replace('~', "~0").replace('/', "~1");
    if prefix.is_empty() {
        format!("/{escaped}")
    } else {
        format!("{prefix}/{escaped}")
    }
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_false(value: &bool) -> bool {
    !*value
}

fn is_default_prewarm_config(config: &ConnectorPrewarmConfig) -> bool {
    config == &ConnectorPrewarmConfig::default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{Duration, TimeZone};
    use fcp_crypto::cose::CoseToken;
    use fcp_kernel::{CanaryPolicy, ConnectorHealth, HealthMetrics};
    use fcp_prelude::SafetyTier;

    fn invocation_admission(operation_id: &str) -> InvocationAdmission {
        InvocationAdmission {
            operation_id: operation_id.to_string(),
            connector_id: connector_id().to_string(),
            operation: "send".to_string(),
            zone_id: "z:work".to_string(),
            principal: "owner".to_string(),
            correlation_id: Some("trace-1".to_string()),
            deadline_at: Utc::now() + Duration::seconds(60),
            idempotency: None,
            transport_idempotency: None,
        }
    }

    fn keyed_invocation_request(operation_id: &str) -> fcp_kernel::InvokeRequest {
        fcp_kernel::InvokeRequest {
            r#type: "invoke".to_string(),
            id: fcp_kernel::RequestId::new(operation_id),
            connector_id: connector_id(),
            operation: OperationId::from_static("send"),
            zone_id: fcp_core::ZoneId::work(),
            input: serde_json::json!({ "message": "private invocation input", "count": 1 }),
            capability_token: CapabilityToken::test_token(),
            holder_proof: None,
            context: None,
            idempotency_key: Some("private-idempotency-key".to_string()),
            lease_seq: None,
            deadline_ms: None,
            correlation_id: None,
            provenance: None,
            approval_tokens: Vec::new(),
        }
    }

    fn keyed_invocation_admission(
        request: &fcp_kernel::InvokeRequest,
        principal: &str,
    ) -> InvocationAdmission {
        InvocationAdmission {
            operation_id: request.id.to_string(),
            connector_id: request.connector_id.to_string(),
            operation: request.operation.to_string(),
            zone_id: request.zone_id.to_string(),
            principal: principal.to_string(),
            correlation_id: request.correlation_id.as_ref().map(ToString::to_string),
            deadline_at: Utc::now() + Duration::seconds(60),
            idempotency: InvocationIdempotency::from_request(request, principal).unwrap(),
            // These fixtures isolate the principal-scoped contract. Live
            // dual-scope admission is exercised by mesh_invocations tests.
            transport_idempotency: None,
        }
    }

    fn successful_invocation() -> InvocationTerminal {
        InvocationTerminal {
            outcome: InvocationOutcome::Succeeded,
            receipt_id: Some("receipt-1".to_string()),
            duration_ms: 17,
            http_status: 200,
        }
    }

    #[test]
    fn invocation_finalization_legacy_fields_do_not_invent_completion() {
        let legacy: InvocationFinalization = serde_json::from_value(serde_json::json!({
            "budget_recorded": true,
            "receipt_recorded": true,
            "audit_event_id": "legacy-audit",
            "sampling_completed": true,
            "response_http_status": 200,
        }))
        .unwrap();
        assert!(!legacy.budget_finalized);
        assert_eq!(legacy.response_status, None);
    }

    #[fcp_async_core::runtime::test]
    async fn invocation_finalization_retains_exact_envelope_and_budget_decision() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("final-envelope.json");
        let store = HostAdminStateStore::with_state_path(path.clone()).unwrap();
        let ticket = store
            .admit_invocation(invocation_admission("enriched-source"))
            .await
            .unwrap();
        store
            .finish_invocation(&ticket, successful_invocation())
            .await
            .unwrap();
        // A known source success can yield a connector-error final envelope.
        // No configured budget is a completed decision, not a recorded debit.
        let finalization = InvocationFinalization {
            budget_finalized: true,
            receipt_recorded: true,
            audit_event_id: Some("audit-enriched-source".to_owned()),
            sampling_operation_id: Some("sampling-child".to_owned()),
            sampling_completed: Some(true),
            response_http_status: Some(200),
            response_status: Some(fcp_kernel::InvokeStatus::Error),
            ..Default::default()
        };
        store
            .record_invocation_finalization(&ticket, finalization.clone())
            .await
            .unwrap();
        // Partial repeat writes cannot erase the completed budget decision or
        // turn the final envelope into the source's successful observation.
        store
            .record_invocation_finalization(&ticket, InvocationFinalization::default())
            .await
            .unwrap();
        assert!(
            store
                .record_invocation_finalization(
                    &ticket,
                    InvocationFinalization {
                        response_status: Some(fcp_kernel::InvokeStatus::Ok),
                        ..Default::default()
                    },
                )
                .await
                .is_err()
        );
        let reopened = HostAdminStateStore::with_state_path(path).unwrap();
        let record = reopened
            .invocation_record(&ticket.operation_id, Some(ticket.attempt_id))
            .await
            .unwrap();
        assert_eq!(record.terminal, Some(successful_invocation()));
        assert_eq!(record.finalization, Some(finalization));
    }

    #[fcp_async_core::runtime::test]
    async fn invocation_finalization_rejects_envelope_without_resolved_response() {
        let store = HostAdminStateStore::new();
        let ticket = store
            .admit_invocation(invocation_admission("unfinished-response"))
            .await
            .unwrap();
        store
            .finish_invocation(&ticket, successful_invocation())
            .await
            .unwrap();
        for (http_status, sampling_completed) in
            [(None, None), (Some(502), None), (Some(200), Some(false))]
        {
            assert!(
                store
                    .record_invocation_finalization(
                        &ticket,
                        InvocationFinalization {
                            budget_finalized: true,
                            response_http_status: http_status,
                            response_status: Some(fcp_kernel::InvokeStatus::Ok),
                            sampling_completed,
                            ..Default::default()
                        },
                    )
                    .await
                    .is_err()
            );
            assert!(
                store
                    .invocation_record(&ticket.operation_id, Some(ticket.attempt_id))
                    .await
                    .unwrap()
                    .finalization
                    .is_none(),
                "contradictory updates are rejected atomically"
            );
        }
    }

    #[test]
    fn invocation_idempotency_scope_digest_matches_admission_without_input_or_credentials() {
        let request = keyed_invocation_request("scope-only");
        let binding = InvocationIdempotency::from_request(&request, "owner")
            .unwrap()
            .unwrap();
        let scope = |principal: &str, key: &str| {
            InvocationIdempotency::scope_digest_for(
                &request.zone_id,
                principal,
                &request.connector_id,
                &request.operation,
                key,
            )
        };
        assert_eq!(
            scope("owner", request.idempotency_key.as_deref().unwrap()).unwrap(),
            binding.scope_digest,
        );
        assert_ne!(
            scope("other", request.idempotency_key.as_deref().unwrap()).unwrap(),
            binding.scope_digest,
        );
        assert_ne!(scope("owner", "another-key").unwrap(), binding.scope_digest,);
        assert!(scope("", "key").is_err());
        assert!(scope("owner\nspoofed", "key").is_err());
        assert!(scope("owner", &"x".repeat(fcp_core::MAX_IDEMPOTENCY_KEY_LEN + 1)).is_err());
        assert!(scope("owner", &"x".repeat(fcp_core::MAX_IDEMPOTENCY_KEY_LEN)).is_ok());
    }

    #[test]
    fn invocation_idempotency_fingerprint_is_canonical_and_excludes_attempt_metadata() {
        let mut request = keyed_invocation_request("original");
        request.context = Some(fcp_kernel::InvokeContext {
            locale: Some("en-US".to_string()),
            pagination: Some(serde_json::json!({ "cursor": "page-2", "limit": 5 })),
            trace_id: Some("first-trace".to_string()),
            request_tags: HashMap::from([
                ("routing.region".to_string(), "us".to_string()),
                ("routing.pool".to_string(), "primary".to_string()),
            ]),
        });
        let mut provenance = fcp_core::Provenance::new(fcp_core::ZoneId::work());
        provenance.elevated = true;
        provenance.elevation_token = Some("first-elevation-token".to_string());
        request.provenance = Some(provenance);
        let original = InvocationIdempotency::from_request(&request, "owner")
            .unwrap()
            .unwrap();

        let mut retry = request.clone();
        retry.id = fcp_kernel::RequestId::new("retry");
        retry.input =
            serde_json::from_str(r#"{"count":1,"message":"private invocation input"}"#).unwrap();
        retry.capability_token = CapabilityToken::test_token();
        retry.deadline_ms = Some(1234);
        retry.lease_seq = Some(9001);
        retry.correlation_id = Some(fcp_core::CorrelationId::new());
        let context = retry.context.as_mut().unwrap();
        context.trace_id = Some("second-trace".to_string());
        context.pagination =
            Some(serde_json::from_str(r#"{"limit":5,"cursor":"page-2"}"#).unwrap());
        context.request_tags = HashMap::from([
            ("routing.pool".to_string(), "primary".to_string()),
            ("routing.region".to_string(), "us".to_string()),
            (
                "fcp.host.parent_request_id".to_string(),
                "new-parent-attempt".to_string(),
            ),
        ]);
        retry.provenance.as_mut().unwrap().elevation_token =
            Some("renewed-elevation-token".to_string());
        assert_eq!(
            InvocationIdempotency::from_request(&retry, "owner")
                .unwrap()
                .unwrap(),
            original,
        );

        let metadata = serde_json::to_string(&keyed_invocation_admission(&retry, "owner")).unwrap();
        for private_value in [
            "private-idempotency-key",
            "private invocation input",
            "renewed-elevation-token",
            "capability_token",
        ] {
            assert!(!metadata.contains(private_value));
        }
        let mut plain = keyed_invocation_request("plain");
        let plain_binding = InvocationIdempotency::from_request(&plain, "owner").unwrap();
        plain.context = Some(fcp_kernel::InvokeContext::default());
        assert_eq!(
            InvocationIdempotency::from_request(&plain, "owner").unwrap(),
            plain_binding,
            "absent and empty effect contexts are equivalent",
        );
        plain.idempotency_key = None;
        assert!(
            InvocationIdempotency::from_request(&plain, "owner")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn invocation_idempotency_fingerprint_binds_effects_and_authorized_scope() {
        let original_request = keyed_invocation_request("original");
        let original = InvocationIdempotency::from_request(&original_request, "owner")
            .unwrap()
            .unwrap();
        let mut changed_effects = Vec::new();

        let mut input = original_request.clone();
        input.input["count"] = serde_json::json!(2);
        changed_effects.push(input);
        let mut locale = original_request.clone();
        locale.context = Some(fcp_kernel::InvokeContext {
            locale: Some("fr-FR".to_string()),
            ..Default::default()
        });
        changed_effects.push(locale);
        let mut pagination = original_request.clone();
        pagination.context = Some(fcp_kernel::InvokeContext {
            pagination: Some(serde_json::json!({ "cursor": "another-page" })),
            ..Default::default()
        });
        changed_effects.push(pagination);
        let mut routing = original_request.clone();
        routing.context = Some(fcp_kernel::InvokeContext {
            request_tags: HashMap::from([("routing.region".to_string(), "eu".to_string())]),
            ..Default::default()
        });
        changed_effects.push(routing);
        let mut provenance = original_request.clone();
        provenance.provenance = Some(fcp_core::Provenance::tainted(fcp_core::ZoneId::work()));
        changed_effects.push(provenance);
        for changed in changed_effects {
            let binding = InvocationIdempotency::from_request(&changed, "owner")
                .unwrap()
                .unwrap();
            assert_eq!(binding.scope_digest, original.scope_digest);
            assert_ne!(binding.effect_digest, original.effect_digest);
        }

        let mut changed_scopes = Vec::new();
        let mut zone = original_request.clone();
        zone.zone_id = fcp_core::ZoneId::private();
        changed_scopes.push(zone);
        let mut connector = original_request.clone();
        connector.connector_id = secondary_connector_id();
        changed_scopes.push(connector);
        let mut operation = original_request.clone();
        operation.operation = OperationId::from_static("update");
        changed_scopes.push(operation);
        let mut key = original_request.clone();
        key.idempotency_key = Some("another-key".to_string());
        changed_scopes.push(key);
        for changed in changed_scopes {
            let binding = InvocationIdempotency::from_request(&changed, "owner")
                .unwrap()
                .unwrap();
            assert_ne!(binding.scope_digest, original.scope_digest);
            assert_eq!(binding.effect_digest, original.effect_digest);
        }
        let other_principal = InvocationIdempotency::from_request(&original_request, "other-owner")
            .unwrap()
            .unwrap();
        assert_ne!(other_principal.scope_digest, original.scope_digest);
        assert_eq!(other_principal.effect_digest, original.effect_digest);

        let mut oversized = original_request;
        oversized.idempotency_key = Some("x".repeat(fcp_core::MAX_IDEMPOTENCY_KEY_LEN + 1));
        assert!(InvocationIdempotency::from_request(&oversized, "owner").is_err());
    }

    #[fcp_async_core::runtime::test]
    async fn invocation_idempotency_reservation_is_atomic_across_request_ids() {
        let store = HostAdminStateStore::new();
        let first_request = keyed_invocation_request("first");
        let mut second_request = first_request.clone();
        second_request.id = fcp_kernel::RequestId::new("second");
        let (first, second) = futures_util::future::join(
            store.admit_invocation(keyed_invocation_admission(&first_request, "owner")),
            store.admit_invocation(keyed_invocation_admission(&second_request, "owner")),
        )
        .await;
        let (ticket, rejected) = match (first, second) {
            (Ok(ticket), Err(error)) | (Err(error), Ok(ticket)) => (ticket, error),
            other => panic!("one scoped-key admission must win: {other:?}"),
        };
        let message = rejected.to_string();
        assert!(message.contains(&format!("operation_id={:?}", ticket.operation_id)));
        assert!(message.contains(&format!("attempt_id={}", ticket.attempt_id)));
        assert!(!message.contains("private-idempotency-key"));
        assert_eq!(store.state.read().await.invocations.len(), 1);

        store
            .finish_invocation(&ticket, successful_invocation())
            .await
            .unwrap();
        let mut retry = first_request;
        retry.id = fcp_kernel::RequestId::new("third");
        assert!(
            store
                .admit_invocation(keyed_invocation_admission(&retry, "owner"))
                .await
                .is_err(),
            "a definite source response does not release unfinished finalization",
        );
    }

    #[fcp_async_core::runtime::test]
    async fn invocation_idempotency_survives_restart_and_returns_original_ticket() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("keyed-invocations.json");
        let store = HostAdminStateStore::with_state_path(path.clone()).unwrap();
        let request = keyed_invocation_request("before-restart");
        let ticket = store
            .admit_invocation(keyed_invocation_admission(&request, "owner"))
            .await
            .unwrap();
        let encoded = std::fs::read_to_string(&path).unwrap();
        assert!(!encoded.contains("private-idempotency-key"));
        assert!(!encoded.contains("private invocation input"));
        drop(store);

        let reopened = HostAdminStateStore::with_state_path(path).unwrap();
        let mut retry = request;
        retry.id = fcp_kernel::RequestId::new("after-restart");
        let error = reopened
            .admit_invocation(keyed_invocation_admission(&retry, "owner"))
            .await
            .expect_err("a fresh request ID cannot repeat an unknown effect");
        assert!(
            error
                .to_string()
                .contains("operation_id=\"before-restart\"")
        );
        assert!(
            error
                .to_string()
                .contains(&format!("attempt_id={}", ticket.attempt_id))
        );
        assert!(
            reopened
                .invocation_record("after-restart", None)
                .await
                .is_none()
        );
        let record = reopened
            .invocation_record("before-restart", None)
            .await
            .unwrap();
        assert_eq!(record.ticket, ticket);
        assert_eq!(
            record.terminal.unwrap().outcome,
            InvocationOutcome::OutcomeUnknown
        );
        assert!(record.admission.idempotency.is_some());
    }

    #[fcp_async_core::runtime::test]
    async fn invocation_idempotency_refuses_reexecution_after_success_without_releasing_output() {
        let store = HostAdminStateStore::new();
        let request = keyed_invocation_request("original");
        let ticket = store
            .admit_invocation(keyed_invocation_admission(&request, "owner"))
            .await
            .unwrap();
        store
            .finish_invocation(&ticket, successful_invocation())
            .await
            .unwrap();
        store
            .record_invocation_finalization(
                &ticket,
                InvocationFinalization {
                    response_http_status: Some(200),
                    ..Default::default()
                },
            )
            .await
            .unwrap();

        let mut changed = request.clone();
        changed.id = fcp_kernel::RequestId::new("changed-input");
        changed.input["count"] = serde_json::json!(2);
        let error = store
            .admit_invocation(keyed_invocation_admission(&changed, "owner"))
            .await
            .expect_err("retained key is still bound to original effects");
        assert!(error.to_string().contains("different invocation effects"));
        assert!(error.to_string().contains("operation_id=\"original\""));
        assert!(
            error
                .to_string()
                .contains(&format!("attempt_id={}", ticket.attempt_id))
        );
        assert!(
            store
                .invocation_record("changed-input", None)
                .await
                .is_none()
        );

        let mut same = request;
        same.id = fcp_kernel::RequestId::new("completed-reuse");
        let refusal = store
            .admit_invocation(keyed_invocation_admission(&same, "owner"))
            .await
            .expect_err("a completed key cannot dispatch the same effect again");
        assert!(matches!(refusal, HostError::PreflightFailed(_)));
        let message = refusal.to_string();
        assert!(message.contains("already succeeded"));
        assert!(message.contains("operation_id=\"original\""));
        assert!(message.contains(&format!("attempt_id={}", ticket.attempt_id)));
        assert!(!message.contains("private-idempotency-key"));
        assert!(!message.contains("private invocation input"));
        assert!(
            store
                .invocation_record("completed-reuse", None)
                .await
                .is_none(),
            "refusal must not allocate another attempt",
        );
        same.idempotency_key = Some("independent-effect".to_owned());
        let next = store
            .admit_invocation(keyed_invocation_admission(&same, "owner"))
            .await
            .unwrap();
        assert_eq!(next.attempt_id, ticket.attempt_id + 1);
    }

    #[fcp_async_core::runtime::test]
    async fn invocation_idempotency_admission_is_scoped_to_verified_authority_and_operation() {
        let store = HostAdminStateStore::new();
        let request = keyed_invocation_request("original");
        store
            .admit_invocation(keyed_invocation_admission(&request, "owner"))
            .await
            .unwrap();
        let mut scopes = Vec::new();
        let mut principal = request.clone();
        principal.id = fcp_kernel::RequestId::new("another-principal");
        scopes.push((principal, "another-owner"));
        let mut zone = request.clone();
        zone.id = fcp_kernel::RequestId::new("another-zone");
        zone.zone_id = fcp_core::ZoneId::private();
        scopes.push((zone, "owner"));
        let mut connector = request.clone();
        connector.id = fcp_kernel::RequestId::new("another-connector");
        connector.connector_id = secondary_connector_id();
        scopes.push((connector, "owner"));
        let mut operation = request.clone();
        operation.id = fcp_kernel::RequestId::new("another-operation");
        operation.operation = OperationId::from_static("update");
        scopes.push((operation, "owner"));
        for (scoped, principal) in scopes {
            store
                .admit_invocation(keyed_invocation_admission(&scoped, principal))
                .await
                .expect("independent authorized scope must remain usable");
        }
        assert_eq!(store.state.read().await.invocations.len(), 5);
        let mut same_scope = request;
        same_scope.id = fcp_kernel::RequestId::new("duplicate");
        assert!(
            store
                .admit_invocation(keyed_invocation_admission(&same_scope, "owner"))
                .await
                .is_err()
        );
    }

    #[fcp_async_core::runtime::test]
    async fn invocation_idempotency_keeps_ambiguous_sampling_fenced_after_restart() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("sampling-key.json");
        let store = HostAdminStateStore::with_state_path(path.clone()).unwrap();
        let request = keyed_invocation_request("sampling-source");
        let ticket = store
            .admit_invocation(keyed_invocation_admission(&request, "owner"))
            .await
            .unwrap();
        store
            .finish_invocation(&ticket, successful_invocation())
            .await
            .unwrap();
        store
            .record_invocation_finalization(
                &ticket,
                InvocationFinalization {
                    sampling_operation_id: Some("unknown-child".to_string()),
                    sampling_completed: Some(false),
                    response_http_status: Some(502),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        drop(store);

        let reopened = HostAdminStateStore::with_state_path(path).unwrap();
        let mut retry = request;
        retry.id = fcp_kernel::RequestId::new("sampling-retry");
        let error = reopened
            .admit_invocation(keyed_invocation_admission(&retry, "owner"))
            .await
            .expect_err("a final HTTP error cannot release an ambiguous sampling child");
        assert!(
            error
                .to_string()
                .contains("operation_id=\"sampling-source\"")
        );
        assert!(
            error
                .to_string()
                .contains(&format!("attempt_id={}", ticket.attempt_id))
        );
        assert!(
            reopened
                .invocation_record("sampling-retry", None)
                .await
                .is_none()
        );
    }

    #[fcp_async_core::runtime::test]
    async fn invocation_idempotency_rejects_malformed_and_conflicting_persisted_bindings() {
        let store = HostAdminStateStore::new();
        let request = keyed_invocation_request("original");
        let mut malformed = keyed_invocation_admission(&request, "owner");
        malformed.idempotency.as_mut().unwrap().scope_digest = "not-a-digest".to_string();
        assert!(store.admit_invocation(malformed).await.is_err());
        assert!(store.state.read().await.invocations.is_empty());

        let ticket = store
            .admit_invocation(keyed_invocation_admission(&request, "owner"))
            .await
            .unwrap();
        let pristine = store.state.read().await.clone();
        let mut malformed_snapshot = pristine.clone();
        malformed_snapshot.invocations[0]
            .admission
            .idempotency
            .as_mut()
            .unwrap()
            .effect_digest = "F".repeat(64);
        assert!(
            malformed_snapshot
                .recover_invocations_after_restart(Utc::now())
                .is_err()
        );

        let mut overlapping = pristine.clone();
        let mut extra = overlapping.invocations[0].clone();
        extra.ticket.operation_id = "duplicate".to_string();
        extra.admission.operation_id = "duplicate".to_string();
        extra.ticket.attempt_id = ticket.attempt_id + 1;
        overlapping.invocations.push(extra);
        overlapping.next_invocation_attempt_id += 1;
        assert!(
            overlapping
                .recover_invocations_after_restart(Utc::now())
                .is_err(),
            "restart must not accept two unresolved claims for one key",
        );

        let mut conflicting = pristine;
        let mut extra = conflicting.invocations[0].clone();
        extra.ticket.operation_id = "changed".to_string();
        extra.admission.operation_id = "changed".to_string();
        extra.ticket.attempt_id = ticket.attempt_id + 1;
        extra.admission.idempotency.as_mut().unwrap().effect_digest = "a".repeat(64);
        extra.terminal = Some(successful_invocation());
        extra.finalization = Some(InvocationFinalization {
            response_http_status: Some(200),
            ..Default::default()
        });
        conflicting.invocations.push(extra);
        conflicting.next_invocation_attempt_id += 1;
        assert!(
            conflicting
                .recover_invocations_after_restart(Utc::now())
                .is_err(),
            "even finalized retained records must agree on the key's effect binding",
        );
    }

    #[fcp_async_core::runtime::test]
    async fn invocation_attempts_reject_overlap_and_preserve_old_finalization_identity() {
        let store = HostAdminStateStore::new();
        let first = store
            .admit_invocation(invocation_admission("op"))
            .await
            .unwrap();
        assert!(
            store
                .admit_invocation(invocation_admission("op"))
                .await
                .is_err()
        );
        store
            .finish_invocation(&first, successful_invocation())
            .await
            .unwrap();
        // Repeating an identical terminal observation is idempotent.
        store
            .finish_invocation(&first, successful_invocation())
            .await
            .unwrap();
        assert!(
            store
                .admit_invocation(invocation_admission("op"))
                .await
                .is_err(),
            "a source response alone must not release unfinished sampling or finalization",
        );
        store
            .record_invocation_finalization(
                &first,
                InvocationFinalization {
                    response_http_status: Some(200),
                    ..InvocationFinalization::default()
                },
            )
            .await
            .unwrap();
        let second = store
            .admit_invocation(invocation_admission("op"))
            .await
            .unwrap();
        assert!(second.attempt_id > first.attempt_id);
        store
            .record_invocation_finalization(
                &first,
                InvocationFinalization {
                    budget_recorded: true,
                    budget_finalized: true,
                    receipt_recorded: true,
                    audit_event_id: Some("audit-1".to_string()),
                    sampling_operation_id: None,
                    sampling_completed: None,
                    response_http_status: Some(200),
                    response_status: Some(fcp_kernel::InvokeStatus::Ok),
                },
            )
            .await
            .unwrap();
        let latest = store.invocation_record("op", None).await.unwrap();
        assert_eq!(latest.ticket, second);
        assert!(latest.terminal.is_none());
        assert!(latest.finalization.is_none());
        assert!(!latest.durable);
        let previous = store
            .invocation_record("op", Some(first.attempt_id))
            .await
            .unwrap();
        assert!(previous.finalization.unwrap().budget_recorded);
        assert!(
            store
                .record_invocation_finalization(&second, InvocationFinalization::default())
                .await
                .is_err()
        );
        let wrong_ticket = InvocationTicket {
            operation_id: "different".to_string(),
            attempt_id: second.attempt_id,
        };
        assert!(
            store
                .finish_invocation(&wrong_ticket, successful_invocation())
                .await
                .is_err()
        );
    }

    #[fcp_async_core::runtime::test]
    async fn invocation_restart_marks_unfinished_work_unknown_without_replaying() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested").join("state.json");
        let store = HostAdminStateStore::with_state_path(path.clone()).unwrap();
        let interrupted = store
            .admit_invocation(invocation_admission("interrupted"))
            .await
            .unwrap();
        let completed = store
            .admit_invocation(invocation_admission("completed"))
            .await
            .unwrap();
        store
            .finish_invocation(&completed, successful_invocation())
            .await
            .unwrap();
        drop(store);

        let reopened = HostAdminStateStore::with_state_path(path.clone()).unwrap();
        let unknown = reopened
            .invocation_record("interrupted", None)
            .await
            .unwrap();
        assert_eq!(unknown.ticket, interrupted);
        assert_eq!(
            unknown.terminal.unwrap().outcome,
            InvocationOutcome::OutcomeUnknown
        );
        assert_eq!(unknown.durable, cfg!(unix));
        assert!(unknown.finalization.is_none());
        assert!(
            reopened
                .admit_invocation(invocation_admission("interrupted"))
                .await
                .is_err()
        );
        let known = reopened.invocation_record("completed", None).await.unwrap();
        assert_eq!(known.terminal, Some(successful_invocation()));
        assert!(
            known.finalization.is_none(),
            "restart must not invent completed audit work"
        );
        assert!(
            reopened
                .admit_invocation(invocation_admission("completed"))
                .await
                .is_err(),
            "a known source outcome does not prove its enrichment and finalization completed",
        );
        let next = reopened
            .admit_invocation(invocation_admission("new"))
            .await
            .unwrap();
        assert!(next.attempt_id > completed.attempt_id);
        drop(reopened);

        // The recovery classification itself is persisted.
        let again = HostAdminStateStore::with_state_path(path).unwrap();
        assert_eq!(
            again
                .invocation_record("interrupted", None)
                .await
                .unwrap()
                .terminal
                .unwrap()
                .outcome,
            InvocationOutcome::OutcomeUnknown
        );
        assert!(
            again
                .admit_invocation(invocation_admission("interrupted"))
                .await
                .is_err()
        );
    }

    #[fcp_async_core::runtime::test]
    async fn invocation_unknown_and_conflicting_observations_never_authorize_reuse() {
        let store = HostAdminStateStore::new();
        let ticket = store
            .admit_invocation(invocation_admission("uncertain"))
            .await
            .unwrap();
        let unknown = InvocationTerminal {
            outcome: InvocationOutcome::OutcomeUnknown,
            receipt_id: None,
            duration_ms: 60_000,
            http_status: 504,
        };
        store
            .finish_invocation(&ticket, unknown.clone())
            .await
            .unwrap();
        assert!(
            store
                .admit_invocation(invocation_admission("uncertain"))
                .await
                .is_err()
        );
        assert!(
            store
                .finish_invocation(&ticket, successful_invocation())
                .await
                .is_err()
        );
        assert_eq!(
            store
                .invocation_record("uncertain", None)
                .await
                .unwrap()
                .terminal,
            Some(unknown)
        );
        // Semantic rejection must not fence unrelated new work.
        assert!(
            store
                .admit_invocation(invocation_admission("independent"))
                .await
                .is_ok()
        );
    }

    #[fcp_async_core::runtime::test]
    async fn invocation_finalization_keeps_source_success_when_sampling_fails() {
        let store = HostAdminStateStore::new();
        let ticket = store
            .admit_invocation(invocation_admission("source"))
            .await
            .unwrap();
        store
            .finish_invocation(&ticket, successful_invocation())
            .await
            .unwrap();
        store
            .record_invocation_finalization(
                &ticket,
                InvocationFinalization {
                    budget_recorded: true,
                    budget_finalized: true,
                    receipt_recorded: false,
                    audit_event_id: Some("audit-source".to_string()),
                    sampling_operation_id: None,
                    sampling_completed: None,
                    response_http_status: None,
                    response_status: None,
                },
            )
            .await
            .unwrap();
        store
            .record_invocation_finalization(
                &ticket,
                InvocationFinalization {
                    receipt_recorded: true,
                    sampling_completed: Some(false),
                    response_http_status: Some(502),
                    ..InvocationFinalization::default()
                },
            )
            .await
            .unwrap();
        let record = store.invocation_record("source", None).await.unwrap();
        assert_eq!(record.terminal, Some(successful_invocation()));
        let finalization = record.finalization.unwrap();
        assert!(finalization.budget_recorded);
        assert!(finalization.receipt_recorded);
        assert_eq!(finalization.audit_event_id.as_deref(), Some("audit-source"));
        assert_eq!(finalization.sampling_completed, Some(false));
        assert_eq!(finalization.response_http_status, Some(502));
        assert!(
            store
                .record_invocation_finalization(
                    &ticket,
                    InvocationFinalization {
                        audit_event_id: Some("unrelated".to_string()),
                        ..InvocationFinalization::default()
                    },
                )
                .await
                .is_err()
        );
        assert_eq!(
            store
                .invocation_record("source", None)
                .await
                .unwrap()
                .finalization,
            Some(finalization)
        );
        assert!(
            store
                .admit_invocation(invocation_admission("source"))
                .await
                .is_err(),
            "a final HTTP error does not resolve an ambiguous sampling child",
        );
    }

    #[fcp_async_core::runtime::test]
    async fn invocation_sampling_link_is_immutable_and_survives_restart() {
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("linked-invocations.json");
        let store = HostAdminStateStore::with_state_path(state_path.clone()).unwrap();
        let ticket = store
            .admit_invocation(invocation_admission("parent"))
            .await
            .unwrap();
        store
            .finish_invocation(&ticket, successful_invocation())
            .await
            .unwrap();

        for child_id in [
            String::new(),
            "parent".to_string(),
            "child\ninvalid".to_string(),
            "x".repeat(MAX_INVOCATION_METADATA_BYTES + 1),
        ] {
            assert!(
                store
                    .record_invocation_finalization(
                        &ticket,
                        InvocationFinalization {
                            sampling_operation_id: Some(child_id),
                            sampling_completed: Some(false),
                            ..InvocationFinalization::default()
                        },
                    )
                    .await
                    .is_err()
            );
        }
        assert!(
            store
                .invocation_record("parent", None)
                .await
                .unwrap()
                .finalization
                .is_none()
        );

        store
            .record_invocation_finalization(
                &ticket,
                InvocationFinalization {
                    sampling_operation_id: Some("planned-child".to_string()),
                    sampling_completed: Some(false),
                    ..InvocationFinalization::default()
                },
            )
            .await
            .unwrap();
        assert!(
            store
                .record_invocation_finalization(
                    &ticket,
                    InvocationFinalization {
                        sampling_operation_id: Some("unrelated-child".to_string()),
                        sampling_completed: Some(true),
                        ..InvocationFinalization::default()
                    },
                )
                .await
                .is_err()
        );
        store
            .record_invocation_finalization(
                &ticket,
                InvocationFinalization {
                    budget_recorded: true,
                    ..InvocationFinalization::default()
                },
            )
            .await
            .unwrap();

        let reopened = HostAdminStateStore::with_state_path(state_path).unwrap();
        let record = reopened.invocation_record("parent", None).await.unwrap();
        let finalization = record.finalization.unwrap();
        assert_eq!(
            finalization.sampling_operation_id.as_deref(),
            Some("planned-child")
        );
        assert_eq!(finalization.sampling_completed, Some(false));
        assert!(finalization.budget_recorded);
        assert_eq!(finalization.response_http_status, None);
        assert!(
            reopened
                .admit_invocation(invocation_admission("parent"))
                .await
                .is_err()
        );
        assert!(
            reopened
                .admit_invocation(invocation_admission("independent"))
                .await
                .is_ok(),
            "semantic link rejections must not fence unrelated durable admission"
        );
    }

    #[fcp_async_core::runtime::test]
    async fn invocation_persistence_failure_does_not_admit_and_fences_later_writes() {
        let dir = tempfile::tempdir().unwrap();
        let obstruction = dir.path().join("not-a-directory");
        std::fs::write(&obstruction, b"occupied").unwrap();
        let mut store =
            HostAdminStateStore::with_state_path(obstruction.join("state.json")).unwrap();
        let blocked = keyed_invocation_request("blocked");
        assert!(
            store
                .admit_invocation(keyed_invocation_admission(&blocked, "owner"))
                .await
                .is_err()
        );
        assert!(store.invocation_record("blocked", None).await.is_none());
        assert_eq!(store.state.read().await.next_invocation_attempt_id, 1);

        // Even after the path is made writable, the same store cannot publish
        // an older RAM image over a possibly committed snapshot.
        let repaired_path = dir.path().join("reopened.json");
        store.state_path = Some(repaired_path.clone());
        assert!(
            store
                .admit_invocation(invocation_admission("still-blocked"))
                .await
                .is_err()
        );
        let reopened = HostAdminStateStore::with_state_path(repaired_path).unwrap();
        assert!(
            reopened
                .admit_invocation(invocation_admission("fresh"))
                .await
                .is_ok()
        );
    }

    #[fcp_async_core::runtime::test]
    async fn connector_execution_fence_retains_disable_across_reenable() {
        let store = HostAdminStateStore::new();
        let connector_id = ConnectorId::from_static("fcp.test:fence:1.0.0");
        let unrelated = ConnectorId::from_static("fcp.other:fence:1.0.0");
        store
            .set_desired_state(&connector_id, DesiredRuntimeState::Enabled, None)
            .await
            .unwrap();
        let admitted = store
            .connector_execution_fence(&connector_id)
            .await
            .unwrap();
        let other_admitted = store.connector_execution_fence(&unrelated).await.unwrap();
        store
            .set_desired_state(&unrelated, DesiredRuntimeState::Enabled, None)
            .await
            .unwrap();
        assert!(
            admitted.is_current(),
            "another connector cannot retire this admission"
        );
        assert!(!other_admitted.is_current());
        let other_admitted = store.connector_execution_fence(&unrelated).await.unwrap();
        store
            .set_desired_state(&connector_id, DesiredRuntimeState::Disabled, None)
            .await
            .unwrap();
        assert!(!admitted.is_current());
        assert!(other_admitted.is_current());
        assert!(
            store
                .connector_execution_fence(&connector_id)
                .await
                .is_err()
        );
        store
            .set_desired_state(&connector_id, DesiredRuntimeState::Enabled, None)
            .await
            .unwrap();
        assert!(
            admitted.require_current().is_err(),
            "reenabling cannot revive old queued work"
        );
        assert!(
            store
                .connector_execution_fence(&connector_id)
                .await
                .unwrap()
                .is_current()
        );
        assert!(other_admitted.is_current());
    }

    #[fcp_async_core::runtime::test]
    async fn connector_execution_fence_rollout_save_cannot_lift_operator_shutdown_intent() {
        for lifecycle_state in [LifecycleState::Canary, LifecycleState::Production] {
            for desired in [
                DesiredRuntimeState::Disabled,
                DesiredRuntimeState::Uninstalled,
            ] {
                let store = HostAdminStateStore::new();
                let connector_id = connector_id();
                let mut record = LifecycleRecord::new(connector_id.clone(), Version::new(1, 0, 0));
                record
                    .transition(
                        LifecycleState::Installing,
                        TransitionReason::InstallComplete,
                    )
                    .unwrap();
                record
                    .transition(
                        LifecycleState::Canary,
                        TransitionReason::NewVersion {
                            from_version: "0.9.0".to_string(),
                            to_version: "1.0.0".to_string(),
                        },
                    )
                    .unwrap();
                if lifecycle_state == LifecycleState::Production {
                    record
                        .transition(
                            LifecycleState::Production,
                            TransitionReason::ManualPromotion,
                        )
                        .unwrap();
                }
                store.save(&record).await.unwrap();
                let admitted = store
                    .connector_execution_fence(&connector_id)
                    .await
                    .unwrap();
                // A controller can retain this record across self-check IO.
                // Its later observation must not undo the operator's decision.
                store
                    .set_desired_state(&connector_id, desired, None)
                    .await
                    .unwrap();
                store.save(&record).await.unwrap();
                assert_eq!(
                    store
                        .connector_state(&connector_id)
                        .await
                        .unwrap()
                        .desired_state,
                    desired
                );
                assert!(!admitted.is_current());
                assert!(
                    store
                        .connector_execution_fence(&connector_id)
                        .await
                        .is_err()
                );
                store
                    .execute_lifecycle_transition(
                        &connector_id,
                        &LifecycleTransitionRequest {
                            action: LifecycleAction::Enable,
                            reason: None,
                            initiated_by: None,
                            dry_run: false,
                        },
                    )
                    .await
                    .unwrap();
                assert!(
                    store
                        .connector_execution_fence(&connector_id)
                        .await
                        .unwrap()
                        .is_current()
                );
                assert!(!admitted.is_current());
            }
        }
    }

    #[fcp_async_core::runtime::test]
    async fn connector_execution_fence_reloads_persisted_disabled_and_uninstalled_states() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("admin-state.json");
        let connector_id = ConnectorId::from_static("fcp.test:fence:1.0.0");
        for desired in [
            DesiredRuntimeState::Disabled,
            DesiredRuntimeState::Uninstalled,
        ] {
            let store = HostAdminStateStore::with_state_path(path.clone()).unwrap();
            store
                .set_desired_state(&connector_id, desired, None)
                .await
                .unwrap();
            drop(store);
            let restored = HostAdminStateStore::with_state_path(path.clone()).unwrap();
            assert!(
                restored
                    .connector_execution_fence(&connector_id)
                    .await
                    .is_err()
            );
            // Reconciliation observes a running process without silently
            // undoing the persisted operator decision.
            restored
                .reconcile_registered_connectors(&[connector_summary(
                    connector_id.clone(),
                    true,
                    ConnectorHealth::healthy(),
                )])
                .await
                .unwrap();
            assert!(
                restored
                    .connector_execution_fence(&connector_id)
                    .await
                    .is_err()
            );
        }
    }

    #[fcp_async_core::runtime::test]
    async fn connector_execution_fence_dry_run_preserves_authority_and_observation() {
        let store = HostAdminStateStore::new();
        let connector_id = ConnectorId::from_static("fcp.test:fence:1.0.0");
        store
            .reconcile_registered_connectors(&[connector_summary(
                connector_id.clone(),
                true,
                ConnectorHealth::healthy(),
            )])
            .await
            .unwrap();
        let admitted = store
            .connector_execution_fence(&connector_id)
            .await
            .unwrap();
        let mut request = LifecycleTransitionRequest {
            action: LifecycleAction::Disable,
            reason: Some("maintenance".to_string()),
            initiated_by: None,
            dry_run: true,
        };
        let before = store.connector_status(&connector_id).await.unwrap();
        let preview = store
            .execute_lifecycle_transition(&connector_id, &request)
            .await
            .unwrap();
        assert!(preview.dry_run);
        assert!(admitted.is_current());
        request.dry_run = false;
        let response = store
            .execute_lifecycle_transition(&connector_id, &request)
            .await
            .unwrap();
        assert!(!admitted.is_current());
        assert_eq!(
            response.current_desired_state,
            DesiredRuntimeState::Disabled
        );
        let after = store.connector_status(&connector_id).await.unwrap();
        assert_eq!(
            after.observed_state, before.observed_state,
            "admission fencing is not evidence that the process stopped"
        );
    }

    #[fcp_async_core::runtime::test]
    async fn connector_execution_fence_refuses_uncertain_persistence_for_existing_and_new_work() {
        let directory = tempfile::tempdir().unwrap();
        let obstruction = directory.path().join("not-a-directory");
        std::fs::write(&obstruction, b"preserve this obstruction").unwrap();
        let mut store = HostAdminStateStore::new();
        let connector_id = ConnectorId::from_static("fcp.test:fence:1.0.0");
        let admitted = store
            .connector_execution_fence(&connector_id)
            .await
            .unwrap();
        let other = ConnectorId::from_static("fcp.other:fence:1.0.0");
        let other_admitted = store.connector_execution_fence(&other).await.unwrap();
        store.state_path = Some(obstruction.join("state.json"));
        assert!(
            store
                .set_desired_state(&connector_id, DesiredRuntimeState::Disabled, None)
                .await
                .is_err()
        );
        assert!(admitted.require_current().is_err());
        assert!(other_admitted.require_current().is_err());
        assert!(
            store
                .connector_execution_fence(&connector_id)
                .await
                .is_err()
        );
        assert!(store.connector_execution_fence(&other).await.is_err());
        assert_eq!(
            std::fs::read(&obstruction).unwrap(),
            b"preserve this obstruction"
        );
    }

    #[fcp_async_core::runtime::test]
    async fn capability_revocation_fence_ignores_unrelated_writes_and_rejects_revocation() {
        let store = HostAdminStateStore::new();
        let admitted = store.capability_revocation_fence();
        let issued = store
            .issue_capability_token(&basic_issuance_request(), &test_signing_key())
            .await
            .unwrap();
        store
            .set_desired_state(
                &ConnectorId::from_static("fcp.test:fence:1.0.0"),
                DesiredRuntimeState::Enabled,
                None,
            )
            .await
            .unwrap();
        assert!(
            admitted.is_current(),
            "issuance and lifecycle bookkeeping are not revocations"
        );
        let result = store
            .revoke_token(&TokenRevocationRequest {
                token_id: issued.token_id.clone(),
                reason: Some("operator revoked".to_string()),
            })
            .await
            .unwrap();
        assert!(result.revoked);
        assert!(!admitted.is_current());
        assert!(admitted.require_current().is_err());
        assert!(store.capability_revocation_fence().is_current());
        let checked = store
            .verify_capability_token(&CapabilityTokenVerifyRequest {
                token_cbor_b64: issued.token_cbor_b64.unwrap(),
                operation_id: None,
                connector_id: None,
            })
            .await
            .unwrap();
        assert!(
            !checked.valid,
            "a fresh fence does not authorize a revoked token"
        );
    }

    #[fcp_async_core::runtime::test]
    async fn failed_token_revocation_fences_existing_and_future_dispatch_authority() {
        let directory = tempfile::tempdir().unwrap();
        let obstruction = directory.path().join("not-a-directory");
        std::fs::write(&obstruction, b"preserve this obstruction").unwrap();
        let mut store = HostAdminStateStore::new();
        let issued = store
            .issue_capability_token(&basic_issuance_request(), &test_signing_key())
            .await
            .unwrap();
        let admitted = store.capability_revocation_fence();
        store.state_path = Some(obstruction.join("state.json"));
        assert!(
            store
                .revoke_token(&TokenRevocationRequest {
                    token_id: issued.token_id,
                    reason: None,
                })
                .await
                .is_err()
        );
        assert!(!admitted.is_current());
        assert!(!store.capability_revocation_fence().is_current());
        assert_eq!(
            std::fs::read(&obstruction).unwrap(),
            b"preserve this obstruction"
        );
    }

    #[fcp_async_core::runtime::test]
    async fn invocation_admission_rejects_expiry_overflow_and_full_history() {
        let store = HostAdminStateStore::new();
        let mut expired = invocation_admission("expired");
        expired.deadline_at = Utc::now() - Duration::seconds(1);
        assert!(store.admit_invocation(expired).await.is_err());
        let mut invalid = invocation_admission("invalid");
        invalid.principal = "x".repeat(MAX_INVOCATION_METADATA_BYTES + 1);
        assert!(store.admit_invocation(invalid).await.is_err());
        {
            let mut snapshot = store.state.write().await;
            snapshot.next_invocation_attempt_id = u64::MAX;
        }
        assert!(
            store
                .admit_invocation(invocation_admission("overflow"))
                .await
                .is_err()
        );
        assert!(store.invocation_record("overflow", None).await.is_none());

        let full = HostAdminStateStore::new();
        let first = full
            .admit_invocation(invocation_admission("retained"))
            .await
            .unwrap();
        let record = full.invocation_record("retained", None).await.unwrap();
        {
            let mut snapshot = full.state.write().await;
            for index in 1..MAX_RETAINED_INVOCATIONS {
                let mut next = record.clone();
                next.ticket.operation_id = format!("retained-{index}");
                next.admission
                    .operation_id
                    .clone_from(&next.ticket.operation_id);
                next.ticket.attempt_id = u64::try_from(index).unwrap() + 1;
                snapshot.invocations.push(next);
            }
            snapshot.next_invocation_attempt_id =
                u64::try_from(MAX_RETAINED_INVOCATIONS).unwrap() + 1;
        }
        assert!(
            full.admit_invocation(invocation_admission("over-capacity"))
                .await
                .is_err()
        );
        assert_eq!(
            full.invocation_record("retained", None)
                .await
                .unwrap()
                .ticket,
            first
        );
        assert_eq!(
            full.state.read().await.invocations.len(),
            MAX_RETAINED_INVOCATIONS
        );
    }

    #[fcp_async_core::runtime::test]
    async fn invocation_history_reclaims_completed_attempts_but_keeps_uncertain_work() {
        let store = HostAdminStateStore::new();
        let request = keyed_invocation_request("uncertain");
        let uncertain = store
            .admit_invocation(keyed_invocation_admission(&request, "owner"))
            .await
            .unwrap();
        let template = store.invocation_record("uncertain", None).await.unwrap();
        {
            let mut snapshot = store.state.write().await;
            for index in 1..MAX_RETAINED_INVOCATIONS {
                let mut record = template.clone();
                record.ticket.operation_id = format!("completed-{index}");
                record
                    .admission
                    .operation_id
                    .clone_from(&record.ticket.operation_id);
                record.admission.idempotency = None;
                record.ticket.attempt_id = u64::try_from(index).unwrap() + 1;
                record.terminal = Some(successful_invocation());
                record.finished_at = Some(Utc::now());
                record.finalization = Some(InvocationFinalization {
                    budget_finalized: index >= 4,
                    budget_recorded: index == 3,
                    sampling_completed: (index == 1).then_some(false),
                    response_http_status: Some(if index == 1 { 502 } else { 200 }),
                    ..InvocationFinalization::default()
                });
                snapshot.invocations.push(record);
            }
            snapshot.next_invocation_attempt_id =
                u64::try_from(MAX_RETAINED_INVOCATIONS).unwrap() + 1;
        }
        let admitted = store
            .admit_invocation(invocation_admission("new"))
            .await
            .unwrap();
        assert!(admitted.attempt_id > u64::try_from(MAX_RETAINED_INVOCATIONS).unwrap());
        assert_eq!(
            store
                .invocation_record("uncertain", None)
                .await
                .unwrap()
                .ticket,
            uncertain
        );
        assert!(store.invocation_record("completed-1", None).await.is_some());
        assert!(store.invocation_record("completed-2", None).await.is_some());
        assert!(store.invocation_record("completed-3", None).await.is_none());
        assert!(store.invocation_record("completed-4", None).await.is_some());
        assert_eq!(
            store.state.read().await.invocations.len(),
            MAX_RETAINED_INVOCATIONS
        );
        let mut retry = request;
        retry.id = fcp_kernel::RequestId::new("fresh-id-under-pressure");
        assert!(
            store
                .admit_invocation(keyed_invocation_admission(&retry, "owner"))
                .await
                .is_err(),
            "history pressure cannot release an unresolved scoped key",
        );
        assert!(
            store
                .invocation_record("fresh-id-under-pressure", None)
                .await
                .is_none()
        );
        assert!(store.invocation_record("completed-3", None).await.is_some());
    }

    #[test]
    fn invocation_restart_rejects_corrupt_attempt_identity() {
        let mut snapshot = HostAdminStateSnapshot::default();
        snapshot.next_invocation_attempt_id = 2;
        snapshot.invocations.push(InvocationRecord {
            ticket: InvocationTicket {
                operation_id: "different".to_string(),
                attempt_id: 1,
            },
            admission: invocation_admission("original"),
            admitted_at: Utc::now(),
            terminal: None,
            finished_at: None,
            finalization: None,
            budget_requests_reserved: false,
            budget_usage_digest: None,
            capability_response: None,
            durable: true,
        });
        assert!(
            snapshot
                .recover_invocations_after_restart(Utc::now())
                .is_err()
        );
    }

    fn canonicalize_json(value: Value) -> Value {
        match value {
            Value::Array(values) => Value::Array(
                values
                    .into_iter()
                    .map(canonicalize_json)
                    .collect::<Vec<_>>(),
            ),
            Value::Object(map) => {
                let mut entries = map.into_iter().collect::<Vec<_>>();
                entries.sort_by(|(left, _), (right, _)| left.cmp(right));
                let mut canonical = serde_json::Map::new();
                for (key, value) in entries {
                    canonical.insert(key, canonicalize_json(value));
                }
                Value::Object(canonical)
            }
            other => other,
        }
    }

    fn scrub_json_pointer(snapshot: &mut Value, pointer: &str, replacement: &str) {
        *snapshot.pointer_mut(pointer).expect("pointer exists") = Value::String(replacement.into());
    }

    fn connector_id() -> ConnectorId {
        ConnectorId::from_static("fcp.test.admin-state:utility:1.0.0")
    }

    fn secondary_connector_id() -> ConnectorId {
        ConnectorId::from_static("fcp.test.admin-state-secondary:utility:1.0.0")
    }

    const fn lifecycle_action_target(action: LifecycleAction) -> DesiredRuntimeState {
        match action {
            LifecycleAction::Enable | LifecycleAction::Restart | LifecycleAction::Reload => {
                DesiredRuntimeState::Enabled
            }
            LifecycleAction::Disable => DesiredRuntimeState::Disabled,
            LifecycleAction::Uninstall => DesiredRuntimeState::Uninstalled,
            LifecycleAction::Promote => DesiredRuntimeState::Enabled,
        }
    }

    fn connector_summary(
        connector_id: ConnectorId,
        enabled: bool,
        health: ConnectorHealth,
    ) -> ConnectorSummary {
        ConnectorSummary {
            id: connector_id,
            name: "Test Connector".to_string(),
            description: Some("Admin-state reconciliation test connector".to_string()),
            version: Version::new(1, 0, 0),
            categories: vec!["test".to_string()],
            tool_count: 1,
            max_safety_tier: SafetyTier::Safe,
            enabled,
            health,
            last_health_check: Some(Utc::now()),
        }
    }

    fn config_payload(name: &str) -> Value {
        serde_json::json!({
            "profile": name,
            "credential_id": format!("cred-{name}"),
        })
    }

    fn placement_policy() -> ObjectPlacementPolicy {
        ObjectPlacementPolicy {
            min_nodes: 2,
            max_node_fraction_bps: 5_000,
            preferred_devices: Vec::new(),
            excluded_devices: Vec::new(),
            target_coverage_bps: 9_000,
            min_source_diversity: 2,
        }
    }

    fn secretful_config_payload(credential_id: CredentialId) -> Value {
        serde_json::json!({
            "profile": "work",
            "credential_id": credential_id.to_string(),
            "access_token": "super-secret-access-token",
            "nested": {
                "client_secret": "ultra-secret-client-secret",
                "safe": "value"
            }
        })
    }

    async fn runtime_rollback_fixture() -> (tempfile::TempDir, HostAdminStateStore, ConnectorId) {
        let directory = tempfile::tempdir().expect("rollback directory");
        let store = HostAdminStateStore::with_state_path(directory.path().join("admin.json"))
            .expect("persistent rollback store");
        let connector_id = connector_id();
        let mut record = LifecycleRecord::new(connector_id.clone(), Version::new(1, 5, 0))
            .with_previous_version(Version::new(1, 4, 0));
        record
            .transition(
                LifecycleState::Installing,
                TransitionReason::InstallComplete,
            )
            .unwrap();
        record
            .transition(
                LifecycleState::Canary,
                TransitionReason::NewVersion {
                    from_version: "1.4.0".to_owned(),
                    to_version: "1.5.0".to_owned(),
                },
            )
            .unwrap();
        record.update_health(false, Some(25));
        store.save(&record).await.unwrap();
        store.pin(&connector_id, record.version).await.unwrap();
        (directory, store, connector_id)
    }

    #[fcp_async_core::runtime::test]
    async fn runtime_rollback_commits_restored_identity_pin_and_authority_together() {
        let (_directory, store, connector_id) = runtime_rollback_fixture().await;
        let target = Version::new(1, 4, 0);
        store
            .append_config_revision(&connector_id, config_payload("candidate"), None, None)
            .await
            .unwrap();
        let registration = store
            .register_connector_artifact(
                &connector_id,
                &ConnectorArtifactRegistrationRequest {
                    dry_run: false,
                    provenance: ArtifactProvenance {
                        source_kind: ArtifactSourceKind::LocalPath,
                        source_uri: "/verified/candidate".to_owned(),
                        content_hash: "ab".repeat(32),
                        hash_verified: true,
                        signature_b64: None,
                        signature_verified: false,
                        manifest_version: Some("1.5.0".to_owned()),
                        size_bytes: 1024,
                    },
                    placement: None,
                    require_signature: false,
                    max_size_bytes: None,
                    initiated_by: None,
                },
            )
            .await
            .unwrap();
        assert!(registration.accepted);
        let before = store.export_snapshot_json().await.unwrap();
        let execution = store
            .connector_execution_fence(&connector_id)
            .await
            .unwrap();
        let preparation = store
            .validate_runtime_rollback(&connector_id, &target)
            .await
            .unwrap();
        assert!(preparation.should_activate());
        store
            .revalidate_runtime_rollback(&preparation)
            .await
            .unwrap();
        assert_eq!(preparation.from_version(), &Version::new(1, 5, 0));
        assert_eq!(preparation.to_version(), &target);
        assert_eq!(store.export_snapshot_json().await.unwrap(), before);
        let guard = store
            .begin_runtime_rollback(&preparation, Some("restore known deployment".to_owned()))
            .await
            .unwrap();
        assert!(execution.require_current().is_err());
        assert!(
            store
                .connector_execution_fence(&connector_id)
                .await
                .is_err()
        );
        let path = store.state_path.clone().unwrap();
        let interrupted = HostAdminStateStore::with_state_path(path.clone()).unwrap();
        let interrupted = interrupted.connector_state(&connector_id).await.unwrap();
        assert_eq!(interrupted.desired_state, DesiredRuntimeState::Disabled);
        assert_eq!(interrupted.pinned_version, Some(Version::new(1, 5, 0)));
        assert_eq!(
            interrupted.lifecycle.unwrap().version,
            Version::new(1, 5, 0)
        );

        // A mutation of another connector does not invalidate this connector's
        // transaction. Runtime publication itself is covered by host tests.
        store
            .pin(&secondary_connector_id(), Version::new(9, 0, 0))
            .await
            .unwrap();
        let record = store.finalize_runtime_rollback(&guard).await.unwrap();
        assert_eq!(record.version, target);
        assert_eq!(record.state, LifecycleState::RolledBack);
        assert_eq!(record.previous_version, None);
        assert_eq!(record.health.samples, 0);
        assert!(matches!(
            &record.transitions.last().unwrap().reason,
            TransitionReason::ManualRollback { reason: Some(reason) }
                if reason == "restore known deployment"
        ));
        let committed = store.connector_state(&connector_id).await.unwrap();
        assert_eq!(committed.pinned_version, Some(target));
        assert_eq!(committed.desired_state, DesiredRuntimeState::Enabled);
        assert_eq!(committed.observed_state, ObservedRuntimeState::Degraded);
        assert!(committed.artifact.is_none());
        assert!(committed.active_config_revision_id.is_none());
        assert_eq!(committed.config_revisions.len(), 1);
        assert!(
            execution.require_current().is_err(),
            "old admission must stay fenced"
        );
        store
            .connector_execution_fence(&connector_id)
            .await
            .unwrap();
        let reopened = HostAdminStateStore::with_state_path(path).unwrap();
        assert_eq!(
            serde_json::to_value(reopened.connector_state(&connector_id).await.unwrap()).unwrap(),
            serde_json::to_value(committed).unwrap()
        );
        let before_replay = store.export_snapshot_json().await.unwrap();
        assert!(store.finalize_runtime_rollback(&guard).await.is_err());
        assert_eq!(store.export_snapshot_json().await.unwrap(), before_replay);
    }

    #[fcp_async_core::runtime::test]
    async fn runtime_rollback_preserves_disabled_and_uninstalled_intent() {
        for desired in [
            DesiredRuntimeState::Disabled,
            DesiredRuntimeState::Uninstalled,
        ] {
            let (_directory, store, connector_id) = runtime_rollback_fixture().await;
            store
                .set_desired_state(&connector_id, desired, None)
                .await
                .unwrap();
            let preparation = store
                .validate_runtime_rollback(&connector_id, &Version::new(1, 4, 0))
                .await
                .unwrap();
            assert!(!preparation.should_activate());
            assert_eq!(preparation.original_desired_state(), desired);
            let guard = store
                .begin_runtime_rollback(&preparation, None)
                .await
                .unwrap();
            assert!(!guard.should_activate());
            assert_eq!(guard.original_desired_state(), desired);
            store.finalize_runtime_rollback(&guard).await.unwrap();
            let reopened =
                HostAdminStateStore::with_state_path(store.state_path.clone().unwrap()).unwrap();
            let state = reopened.connector_state(&connector_id).await.unwrap();
            assert_eq!(state.desired_state, desired);
            assert_eq!(state.observed_state, ObservedRuntimeState::Stopped);
            assert_eq!(state.pinned_version, Some(Version::new(1, 4, 0)));
            assert!(
                reopened
                    .connector_execution_fence(&connector_id)
                    .await
                    .is_err()
            );
        }
    }

    #[fcp_async_core::runtime::test]
    async fn runtime_rollback_rejects_intervening_connector_mutations_without_overwriting_them() {
        let (_directory, store, connector_id) = runtime_rollback_fixture().await;
        let preparation = store
            .validate_runtime_rollback(&connector_id, &Version::new(1, 4, 0))
            .await
            .unwrap();
        store
            .pin(&connector_id, Version::new(1, 5, 0))
            .await
            .unwrap();
        let before = store.export_snapshot_json().await.unwrap();
        assert!(
            store
                .revalidate_runtime_rollback(&preparation)
                .await
                .is_err()
        );
        assert!(
            store
                .begin_runtime_rollback(&preparation, None)
                .await
                .is_err()
        );
        assert_eq!(store.export_snapshot_json().await.unwrap(), before);

        for mutation in [
            "pin",
            "disable_again",
            "disable_enable_disable",
            "uninstall",
            "rollout",
        ] {
            let (_directory, store, connector_id) = runtime_rollback_fixture().await;
            let preparation = store
                .validate_runtime_rollback(&connector_id, &Version::new(1, 4, 0))
                .await
                .unwrap();
            let guard = store
                .begin_runtime_rollback(&preparation, None)
                .await
                .unwrap();
            match mutation {
                "pin" => store
                    .pin(&connector_id, Version::new(2, 0, 0))
                    .await
                    .unwrap(),
                "disable_again" => store
                    .set_desired_state(&connector_id, DesiredRuntimeState::Disabled, None)
                    .await
                    .unwrap(),
                "disable_enable_disable" => {
                    store
                        .set_desired_state(&connector_id, DesiredRuntimeState::Enabled, None)
                        .await
                        .unwrap();
                    store
                        .set_desired_state(&connector_id, DesiredRuntimeState::Disabled, None)
                        .await
                        .unwrap();
                }
                "uninstall" => store
                    .set_desired_state(&connector_id, DesiredRuntimeState::Uninstalled, None)
                    .await
                    .unwrap(),
                "rollout" => {
                    let mut record = store.get(&connector_id).await.unwrap().unwrap();
                    record.update_health(true, Some(10));
                    store.save(&record).await.unwrap();
                }
                _ => unreachable!(),
            }
            let before = store.export_snapshot_json().await.unwrap();
            assert!(
                store.finalize_runtime_rollback(&guard).await.is_err(),
                "{mutation}"
            );
            assert_eq!(
                store.export_snapshot_json().await.unwrap(),
                before,
                "{mutation}"
            );
        }
    }

    #[fcp_async_core::runtime::test]
    async fn runtime_rollback_tokens_cannot_cross_a_store_reopen() {
        let (_directory, store, connector_id) = runtime_rollback_fixture().await;
        let preparation = store
            .validate_runtime_rollback(&connector_id, &Version::new(1, 4, 0))
            .await
            .unwrap();
        let path = store.state_path.clone().unwrap();
        let reopened = HostAdminStateStore::with_state_path(path.clone()).unwrap();
        let before = reopened.export_snapshot_json().await.unwrap();
        assert!(
            reopened
                .begin_runtime_rollback(&preparation, None)
                .await
                .is_err()
        );
        assert_eq!(reopened.export_snapshot_json().await.unwrap(), before);
        let guard = store
            .begin_runtime_rollback(&preparation, None)
            .await
            .unwrap();
        let reopened = HostAdminStateStore::with_state_path(path).unwrap();
        let before = reopened.export_snapshot_json().await.unwrap();
        assert!(reopened.finalize_runtime_rollback(&guard).await.is_err());
        assert_eq!(reopened.export_snapshot_json().await.unwrap(), before);
        assert!(
            reopened
                .connector_execution_fence(&connector_id)
                .await
                .is_err()
        );
    }

    #[fcp_async_core::runtime::test]
    async fn runtime_rollback_persistence_failure_never_advances_version_or_pin() {
        for fail_at_finalization in [false, true] {
            let (directory, mut store, connector_id) = runtime_rollback_fixture().await;
            let original_path = store.state_path.clone().unwrap();
            let preparation = store
                .validate_runtime_rollback(&connector_id, &Version::new(1, 4, 0))
                .await
                .unwrap();
            let guard = if fail_at_finalization {
                Some(
                    store
                        .begin_runtime_rollback(&preparation, None)
                        .await
                        .unwrap(),
                )
            } else {
                None
            };
            let obstruction = directory.path().join("not-a-directory");
            std::fs::write(&obstruction, b"obstruction").unwrap();
            store.state_path = Some(obstruction.join("admin.json"));
            let before = store.export_snapshot_json().await.unwrap();
            if let Some(guard) = guard.as_ref() {
                assert!(store.finalize_runtime_rollback(guard).await.is_err());
            } else {
                assert!(
                    store
                        .begin_runtime_rollback(&preparation, None)
                        .await
                        .is_err()
                );
            }
            assert_eq!(store.export_snapshot_json().await.unwrap(), before);
            assert!(
                store
                    .connector_execution_fence(&connector_id)
                    .await
                    .is_err()
            );
            let reopened = HostAdminStateStore::with_state_path(original_path).unwrap();
            let state = reopened.connector_state(&connector_id).await.unwrap();
            assert_eq!(state.lifecycle.unwrap().version, Version::new(1, 5, 0));
            assert_eq!(state.pinned_version, Some(Version::new(1, 5, 0)));
            assert_eq!(
                state.desired_state,
                if fail_at_finalization {
                    DesiredRuntimeState::Disabled
                } else {
                    DesiredRuntimeState::Enabled
                }
            );
        }
    }

    #[fcp_async_core::runtime::test]
    async fn runtime_rollback_validation_requires_a_durable_matching_target() {
        let (_directory, store, connector_id) = runtime_rollback_fixture().await;
        let before = store.export_snapshot_json().await.unwrap();
        for wrong in [Version::new(1, 3, 0), Version::new(1, 5, 0)] {
            assert!(matches!(
                store.validate_runtime_rollback(&connector_id, &wrong).await,
                Err(LifecycleError::NoRollbackTarget)
            ));
        }
        assert_eq!(store.export_snapshot_json().await.unwrap(), before);
        let in_memory = HostAdminStateStore::new();
        in_memory
            .save(&store.get(&connector_id).await.unwrap().unwrap())
            .await
            .unwrap();
        assert!(
            in_memory
                .validate_runtime_rollback(&connector_id, &Version::new(1, 4, 0))
                .await
                .unwrap_err()
                .to_string()
                .contains("persistent admin state")
        );
        store.state.write().await.next_journal_sequence = u64::MAX - 1;
        assert!(
            store
                .validate_runtime_rollback(&connector_id, &Version::new(1, 4, 0))
                .await
                .is_err()
        );
    }

    #[fcp_async_core::runtime::test]
    async fn store_persists_connector_state_config_and_journal_across_restart() {
        let dir = tempfile::tempdir().expect("tempdir");
        let state_path = dir.path().join("state").join("admin-state.json");
        let connector_id = connector_id();
        let previous_version = Version::new(1, 4, 0);
        let current_version = Version::new(1, 5, 0);

        let store = HostAdminStateStore::with_state_path(state_path.clone()).expect("store");
        let mut record = LifecycleRecord::new(connector_id.clone(), current_version.clone())
            .with_previous_version(previous_version);
        record
            .transition(
                LifecycleState::Installing,
                TransitionReason::InstallComplete,
            )
            .expect("pending -> installing");
        record
            .transition(
                LifecycleState::Canary,
                TransitionReason::NewVersion {
                    from_version: "1.4.0".to_string(),
                    to_version: "1.5.0".to_string(),
                },
            )
            .expect("installing -> canary");

        store.save(&record).await.expect("save");
        store
            .set_desired_state(
                &connector_id,
                DesiredRuntimeState::Enabled,
                Some("test-suite".to_string()),
            )
            .await
            .expect("desired");
        store
            .set_observed_state(
                &connector_id,
                ObservedRuntimeState::Running,
                Some("supervisor".to_string()),
            )
            .await
            .expect("observed");
        store
            .pin(&connector_id, current_version.clone())
            .await
            .expect("pin");
        let revision = store
            .append_config_revision(
                &connector_id,
                config_payload("work"),
                Some("test-suite".to_string()),
                Some("bootstrap".to_string()),
            )
            .await
            .expect("revision");

        let reloaded = HostAdminStateStore::with_state_path(state_path).expect("reloaded");
        let restored = reloaded
            .connector_state(&connector_id)
            .await
            .expect("connector state");

        assert_eq!(
            serde_json::to_value(restored.lifecycle.as_ref().expect("lifecycle"))
                .expect("serialize"),
            serde_json::to_value(&record).expect("serialize")
        );
        assert_eq!(restored.desired_state, DesiredRuntimeState::Enabled);
        assert_eq!(restored.observed_state, ObservedRuntimeState::Running);
        assert_eq!(restored.pinned_version, Some(current_version));
        assert_eq!(
            restored.active_config_revision_id,
            Some(revision.revision_id)
        );
        assert_eq!(
            restored
                .active_config_revision()
                .expect("active revision")
                .payload,
            config_payload("work")
        );
        assert_eq!(reloaded.journal(Some(&connector_id)).await.len(), 5);
    }

    #[fcp_async_core::runtime::test]
    async fn admitted_config_recovery_is_durable_redacted_and_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lifecycle.json");
        let store = HostAdminStateStore::with_state_path(path.clone()).unwrap();
        let id = connector_id();
        store.set_desired_state(&id, DesiredRuntimeState::Disabled, None).await.unwrap();
        let initial = HashMap::from([(id.clone(), config_payload("original"))]);
        assert_eq!(store.reconcile_managed_config_revisions(initial.clone()).await.unwrap(), 1);
        assert_eq!(store.reconcile_managed_config_revisions(initial).await.unwrap(), 0);
        let changed = HashMap::from([(
            id.clone(),
            serde_json::json!({"api_key": "recovery-private-value", "profile": "new"}),
        )]);
        assert_eq!(store.reconcile_managed_config_revisions(changed.clone()).await.unwrap(), 1);
        drop(store);
        assert!(!std::fs::read_to_string(&path).unwrap().contains("recovery-private-value"));
        let reopened = HostAdminStateStore::with_state_path(path).unwrap();
        assert_eq!(reopened.reconcile_managed_config_revisions(changed).await.unwrap(), 0);
        let state = reopened.connector_state(&id).await.unwrap();
        assert_eq!(state.desired_state, DesiredRuntimeState::Disabled);
        assert_eq!(state.config_revisions.len(), 2);
        let active = state.active_config_revision().unwrap();
        assert_eq!(active.previous_revision_id, Some(state.config_revisions[0].revision_id));
        assert_eq!(active.created_by.as_deref(), Some("managed-inventory"));
        assert!(active.contains_inline_secrets);
        assert_eq!(active.payload["profile"], "new");
    }

    #[fcp_async_core::runtime::test]
    async fn config_history_never_exports_or_replays_private_revision_values() {
        let store = HostAdminStateStore::new();
        let id = connector_id();
        let first = store.append_config_revision(
            &id, serde_json::json!({"api_key": "first-private-value"}), None, None,
        ).await.unwrap();
        let next = serde_json::json!({"api_key": "second-private-value"});
        let validation = store.validate_config(&id, &ConnectorConfigValidateRequest {
            payload: next.clone(), expected_active_revision_id: Some(first.revision_id),
        }).await.unwrap();
        assert!(validation.valid);
        let applied = store.apply_config(&id, &ConnectorConfigApplyRequest {
            payload: next, expected_active_revision_id: Some(first.revision_id),
            created_by: None, change_reason: None,
        }).await.unwrap();
        assert!(applied.changed);
        assert_eq!(applied.previous.as_ref().unwrap().payload_digest, first.payload_digest);
        for encoded in [serde_json::to_string(&validation).unwrap(), serde_json::to_string(&applied).unwrap()] {
            assert!(!encoded.contains("first-private-value"));
            assert!(!encoded.contains("second-private-value"));
        }
        let before = store.journal(Some(&id)).await.len();
        assert!(store.rollback_config(&id, &ConnectorConfigRollbackRequest {
            revision_id: first.revision_id, expected_active_revision_id: applied.current_active_revision_id,
            created_by: None, change_reason: None,
        }).await.is_err());
        assert_eq!(store.journal(Some(&id)).await.len(), before);
        let mut inconsistent = ConfigRevisionRecord::new(1, None, config_payload("old"), None, None).unwrap();
        inconsistent.payload = config_payload("changed");
        assert!(inconsistent.replay_payload().is_err());
    }

    #[fcp_async_core::runtime::test]
    async fn config_revisions_chain_monotonically_and_emit_monotonic_journal() {
        let store = HostAdminStateStore::new();
        let connector_id = connector_id();

        let first = store
            .append_config_revision(
                &connector_id,
                config_payload("one"),
                Some("operator-a".to_string()),
                Some("initial".to_string()),
            )
            .await
            .expect("first");
        let second = store
            .append_config_revision(
                &connector_id,
                config_payload("two"),
                Some("operator-b".to_string()),
                Some("update".to_string()),
            )
            .await
            .expect("second");

        assert!(second.revision_id > first.revision_id);
        assert_eq!(second.previous_revision_id, Some(first.revision_id));

        let journal = store.journal(Some(&connector_id)).await;
        assert_eq!(journal.len(), 2);
        assert_eq!(journal[0].sequence, 1);
        assert_eq!(journal[1].sequence, 2);
        assert!(matches!(
            journal[1].mutation,
            AdminStateMutation::ConfigRevisionAppended { revision_id, .. }
                if revision_id == second.revision_id
        ));
    }

    #[fcp_async_core::runtime::test]
    async fn config_revision_redacts_inline_secrets_and_preserves_credential_refs() {
        let store = HostAdminStateStore::new();
        let connector_id = connector_id();
        let credential_id =
            CredentialId::parse("abababab-abab-abab-abab-abababababab").expect("credential id");

        let revision = store
            .append_config_revision(
                &connector_id,
                secretful_config_payload(credential_id),
                Some("operator".to_string()),
                Some("seed".to_string()),
            )
            .await
            .expect("append revision");

        assert_eq!(
            revision.payload["credential_id"],
            Value::String(credential_id.to_string())
        );
        assert_eq!(
            revision.payload["access_token"],
            Value::String(REDACTED_CONFIG_VALUE.to_string())
        );
        assert_eq!(
            revision.payload["nested"]["client_secret"],
            Value::String(REDACTED_CONFIG_VALUE.to_string())
        );
        assert_eq!(
            revision.payload["nested"]["safe"],
            Value::String("value".to_string())
        );
        assert!(revision.contains_inline_secrets);
        assert_eq!(
            revision.redacted_fields,
            vec![
                "/access_token".to_string(),
                "/nested/client_secret".to_string()
            ]
        );
        assert_eq!(revision.credential_references.len(), 1);
        assert_eq!(revision.credential_references[0].path, "/credential_id");
        assert_eq!(
            revision.credential_references[0].credential_id,
            credential_id
        );
        assert_eq!(
            revision.credential_references[0].status,
            SecretReferenceStatus::Unknown
        );
        assert!(!format!("{revision:?}").contains("super-secret-access-token"));
        assert!(!format!("{revision:?}").contains("ultra-secret-client-secret"));
    }

    #[fcp_async_core::runtime::test]
    async fn export_snapshot_json_is_safe_by_default_even_when_secret_digests_change() {
        let store = HostAdminStateStore::new();
        let connector_id = connector_id();
        let credential_id =
            CredentialId::parse("cdcdcdcd-cdcd-cdcd-cdcd-cdcdcdcdcdcd").expect("credential id");

        let first = store
            .append_config_revision(
                &connector_id,
                secretful_config_payload(credential_id),
                Some("operator".to_string()),
                Some("initial".to_string()),
            )
            .await
            .expect("first revision");
        let second = store
            .append_config_revision(
                &connector_id,
                serde_json::json!({
                    "profile": "work",
                    "credential_id": credential_id.to_string(),
                    "access_token": "rotated-access-token"
                }),
                Some("operator".to_string()),
                Some("rotated".to_string()),
            )
            .await
            .expect("second revision");

        assert_ne!(
            first.payload_digest, second.payload_digest,
            "raw payload digest should still detect secret changes"
        );
        assert_eq!(
            first.payload["access_token"],
            second.payload["access_token"]
        );

        let export = store.export_snapshot_json().await.expect("export snapshot");
        let export_text = export.to_string();
        assert!(!export_text.contains("super-secret-access-token"));
        assert!(!export_text.contains("ultra-secret-client-secret"));
        assert!(!export_text.contains("rotated-access-token"));
        assert!(export_text.contains(REDACTED_CONFIG_VALUE));
        assert!(export_text.contains(&credential_id.to_string()));
    }

    #[test]
    fn config_patch_diff_redacts_changes_beneath_secret_objects_and_arrays() {
        let before = serde_json::json!({
            "client_secret": {"value": "old-private", "credential_id": "old-private-id"},
            "api_key/escaped": ["old-key"],
            "options": {"timeout": 10}
        });
        let after = serde_json::json!({
            "client_secret": {"value": "new-private", "credential_id": "new-private-id"},
            "api_key/escaped": ["new-key"],
            "options": {"timeout": 20}
        });
        let diff = diff_sanitized_config_values(&before, &after).unwrap();
        assert_eq!(diff.len(), 4);
        let encoded = serde_json::to_string(&diff).unwrap();
        for secret in ["old-private", "new-private", "old-key", "new-key"] {
            assert!(!encoded.contains(secret), "{encoded}");
        }
        let public = diff
            .iter()
            .find(|entry| entry.path == "/options/timeout")
            .unwrap();
        assert_eq!(public.before, Some(serde_json::json!(10)));
        assert_eq!(public.after, Some(serde_json::json!(20)));
        for entry in diff.iter().filter(|entry| entry.path != "/options/timeout") {
            assert_eq!(
                entry.before,
                Some(Value::String(REDACTED_CONFIG_VALUE.to_string()))
            );
            assert_eq!(
                entry.after,
                Some(Value::String(REDACTED_CONFIG_VALUE.to_string()))
            );
        }
    }

    #[test]
    fn diff_sanitized_config_values_redacts_secrets_without_hiding_changes() {
        let before = serde_json::json!({
            "profile": "work",
            "access_token": "super-secret-access-token",
            "nested": {
                "client_secret": "ultra-secret-client-secret",
                "safe": "alpha"
            }
        });
        let after = serde_json::json!({
            "profile": "work",
            "access_token": "rotated-access-token",
            "nested": {
                "client_secret": "second-client-secret",
                "safe": "beta"
            }
        });

        let diff = diff_sanitized_config_values(&before, &after).expect("diff should sanitize");

        assert!(diff.iter().any(|entry| {
            entry.path == "/access_token"
                && entry.kind == ConfigDiffKind::Changed
                && entry.before == Some(Value::String(REDACTED_CONFIG_VALUE.to_string()))
                && entry.after == Some(Value::String(REDACTED_CONFIG_VALUE.to_string()))
        }));
        assert!(diff.iter().any(|entry| {
            entry.path == "/nested/client_secret"
                && entry.kind == ConfigDiffKind::Changed
                && entry.before == Some(Value::String(REDACTED_CONFIG_VALUE.to_string()))
                && entry.after == Some(Value::String(REDACTED_CONFIG_VALUE.to_string()))
        }));
        assert!(diff.iter().any(|entry| {
            entry.path == "/nested/safe"
                && entry.kind == ConfigDiffKind::Changed
                && entry.before == Some(Value::String("alpha".to_string()))
                && entry.after == Some(Value::String("beta".to_string()))
        }));
    }

    #[fcp_async_core::runtime::test]
    async fn canonical_state_keys_are_redacted_from_config_views_and_revisions() {
        let before = serde_json::json!({
            "env": {
                "FCP_HOST_CONNECTOR_STATE_OBJECT_MAC_KEY": "object-mac-before-sentinel",
                "FCP_CONNECTOR_STATE_SYMBOL_MAC_KEY": "symbol-mac-before-sentinel",
                "FCP_CONNECTOR_STATE_OBJECT_ID_KEY": "object-id-before-sentinel"
            },
            "source_mac_key_hex": "source-mac-before-sentinel",
            "object_id_key_hex": "replica-id-before-sentinel",
            "public_writer_key": "public-key"
        });
        let after = serde_json::json!({
            "env": {
                "FCP_HOST_CONNECTOR_STATE_OBJECT_MAC_KEY": "object-mac-after-sentinel",
                "FCP_CONNECTOR_STATE_SYMBOL_MAC_KEY": "symbol-mac-after-sentinel",
                "FCP_CONNECTOR_STATE_OBJECT_ID_KEY": "object-id-after-sentinel"
            },
            "source_mac_key_hex": "source-mac-after-sentinel",
            "object_id_key_hex": "replica-id-after-sentinel",
            "public_writer_key": "public-key"
        });
        let snapshot = SanitizedConnectorConfig::from_payload(before.clone()).unwrap();
        assert!(snapshot.contains_inline_secrets);
        assert!(!snapshot.is_replayable());
        assert_eq!(snapshot.redacted_fields.len(), 5);
        assert_eq!(snapshot.payload["public_writer_key"], "public-key");
        assert!(
            !serde_json::to_string(&snapshot)
                .unwrap()
                .contains("sentinel")
        );

        let diff = diff_sanitized_config_values(&before, &after).unwrap();
        assert_eq!(
            diff.len(),
            5,
            "key rotations must remain visible as changes"
        );
        for entry in &diff {
            assert_eq!(entry.kind, ConfigDiffKind::Changed);
            assert_eq!(
                entry.before.as_ref().and_then(Value::as_str),
                Some(REDACTED_CONFIG_VALUE)
            );
            assert_eq!(
                entry.after.as_ref().and_then(Value::as_str),
                Some(REDACTED_CONFIG_VALUE)
            );
        }
        assert!(!serde_json::to_string(&diff).unwrap().contains("sentinel"));

        let store = HostAdminStateStore::new();
        let revision = store
            .append_config_revision(&connector_id(), after, None, None)
            .await
            .unwrap();
        assert!(revision.contains_inline_secrets);
        assert_eq!(revision.redacted_fields.len(), 5);
        assert!(
            !serde_json::to_string(&revision)
                .unwrap()
                .contains("sentinel")
        );
    }

    #[fcp_async_core::runtime::test]
    async fn store_loads_legacy_lifecycle_snapshot_and_projects_runtime_state() {
        let dir = tempfile::tempdir().expect("tempdir");
        let state_path = dir.path().join("legacy").join("lifecycle.json");
        let connector_id = connector_id();
        let version = Version::new(2, 0, 0);
        let mut record = LifecycleRecord::new(connector_id.clone(), version.clone());
        record
            .transition(
                LifecycleState::Installing,
                TransitionReason::InstallComplete,
            )
            .expect("pending -> installing");
        record
            .transition(
                LifecycleState::Production,
                TransitionReason::ManualPromotion,
            )
            .expect_err("installing -> production is invalid");
        record
            .transition(
                LifecycleState::Canary,
                TransitionReason::NewVersion {
                    from_version: "1.9.0".to_string(),
                    to_version: version.to_string(),
                },
            )
            .expect("installing -> canary");

        let mut records = serde_json::Map::new();
        records.insert(
            connector_id.to_string(),
            serde_json::to_value(record).expect("record value"),
        );
        let mut pinned_versions = serde_json::Map::new();
        pinned_versions.insert(
            connector_id.to_string(),
            serde_json::to_value(version.clone()).expect("version value"),
        );
        let legacy = Value::Object(serde_json::Map::from_iter([
            ("schema_version".to_string(), Value::from(1)),
            ("records".to_string(), Value::Object(records)),
            (
                "pinned_versions".to_string(),
                Value::Object(pinned_versions),
            ),
        ]));
        std::fs::create_dir_all(state_path.parent().expect("parent")).expect("mkdir");
        std::fs::write(
            &state_path,
            serde_json::to_vec_pretty(&legacy).expect("legacy json"),
        )
        .expect("write");

        let store = HostAdminStateStore::with_state_path(state_path).expect("load");
        let restored = store
            .connector_state(&connector_id)
            .await
            .expect("connector state");
        assert!(restored.lifecycle.is_some());
        assert_eq!(restored.desired_state, DesiredRuntimeState::Enabled);
        assert_eq!(restored.observed_state, ObservedRuntimeState::Running);
        assert_eq!(restored.pinned_version, Some(version));
        assert!(store.journal(Some(&connector_id)).await.is_empty());
    }

    #[fcp_async_core::runtime::test]
    async fn runtime_reconciliation_rejects_stale_and_duplicate_inventory_atomically() {
        let store = HostAdminStateStore::new();
        let connector = connector_id();
        let other = secondary_connector_id();
        for id in [&connector, &other] {
            store
                .set_desired_state(id, DesiredRuntimeState::Enabled, None)
                .await
                .unwrap();
            store
                .set_observed_state(id, ObservedRuntimeState::Running, None)
                .await
                .unwrap();
        }
        let before = store.connector_status(&connector).await.unwrap();
        let other_before = store.connector_status(&other).await.unwrap();
        let observation = ConnectorRuntimeObservation {
            summary: connector_summary(connector.clone(), false, ConnectorHealth::healthy()),
            observed_state: RuntimeStateObservation::Observed(ObservedRuntimeState::Missing),
        };
        let stale = store
            .reconcile_runtime_observations_guarded(std::slice::from_ref(&observation), || {
                Err(invocation_state_error("inventory generation changed"))
            })
            .await;
        assert!(stale.is_err());
        let duplicate = store
            .reconcile_runtime_observations_guarded(&[observation.clone(), observation], || Ok(()))
            .await;
        assert!(duplicate.is_err());
        for (id, prior) in [(&connector, before), (&other, other_before)] {
            let current = store.connector_status(id).await.unwrap();
            assert_eq!(current.last_journal_sequence, prior.last_journal_sequence);
            assert_eq!(current.desired_state, DesiredRuntimeState::Enabled);
            assert_eq!(current.observed_state, ObservedRuntimeState::Running);
        }
    }

    #[cfg(unix)]
    #[fcp_async_core::runtime::test]
    async fn runtime_reconciliation_preserves_uninstalled_dormancy_across_reopen() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("admin.json");
        let connector = connector_id();
        let store = HostAdminStateStore::with_state_path(path.clone()).unwrap();
        store
            .set_desired_state(&connector, DesiredRuntimeState::Uninstalled, None)
            .await
            .unwrap();
        let observation = ConnectorRuntimeObservation {
            summary: connector_summary(
                connector.clone(),
                false,
                ConnectorHealth::unavailable("retained dormant configuration"),
            ),
            observed_state: RuntimeStateObservation::Observed(ObservedRuntimeState::Missing),
        };
        for _ in 0..2 {
            let report = store
                .reconcile_runtime_observations_guarded(std::slice::from_ref(&observation), || {
                    Ok(())
                })
                .await
                .unwrap();
            assert_eq!(report.drifted_connectors, 0);
            let status = store.connector_status(&connector).await.unwrap();
            assert_eq!(status.desired_state, DesiredRuntimeState::Uninstalled);
            assert_eq!(status.observed_state, ObservedRuntimeState::Missing);
            assert!(store.connector_execution_fence(&connector).await.is_err());
        }
        drop(store);
        let reopened = HostAdminStateStore::with_state_path(path).unwrap();
        let status = reopened.connector_status(&connector).await.unwrap();
        assert_eq!(status.desired_state, DesiredRuntimeState::Uninstalled);
        assert_eq!(status.observed_state, ObservedRuntimeState::Missing);
        assert!(status.drift.is_none());
        assert!(
            reopened
                .connector_execution_fence(&connector)
                .await
                .is_err()
        );
    }

    #[cfg(unix)]
    #[fcp_async_core::runtime::test]
    async fn runtime_reconciliation_preserves_unresolved_telegram_custody() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("admin.json");
        let connector = ConnectorId::from_static("fcp.telegram");
        let store = HostAdminStateStore::with_state_path(path.clone()).unwrap();
        store
            .set_desired_state(&connector, DesiredRuntimeState::Enabled, None)
            .await
            .unwrap();
        let preparation = store
            .prepare_telegram_polling_restart(&connector)
            .await
            .unwrap();
        let custody = store
            .begin_telegram_polling_restart(
                &connector,
                &preparation,
                TelegramPollingRestartBinding {
                    config_digest: "11".repeat(32),
                    manifest_digest: "22".repeat(32),
                    binary_sha256: "33".repeat(32),
                    zone_id: "z:work".to_owned(),
                    bot_id: "123456".to_owned(),
                    state_root: "/fixture/telegram-state".to_owned(),
                },
            )
            .await
            .unwrap();
        assert!(custody.checkpoint.is_none());
        assert!(!custody.source_exited);
        store
            .set_desired_state(&connector, DesiredRuntimeState::Uninstalled, None)
            .await
            .unwrap();
        let retained = store
            .connector_state(&connector)
            .await
            .unwrap()
            .telegram_polling_restart;
        for observed_state in [ObservedRuntimeState::Stopped, ObservedRuntimeState::Missing] {
            let observation = ConnectorRuntimeObservation {
                summary: connector_summary(
                    connector.clone(),
                    false,
                    ConnectorHealth::unavailable("source ownership interrupted by restart"),
                ),
                observed_state: RuntimeStateObservation::Observed(observed_state),
            };
            store
                .reconcile_runtime_observations_guarded(&[observation], || Ok(()))
                .await
                .unwrap();
            assert_eq!(
                store
                    .connector_status(&connector)
                    .await
                    .unwrap()
                    .observed_state,
                ObservedRuntimeState::Unknown,
            );
            store
                .set_observed_state(&connector, observed_state, None)
                .await
                .unwrap();
            assert_eq!(
                store
                    .connector_status(&connector)
                    .await
                    .unwrap()
                    .observed_state,
                ObservedRuntimeState::Unknown,
            );
        }
        store
            .reconcile_runtime_observations_guarded(&[], || Ok(()))
            .await
            .unwrap();
        drop(store);
        let reopened = HostAdminStateStore::with_state_path(path).unwrap();
        let state = reopened.connector_state(&connector).await.unwrap();
        assert_eq!(state.desired_state, DesiredRuntimeState::Uninstalled);
        assert_eq!(state.observed_state, ObservedRuntimeState::Unknown);
        assert_eq!(state.telegram_polling_restart, retained);
        assert!(
            reopened
                .connector_execution_fence(&connector)
                .await
                .is_err()
        );
    }

    #[fcp_async_core::runtime::test]
    async fn runtime_reconciliation_unknown_health_never_invents_a_stop_or_authority() {
        let store = HostAdminStateStore::new();
        let connector = connector_id();
        store
            .set_desired_state(&connector, DesiredRuntimeState::Disabled, None)
            .await
            .unwrap();
        let observation = ConnectorRuntimeObservation {
            summary: connector_summary(connector.clone(), true, ConnectorHealth::healthy()),
            observed_state: RuntimeStateObservation::Observed(ObservedRuntimeState::Unknown),
        };
        store
            .reconcile_runtime_observations_guarded(&[observation], || Ok(()))
            .await
            .unwrap();
        let status = store.connector_status(&connector).await.unwrap();
        assert_eq!(status.desired_state, DesiredRuntimeState::Disabled);
        assert_eq!(status.observed_state, ObservedRuntimeState::Unknown);
        assert!(store.connector_execution_fence(&connector).await.is_err());

        store
            .reconcile_registered_connectors(&[connector_summary(
                connector.clone(),
                true,
                ConnectorHealth::unavailable("health socket timed out"),
            )])
            .await
            .unwrap();
        let status = store.connector_status(&connector).await.unwrap();
        assert_eq!(status.desired_state, DesiredRuntimeState::Disabled);
        assert_eq!(status.observed_state, ObservedRuntimeState::Degraded);
        assert!(store.connector_execution_fence(&connector).await.is_err());
    }

    #[fcp_async_core::runtime::test]
    async fn startup_reconciliation_creates_rows_and_marks_missing_connectors() {
        let store = HostAdminStateStore::new();
        let live_connector_id = connector_id();
        let missing_connector_id = secondary_connector_id();

        store
            .set_desired_state(
                &missing_connector_id,
                DesiredRuntimeState::Enabled,
                Some("test-suite".to_string()),
            )
            .await
            .expect("desired state should persist");
        store
            .set_observed_state(
                &missing_connector_id,
                ObservedRuntimeState::Running,
                Some("test-suite".to_string()),
            )
            .await
            .expect("observed state should persist");

        let registered = vec![connector_summary(
            live_connector_id.clone(),
            true,
            ConnectorHealth::healthy(),
        )];
        let now = Utc.with_ymd_and_hms(2026, 3, 10, 23, 45, 0).unwrap();
        let report = store
            .reconcile_registered_connectors_at(&registered, now)
            .await
            .expect("startup reconciliation should persist");

        assert_eq!(report.tracked_connectors, 2);
        assert_eq!(report.created_connectors, 1);
        assert_eq!(report.observed_updates, 2);
        assert_eq!(report.drifted_connectors, 1);

        let live_entry = report
            .entries
            .iter()
            .find(|entry| entry.connector_id == live_connector_id)
            .expect("live connector entry");
        assert!(live_entry.created_admin_state);
        assert_eq!(live_entry.desired_state, DesiredRuntimeState::Enabled);
        assert_eq!(
            live_entry.observed_state_before,
            ObservedRuntimeState::Unknown
        );
        assert_eq!(
            live_entry.observed_state_after,
            ObservedRuntimeState::Running
        );
        assert!(live_entry.updated);
        assert!(live_entry.drift.is_none());

        let missing_entry = report
            .entries
            .iter()
            .find(|entry| entry.connector_id == missing_connector_id)
            .expect("missing connector entry");
        assert!(!missing_entry.created_admin_state);
        assert_eq!(missing_entry.desired_state, DesiredRuntimeState::Enabled);
        assert_eq!(
            missing_entry.observed_state_before,
            ObservedRuntimeState::Running
        );
        assert_eq!(
            missing_entry.observed_state_after,
            ObservedRuntimeState::Missing
        );
        assert!(missing_entry.updated);
        assert_eq!(
            missing_entry
                .drift
                .as_ref()
                .expect("missing connector should drift")
                .kind,
            ConnectorDriftKind::EnabledButMissing
        );

        let missing_status = store
            .connector_status_at(&missing_connector_id, now)
            .await
            .expect("status should exist after reconciliation");
        assert_eq!(missing_status.desired_state, DesiredRuntimeState::Enabled);
        assert_eq!(missing_status.observed_state, ObservedRuntimeState::Missing);
        assert_eq!(
            missing_status
                .drift
                .as_ref()
                .expect("missing connector should drift")
                .recovery_action,
            RecoveryAction::ReinstallConnector
        );
    }

    #[test]
    fn connector_drift_status_identifies_stuck_install_and_canary() {
        let now = Utc.with_ymd_and_hms(2026, 3, 10, 23, 50, 0).unwrap();
        let install_record = LifecycleRecord {
            connector_id: connector_id(),
            version: Version::new(1, 0, 0),
            state: LifecycleState::Installing,
            deployed_at: now - Duration::minutes(15),
            state_changed_at: now - Duration::minutes(10),
            transitions: Vec::new(),
            health: HealthMetrics::default(),
            canary_policy: CanaryPolicy::default(),
            previous_version: None,
        };
        let install_state = ConnectorAdminState {
            lifecycle: Some(install_record),
            desired_state: DesiredRuntimeState::Enabled,
            observed_state: ObservedRuntimeState::Starting,
            pinned_version: None,
            config_revisions: Vec::new(),
            active_config_revision_id: None,
            last_journal_sequence: 0,
            artifact: None,
            telegram_polling_restart: None,
            native_checkpoint: None,
        };
        let install_drift =
            connector_drift_status(&install_state, now).expect("install should be stuck");
        assert_eq!(install_drift.kind, ConnectorDriftKind::InstallStuck);
        assert_eq!(install_drift.recovery_action, RecoveryAction::Investigate);

        let canary_record = LifecycleRecord {
            connector_id: secondary_connector_id(),
            version: Version::new(1, 1, 0),
            state: LifecycleState::Canary,
            deployed_at: now - Duration::minutes(30),
            state_changed_at: now - Duration::minutes(20),
            transitions: Vec::new(),
            health: HealthMetrics::default(),
            canary_policy: CanaryPolicy {
                max_canary_duration_secs: 60,
                ..CanaryPolicy::default()
            },
            previous_version: Some(Version::new(1, 0, 0)),
        };
        let canary_state = ConnectorAdminState {
            lifecycle: Some(canary_record),
            desired_state: DesiredRuntimeState::Enabled,
            observed_state: ObservedRuntimeState::Running,
            pinned_version: None,
            config_revisions: Vec::new(),
            active_config_revision_id: None,
            last_journal_sequence: 0,
            artifact: None,
            telegram_polling_restart: None,
            native_checkpoint: None,
        };
        let canary_drift =
            connector_drift_status(&canary_state, now).expect("canary should be stuck");
        assert_eq!(canary_drift.kind, ConnectorDriftKind::CanaryStuck);
        assert_eq!(
            canary_drift.recovery_action,
            RecoveryAction::CompleteRollout
        );
    }

    // ── LifecycleAction serde ──

    #[test]
    fn lifecycle_action_serializes_snake_case() {
        assert_eq!(
            serde_json::to_string(&LifecycleAction::Enable).unwrap(),
            r#""enable""#
        );
        assert_eq!(
            serde_json::to_string(&LifecycleAction::Disable).unwrap(),
            r#""disable""#
        );
        assert_eq!(
            serde_json::to_string(&LifecycleAction::Restart).unwrap(),
            r#""restart""#
        );
        assert_eq!(
            serde_json::to_string(&LifecycleAction::Reload).unwrap(),
            r#""reload""#
        );
        assert_eq!(
            serde_json::to_string(&LifecycleAction::Uninstall).unwrap(),
            r#""uninstall""#
        );
        assert_eq!(
            serde_json::to_string(&LifecycleAction::Promote).unwrap(),
            r#""promote""#
        );
    }

    #[test]
    fn lifecycle_action_deserializes_all_variants() {
        let actions = [
            "enable",
            "disable",
            "restart",
            "reload",
            "uninstall",
            "promote",
        ];
        for action in actions {
            let json = format!("\"{action}\"");
            let parsed: LifecycleAction = serde_json::from_str(&json).unwrap();
            let reserialized = serde_json::to_string(&parsed).unwrap();
            assert_eq!(reserialized, json);
        }
    }

    // ── LifecycleTransitionRequest serde ──

    #[test]
    fn lifecycle_transition_request_minimal() {
        let json = r#"{"action":"enable"}"#;
        let req: LifecycleTransitionRequest = serde_json::from_str(json).unwrap();
        assert_eq!(req.action, LifecycleAction::Enable);
        assert!(req.reason.is_none());
        assert!(req.initiated_by.is_none());
        assert!(!req.dry_run);
    }

    #[test]
    fn lifecycle_transition_request_full() {
        let json = r#"{
            "action": "disable",
            "reason": "maintenance window",
            "initiated_by": "operator",
            "dry_run": true
        }"#;
        let req: LifecycleTransitionRequest = serde_json::from_str(json).unwrap();
        assert_eq!(req.action, LifecycleAction::Disable);
        assert_eq!(req.reason.as_deref(), Some("maintenance window"));
        assert_eq!(req.initiated_by.as_deref(), Some("operator"));
        assert!(req.dry_run);
    }

    #[test]
    fn lifecycle_transition_response_roundtrip() {
        let response = LifecycleTransitionResponse {
            connector_id: "fcp.test:echo:1.0.0".to_string(),
            action: LifecycleAction::Enable,
            dry_run: false,
            previous_desired_state: DesiredRuntimeState::Disabled,
            current_desired_state: DesiredRuntimeState::Enabled,
            observed_state: ObservedRuntimeState::Stopped,
            lifecycle_status: None,
            journal_sequence: 42,
            transitioned_at: Utc::now(),
        };
        let json = serde_json::to_string(&response).unwrap();
        let parsed: LifecycleTransitionResponse = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.connector_id, "fcp.test:echo:1.0.0");
        assert_eq!(parsed.action, LifecycleAction::Enable);
        assert_eq!(parsed.previous_desired_state, DesiredRuntimeState::Disabled);
        assert_eq!(parsed.current_desired_state, DesiredRuntimeState::Enabled);
        assert_eq!(parsed.journal_sequence, 42);
    }

    // ── JournalQueryRequest serde ──

    #[test]
    fn journal_query_request_defaults() {
        let json = r"{}";
        let req: JournalQueryRequest = serde_json::from_str(json).unwrap();
        assert!(req.connector_id.is_none());
        assert_eq!(req.after_sequence, 0);
        assert_eq!(req.limit, 100);
    }

    #[test]
    fn journal_query_request_with_filter() {
        let json = r#"{"connector_id":"fcp.test:echo:1.0.0","after_sequence":10,"limit":50}"#;
        let req: JournalQueryRequest = serde_json::from_str(json).unwrap();
        assert_eq!(req.connector_id.as_deref(), Some("fcp.test:echo:1.0.0"));
        assert_eq!(req.after_sequence, 10);
        assert_eq!(req.limit, 50);
    }

    #[test]
    fn journal_query_response_roundtrip() {
        let response = JournalQueryResponse {
            entries: Vec::new(),
            total_entries: 42,
            latest_sequence: 100,
        };
        let json = serde_json::to_string(&response).unwrap();
        let parsed: JournalQueryResponse = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.total_entries, 42);
        assert_eq!(parsed.latest_sequence, 100);
        assert!(parsed.entries.is_empty());
    }

    // ── execute_lifecycle_transition integration ──

    #[fcp_async_core::runtime::test]
    async fn lifecycle_transition_enable_dry_run() {
        let store = HostAdminStateStore::new();
        let connector_id = ConnectorId::from_static("fcp.test:echo:1.0.0");
        let summaries = [connector_summary(
            connector_id.clone(),
            true,
            ConnectorHealth::healthy(),
        )];
        store
            .reconcile_registered_connectors(&summaries)
            .await
            .unwrap();

        let request = LifecycleTransitionRequest {
            action: LifecycleAction::Enable,
            reason: None,
            initiated_by: None,
            dry_run: true,
        };
        let response = store
            .execute_lifecycle_transition(&connector_id, &request)
            .await
            .unwrap();
        assert!(response.dry_run);
        assert_eq!(response.current_desired_state, DesiredRuntimeState::Enabled);
        assert_eq!(response.action, LifecycleAction::Enable);
    }

    #[fcp_async_core::runtime::test]
    async fn lifecycle_transition_enable_persists() {
        let store = HostAdminStateStore::new();
        let connector_id = ConnectorId::from_static("fcp.test:echo:1.0.0");
        let summaries = [connector_summary(
            connector_id.clone(),
            true,
            ConnectorHealth::healthy(),
        )];
        store
            .reconcile_registered_connectors(&summaries)
            .await
            .unwrap();

        let request = LifecycleTransitionRequest {
            action: LifecycleAction::Enable,
            reason: Some("go live".to_string()),
            initiated_by: Some("operator".to_string()),
            dry_run: false,
        };
        let response = store
            .execute_lifecycle_transition(&connector_id, &request)
            .await
            .unwrap();
        assert!(!response.dry_run);
        assert_eq!(response.current_desired_state, DesiredRuntimeState::Enabled);
        assert!(response.journal_sequence > 0);

        let status = store.connector_status(&connector_id).await.unwrap();
        assert_eq!(status.desired_state, DesiredRuntimeState::Enabled);
    }

    #[fcp_async_core::runtime::test]
    async fn lifecycle_transition_disable() {
        let store = HostAdminStateStore::new();
        let connector_id = ConnectorId::from_static("fcp.test:echo:1.0.0");
        let summaries = [connector_summary(
            connector_id.clone(),
            true,
            ConnectorHealth::healthy(),
        )];
        store
            .reconcile_registered_connectors(&summaries)
            .await
            .unwrap();

        // Enable first.
        let enable = LifecycleTransitionRequest {
            action: LifecycleAction::Enable,
            reason: None,
            initiated_by: None,
            dry_run: false,
        };
        store
            .execute_lifecycle_transition(&connector_id, &enable)
            .await
            .unwrap();

        // Then disable.
        let disable = LifecycleTransitionRequest {
            action: LifecycleAction::Disable,
            reason: Some("maintenance".to_string()),
            initiated_by: None,
            dry_run: false,
        };
        let response = store
            .execute_lifecycle_transition(&connector_id, &disable)
            .await
            .unwrap();
        assert_eq!(
            response.previous_desired_state,
            DesiredRuntimeState::Enabled
        );
        assert_eq!(
            response.current_desired_state,
            DesiredRuntimeState::Disabled
        );
    }

    #[fcp_async_core::runtime::test]
    async fn lifecycle_transition_uninstall() {
        let store = HostAdminStateStore::new();
        let connector_id = ConnectorId::from_static("fcp.test:echo:1.0.0");
        let summaries = [connector_summary(
            connector_id.clone(),
            true,
            ConnectorHealth::healthy(),
        )];
        store
            .reconcile_registered_connectors(&summaries)
            .await
            .unwrap();

        let request = LifecycleTransitionRequest {
            action: LifecycleAction::Uninstall,
            reason: Some("no longer needed".to_string()),
            initiated_by: None,
            dry_run: false,
        };
        let response = store
            .execute_lifecycle_transition(&connector_id, &request)
            .await
            .unwrap();
        assert_eq!(
            response.current_desired_state,
            DesiredRuntimeState::Uninstalled
        );
    }

    #[fcp_async_core::runtime::test]
    async fn lifecycle_transition_restart_sets_enabled() {
        let store = HostAdminStateStore::new();
        let connector_id = ConnectorId::from_static("fcp.test:echo:1.0.0");
        let summaries = [connector_summary(
            connector_id.clone(),
            true,
            ConnectorHealth::healthy(),
        )];
        store
            .reconcile_registered_connectors(&summaries)
            .await
            .unwrap();

        let request = LifecycleTransitionRequest {
            action: LifecycleAction::Restart,
            reason: None,
            initiated_by: None,
            dry_run: false,
        };
        let response = store
            .execute_lifecycle_transition(&connector_id, &request)
            .await
            .unwrap();
        assert_eq!(response.action, LifecycleAction::Restart);
        assert_eq!(response.current_desired_state, DesiredRuntimeState::Enabled);
    }

    #[fcp_async_core::runtime::test]
    async fn lifecycle_transition_reload_sets_enabled() {
        let store = HostAdminStateStore::new();
        let connector_id = ConnectorId::from_static("fcp.test:echo:1.0.0");
        let summaries = [connector_summary(
            connector_id.clone(),
            true,
            ConnectorHealth::healthy(),
        )];
        store
            .reconcile_registered_connectors(&summaries)
            .await
            .unwrap();

        let request = LifecycleTransitionRequest {
            action: LifecycleAction::Reload,
            reason: None,
            initiated_by: None,
            dry_run: false,
        };
        let response = store
            .execute_lifecycle_transition(&connector_id, &request)
            .await
            .unwrap();
        assert_eq!(response.action, LifecycleAction::Reload);
        assert_eq!(response.current_desired_state, DesiredRuntimeState::Enabled);
    }

    #[fcp_async_core::runtime::test]
    async fn lifecycle_transition_not_found() {
        let store = HostAdminStateStore::new();
        let connector_id = ConnectorId::from_static("fcp.test:ghost:1.0.0");
        let request = LifecycleTransitionRequest {
            action: LifecycleAction::Enable,
            reason: None,
            initiated_by: None,
            dry_run: false,
        };
        let result = store
            .execute_lifecycle_transition(&connector_id, &request)
            .await;
        assert!(result.is_err());
    }

    fn canary_promotion_record(connector_id: &ConnectorId) -> LifecycleRecord {
        let mut record = LifecycleRecord::new(connector_id.clone(), Version::new(2, 0, 0))
            .with_previous_version(Version::new(1, 0, 0));
        record
            .transition(
                LifecycleState::Installing,
                TransitionReason::InstallComplete,
            )
            .unwrap();
        record
            .transition(
                LifecycleState::Canary,
                TransitionReason::NewVersion {
                    from_version: "1.0.0".to_owned(),
                    to_version: "2.0.0".to_owned(),
                },
            )
            .unwrap();
        record.health.success_rate = 83;
        record
    }

    fn promotion_request(dry_run: bool) -> LifecycleTransitionRequest {
        LifecycleTransitionRequest {
            action: LifecycleAction::Promote,
            reason: Some("promote admitted canary".to_owned()),
            initiated_by: Some("operator".to_owned()),
            dry_run,
        }
    }

    #[fcp_async_core::runtime::test]
    async fn lifecycle_transition_promote_preview_and_live_reject_missing_record() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("admin.json");
        let store = HostAdminStateStore::with_state_path(path.clone()).unwrap();
        let connector_id = ConnectorId::from_static("fcp.test:echo:1.0.0");
        store
            .set_desired_state(&connector_id, DesiredRuntimeState::Enabled, None)
            .await
            .unwrap();
        store
            .set_observed_state(&connector_id, ObservedRuntimeState::Running, None)
            .await
            .unwrap();
        let before = store.connector_status(&connector_id).await.unwrap();
        let persisted = std::fs::read(&path).unwrap();

        for dry_run in [true, false] {
            let result = store
                .execute_lifecycle_transition(&connector_id, &promotion_request(dry_run))
                .await;
            assert!(matches!(
                result,
                Err(LifecycleError::NotFound { connector_id: missing }) if missing == connector_id
            ));
            let after = store.connector_status(&connector_id).await.unwrap();
            assert_eq!(after.desired_state, before.desired_state);
            assert_eq!(after.observed_state, before.observed_state);
            assert_eq!(after.last_journal_sequence, before.last_journal_sequence);
            assert!(after.lifecycle.is_none());
            assert_eq!(std::fs::read(&path).unwrap(), persisted);
        }
    }

    #[fcp_async_core::runtime::test]
    async fn lifecycle_transition_promote_preview_and_live_reject_ineligible_records() {
        for invalid_state in [LifecycleState::Pending, LifecycleState::Production] {
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("admin.json");
            let store = HostAdminStateStore::with_state_path(path.clone()).unwrap();
            let connector_id = ConnectorId::from_static("fcp.test:echo:1.0.0");
            let record = if invalid_state == LifecycleState::Production {
                let mut record = canary_promotion_record(&connector_id);
                record
                    .transition(
                        LifecycleState::Production,
                        TransitionReason::ManualPromotion,
                    )
                    .unwrap();
                record
            } else {
                LifecycleRecord::new(connector_id.clone(), Version::new(2, 0, 0))
            };
            store.save(&record).await.unwrap();
            store
                .set_desired_state(&connector_id, DesiredRuntimeState::Enabled, None)
                .await
                .unwrap();
            let before = store.connector_status(&connector_id).await.unwrap();
            let persisted = std::fs::read(&path).unwrap();

            for dry_run in [true, false] {
                let result = store
                    .execute_lifecycle_transition(&connector_id, &promotion_request(dry_run))
                    .await;
                assert!(matches!(
                    result,
                    Err(LifecycleError::InvalidTransition { from, to })
                        if from == invalid_state && to == LifecycleState::Production
                ));
                let after = store.connector_status(&connector_id).await.unwrap();
                assert_eq!(after.desired_state, before.desired_state);
                assert_eq!(after.observed_state, before.observed_state);
                assert_eq!(after.last_journal_sequence, before.last_journal_sequence);
                assert_eq!(after.lifecycle.unwrap().state, invalid_state);
                assert_eq!(std::fs::read(&path).unwrap(), persisted);
            }
        }
    }

    #[fcp_async_core::runtime::test]
    async fn lifecycle_transition_promote_preview_preserves_canary_until_live_commit() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("admin.json");
        let store = HostAdminStateStore::with_state_path(path.clone()).unwrap();
        let connector_id = ConnectorId::from_static("fcp.test:echo:1.0.0");
        let record = canary_promotion_record(&connector_id);
        store.save(&record).await.unwrap();
        store
            .set_observed_state(&connector_id, ObservedRuntimeState::Degraded, None)
            .await
            .unwrap();
        let before = store.connector_status(&connector_id).await.unwrap();
        let persisted = std::fs::read(&path).unwrap();
        let journal_query = JournalQueryRequest {
            connector_id: Some(connector_id.to_string()),
            after_sequence: before.last_journal_sequence,
            limit: 10,
        };

        let preview = store
            .execute_lifecycle_transition(&connector_id, &promotion_request(true))
            .await
            .unwrap();
        assert!(preview.dry_run);
        assert_eq!(preview.connector_id, connector_id.as_str());
        assert_eq!(preview.action, LifecycleAction::Promote);
        assert_eq!(preview.current_desired_state, DesiredRuntimeState::Enabled);
        assert_eq!(preview.observed_state, ObservedRuntimeState::Degraded);
        assert_eq!(preview.journal_sequence, before.last_journal_sequence);
        assert_eq!(
            preview.lifecycle_status.unwrap().state,
            LifecycleState::Canary
        );
        assert!(store.query_journal(&journal_query).await.entries.is_empty());
        assert_eq!(std::fs::read(&path).unwrap(), persisted);
        assert_eq!(
            serde_json::to_value(
                store
                    .connector_state(&connector_id)
                    .await
                    .unwrap()
                    .lifecycle
                    .unwrap()
            )
            .unwrap(),
            serde_json::to_value(&record).unwrap()
        );

        drop(store);
        let store = HostAdminStateStore::with_state_path(path.clone()).unwrap();
        let reopened = store.connector_status(&connector_id).await.unwrap();
        assert_eq!(reopened.lifecycle.unwrap().state, LifecycleState::Canary);
        assert_eq!(reopened.last_journal_sequence, before.last_journal_sequence);
        let live = store
            .execute_lifecycle_transition(&connector_id, &promotion_request(false))
            .await
            .unwrap();
        assert!(!live.dry_run);
        assert_eq!(live.action, preview.action);
        assert_eq!(live.current_desired_state, preview.current_desired_state);
        assert!(live.journal_sequence > preview.journal_sequence);
        assert_eq!(
            live.lifecycle_status.unwrap().state,
            LifecycleState::Production
        );
        let journal = store.query_journal(&journal_query).await;
        assert_eq!(journal.entries.len(), 2);
        assert!(matches!(
            &journal.entries[0].mutation,
            AdminStateMutation::LifecycleRecordSaved {
                state: LifecycleState::Production,
                ..
            }
        ));
        assert!(matches!(
            &journal.entries[1].mutation,
            AdminStateMutation::DesiredStateSet {
                desired_state: DesiredRuntimeState::Enabled
            }
        ));
        let promoted = store
            .connector_state(&connector_id)
            .await
            .unwrap()
            .lifecycle
            .unwrap();
        assert_eq!(promoted.transitions.len(), record.transitions.len() + 1);
        assert_eq!(
            promoted.transitions.last().unwrap().reason,
            TransitionReason::AutoPromotion { health_score: 83 }
        );
        assert_ne!(std::fs::read(&path).unwrap(), persisted);
        drop(store);
        let reopened = HostAdminStateStore::with_state_path(path).unwrap();
        let after = reopened.connector_status(&connector_id).await.unwrap();
        assert_eq!(after.desired_state, DesiredRuntimeState::Enabled);
        assert_eq!(after.lifecycle.unwrap().state, LifecycleState::Production);
        assert_eq!(after.last_journal_sequence, live.journal_sequence);
    }

    // ── query_journal integration ──

    #[fcp_async_core::runtime::test]
    async fn query_journal_empty() {
        let store = HostAdminStateStore::new();
        let request = JournalQueryRequest {
            connector_id: None,
            after_sequence: 0,
            limit: 100,
        };
        let response = store.query_journal(&request).await;
        assert!(response.entries.is_empty());
        assert_eq!(response.total_entries, 0);
        assert_eq!(response.latest_sequence, 0);
    }

    #[fcp_async_core::runtime::test]
    async fn query_journal_after_transitions() {
        let store = HostAdminStateStore::new();
        let connector_id = ConnectorId::from_static("fcp.test:echo:1.0.0");
        let summaries = [connector_summary(
            connector_id.clone(),
            true,
            ConnectorHealth::healthy(),
        )];
        store
            .reconcile_registered_connectors(&summaries)
            .await
            .unwrap();

        // Perform transitions.
        let enable = LifecycleTransitionRequest {
            action: LifecycleAction::Enable,
            reason: None,
            initiated_by: Some("test".to_string()),
            dry_run: false,
        };
        store
            .execute_lifecycle_transition(&connector_id, &enable)
            .await
            .unwrap();

        let disable = LifecycleTransitionRequest {
            action: LifecycleAction::Disable,
            reason: None,
            initiated_by: Some("test".to_string()),
            dry_run: false,
        };
        store
            .execute_lifecycle_transition(&connector_id, &disable)
            .await
            .unwrap();

        // Query all entries.
        let request = JournalQueryRequest {
            connector_id: None,
            after_sequence: 0,
            limit: 100,
        };
        let response = store.query_journal(&request).await;
        assert!(response.total_entries >= 2);
        assert!(response.latest_sequence > 0);
    }

    #[fcp_async_core::runtime::test]
    async fn query_journal_with_connector_filter() {
        let store = HostAdminStateStore::new();
        let c1 = ConnectorId::from_static("fcp.test:alpha:1.0.0");
        let c2 = ConnectorId::from_static("fcp.test:beta:1.0.0");
        let summaries = [
            connector_summary(c1.clone(), true, ConnectorHealth::healthy()),
            connector_summary(c2.clone(), true, ConnectorHealth::healthy()),
        ];
        store
            .reconcile_registered_connectors(&summaries)
            .await
            .unwrap();

        let enable_c1 = LifecycleTransitionRequest {
            action: LifecycleAction::Enable,
            reason: None,
            initiated_by: None,
            dry_run: false,
        };
        store
            .execute_lifecycle_transition(&c1, &enable_c1)
            .await
            .unwrap();

        let enable_c2 = LifecycleTransitionRequest {
            action: LifecycleAction::Enable,
            reason: None,
            initiated_by: None,
            dry_run: false,
        };
        store
            .execute_lifecycle_transition(&c2, &enable_c2)
            .await
            .unwrap();

        // Filter to c1 only.
        let request = JournalQueryRequest {
            connector_id: Some("fcp.test:alpha:1.0.0".to_string()),
            after_sequence: 0,
            limit: 100,
        };
        let response = store.query_journal(&request).await;
        for entry in &response.entries {
            assert_eq!(entry.connector_id.as_str(), "fcp.test:alpha:1.0.0");
        }
    }

    #[fcp_async_core::runtime::test]
    async fn query_journal_respects_after_sequence() {
        let store = HostAdminStateStore::new();
        let connector_id = ConnectorId::from_static("fcp.test:echo:1.0.0");
        let summaries = [connector_summary(
            connector_id.clone(),
            true,
            ConnectorHealth::healthy(),
        )];
        store
            .reconcile_registered_connectors(&summaries)
            .await
            .unwrap();

        // Two transitions.
        for action in [LifecycleAction::Enable, LifecycleAction::Disable] {
            let req = LifecycleTransitionRequest {
                action,
                reason: None,
                initiated_by: None,
                dry_run: false,
            };
            store
                .execute_lifecycle_transition(&connector_id, &req)
                .await
                .unwrap();
        }

        // Get all entries to find a midpoint.
        let all = store
            .query_journal(&JournalQueryRequest {
                connector_id: None,
                after_sequence: 0,
                limit: 1000,
            })
            .await;
        let total = all.entries.len();
        assert!(total >= 2);

        // Query after the first entry.
        let first_seq = all.entries[0].sequence;
        let after_first = store
            .query_journal(&JournalQueryRequest {
                connector_id: None,
                after_sequence: first_seq,
                limit: 1000,
            })
            .await;
        assert!(after_first.entries.len() < total);
        for entry in &after_first.entries {
            assert!(entry.sequence > first_seq);
        }
    }

    #[fcp_async_core::runtime::test]
    async fn query_journal_respects_limit() {
        let store = HostAdminStateStore::new();
        let connector_id = ConnectorId::from_static("fcp.test:echo:1.0.0");
        let summaries = [connector_summary(
            connector_id.clone(),
            true,
            ConnectorHealth::healthy(),
        )];
        store
            .reconcile_registered_connectors(&summaries)
            .await
            .unwrap();

        // Several transitions to create journal entries.
        for action in [
            LifecycleAction::Enable,
            LifecycleAction::Disable,
            LifecycleAction::Enable,
        ] {
            let req = LifecycleTransitionRequest {
                action,
                reason: None,
                initiated_by: None,
                dry_run: false,
            };
            store
                .execute_lifecycle_transition(&connector_id, &req)
                .await
                .unwrap();
        }

        let request = JournalQueryRequest {
            connector_id: None,
            after_sequence: 0,
            limit: 1,
        };
        let response = store.query_journal(&request).await;
        assert_eq!(response.entries.len(), 1);
    }

    // ── Lifecycle action target mapping ──

    #[test]
    fn lifecycle_action_target_desired_state() {
        assert_eq!(
            lifecycle_action_target(LifecycleAction::Enable),
            DesiredRuntimeState::Enabled
        );
        assert_eq!(
            lifecycle_action_target(LifecycleAction::Disable),
            DesiredRuntimeState::Disabled
        );
        assert_eq!(
            lifecycle_action_target(LifecycleAction::Restart),
            DesiredRuntimeState::Enabled
        );
        assert_eq!(
            lifecycle_action_target(LifecycleAction::Reload),
            DesiredRuntimeState::Enabled
        );
        assert_eq!(
            lifecycle_action_target(LifecycleAction::Uninstall),
            DesiredRuntimeState::Uninstalled
        );
        assert_eq!(
            lifecycle_action_target(LifecycleAction::Promote),
            DesiredRuntimeState::Enabled
        );
    }

    // ── LogSeverity serde ──

    #[test]
    fn log_severity_serializes_snake_case() {
        assert_eq!(
            serde_json::to_string(&LogSeverity::Debug).unwrap(),
            r#""debug""#
        );
        assert_eq!(
            serde_json::to_string(&LogSeverity::Error).unwrap(),
            r#""error""#
        );
    }

    #[test]
    fn host_log_entry_roundtrip() {
        let entry = HostLogEntry {
            sequence: 1,
            connector_id: Some("fcp.test:echo:1.0.0".to_string()),
            severity: LogSeverity::Info,
            message: "connector started".to_string(),
            fields: BTreeMap::new(),
            timestamp: Utc::now(),
        };
        let json = serde_json::to_string(&entry).unwrap();
        let parsed: HostLogEntry = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.sequence, 1);
        assert_eq!(parsed.severity, LogSeverity::Info);
    }

    #[test]
    fn log_query_request_defaults() {
        let json = r"{}";
        let req: LogQueryRequest = serde_json::from_str(json).unwrap();
        assert!(req.connector_id.is_none());
        assert!(req.min_severity.is_none());
        assert_eq!(req.after_sequence, 0);
        assert_eq!(req.limit, 100);
    }

    // ── HostEventKind serde ──

    #[test]
    fn host_event_kind_serializes_all_variants() {
        let kinds = [
            HostEventKind::LifecycleTransition,
            HostEventKind::HealthCheck,
            HostEventKind::ConfigRevision,
            HostEventKind::RolloutDecision,
            HostEventKind::SupplyChainVerification,
            HostEventKind::DriftDetected,
            HostEventKind::ConnectorStateChange,
        ];
        for kind in kinds {
            let json = serde_json::to_string(&kind).unwrap();
            let parsed: HostEventKind = serde_json::from_str(&json).unwrap();
            assert_eq!(parsed, kind);
        }
    }

    #[test]
    fn host_event_roundtrip() {
        let event = HostEvent {
            event_id: "evt-1".to_string(),
            kind: HostEventKind::LifecycleTransition,
            connector_id: Some("fcp.test:echo:1.0.0".to_string()),
            summary: "enabled".to_string(),
            payload: Some(serde_json::json!({"state": "enabled"})),
            timestamp: Utc::now(),
            acknowledged: false,
        };
        let json = serde_json::to_string(&event).unwrap();
        let parsed: HostEvent = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.event_id, "evt-1");
        assert!(!parsed.acknowledged);
    }

    #[test]
    fn event_query_request_defaults() {
        let json = r"{}";
        let req: EventQueryRequest = serde_json::from_str(json).unwrap();
        assert!(req.connector_id.is_none());
        assert!(req.kind.is_none());
        assert!(!req.unacknowledged_only);
        assert_eq!(req.limit, 100);
    }

    #[test]
    fn event_acknowledge_request_roundtrip() {
        let req = EventAcknowledgeRequest {
            event_ids: vec!["evt-1".to_string(), "evt-2".to_string()],
        };
        let json = serde_json::to_string(&req).unwrap();
        let parsed: EventAcknowledgeRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.event_ids.len(), 2);
    }

    #[test]
    fn receipt_query_request_roundtrip() {
        let req = ReceiptQueryRequest {
            connector_id: "fcp.test:echo:1.0.0".to_string(),
            operation: Some("send_message".to_string()),
            after: None,
            limit: 50,
        };
        let json = serde_json::to_string(&req).unwrap();
        let parsed: ReceiptQueryRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.connector_id, "fcp.test:echo:1.0.0");
        assert_eq!(parsed.operation.as_deref(), Some("send_message"));
    }

    #[test]
    fn receipt_summary_roundtrip() {
        let receipt = ReceiptSummary {
            receipt_id: "rcpt-1".to_string(),
            connector_id: "fcp.test:echo:1.0.0".to_string(),
            operation: "send_message".to_string(),
            success: true,
            duration_ms: 42,
            idempotency_key: None,
            executed_at: Utc::now(),
        };
        let json = serde_json::to_string(&receipt).unwrap();
        let parsed: ReceiptSummary = serde_json::from_str(&json).unwrap();
        assert!(parsed.success);
        assert_eq!(parsed.duration_ms, 42);
    }

    fn test_receipt_summary(connector_id: &str, operation: &str, success: bool) -> ReceiptSummary {
        ReceiptSummary {
            receipt_id: format!("rcpt-{connector_id}-{operation}"),
            connector_id: connector_id.to_string(),
            operation: operation.to_string(),
            success,
            duration_ms: 42,
            idempotency_key: Some(format!("idem-{operation}")),
            executed_at: Utc::now(),
        }
    }

    // ── Log store integration ──

    #[fcp_async_core::runtime::test]
    async fn append_and_query_logs() {
        let store = HostAdminStateStore::new();

        store
            .append_log(
                Some("fcp.test:echo:1.0.0"),
                LogSeverity::Info,
                "connector started".to_string(),
                BTreeMap::new(),
            )
            .await;
        store
            .append_log(
                Some("fcp.test:echo:1.0.0"),
                LogSeverity::Error,
                "connection failed".to_string(),
                BTreeMap::new(),
            )
            .await;

        let all = store
            .query_logs(&LogQueryRequest {
                connector_id: None,
                min_severity: None,
                after_sequence: 0,
                limit: 100,
            })
            .await;
        assert_eq!(all.entries.len(), 2);
    }

    #[fcp_async_core::runtime::test]
    async fn query_logs_severity_filter() {
        let store = HostAdminStateStore::new();

        store
            .append_log(
                None,
                LogSeverity::Debug,
                "debug msg".to_string(),
                BTreeMap::new(),
            )
            .await;
        store
            .append_log(
                None,
                LogSeverity::Error,
                "error msg".to_string(),
                BTreeMap::new(),
            )
            .await;

        let errors_only = store
            .query_logs(&LogQueryRequest {
                connector_id: None,
                min_severity: Some(LogSeverity::Error),
                after_sequence: 0,
                limit: 100,
            })
            .await;
        assert_eq!(errors_only.entries.len(), 1);
        assert_eq!(errors_only.entries[0].severity, LogSeverity::Error);
    }

    #[fcp_async_core::runtime::test]
    async fn query_logs_connector_filter() {
        let store = HostAdminStateStore::new();

        store
            .append_log(
                Some("fcp.test:alpha:1.0.0"),
                LogSeverity::Info,
                "alpha log".to_string(),
                BTreeMap::new(),
            )
            .await;
        store
            .append_log(
                Some("fcp.test:beta:1.0.0"),
                LogSeverity::Info,
                "beta log".to_string(),
                BTreeMap::new(),
            )
            .await;

        let alpha_only = store
            .query_logs(&LogQueryRequest {
                connector_id: Some("fcp.test:alpha:1.0.0".to_string()),
                min_severity: None,
                after_sequence: 0,
                limit: 100,
            })
            .await;
        assert_eq!(alpha_only.entries.len(), 1);
        assert_eq!(
            alpha_only.entries[0].connector_id.as_deref(),
            Some("fcp.test:alpha:1.0.0")
        );
    }

    // ── Event store integration ──

    #[fcp_async_core::runtime::test]
    async fn emit_and_query_events() {
        let store = HostAdminStateStore::new();

        store
            .emit_event(
                HostEventKind::LifecycleTransition,
                Some("fcp.test:echo:1.0.0"),
                "connector enabled".to_string(),
                None,
            )
            .await;
        store
            .emit_event(
                HostEventKind::HealthCheck,
                Some("fcp.test:echo:1.0.0"),
                "health ok".to_string(),
                None,
            )
            .await;

        let all = store
            .query_events(&EventQueryRequest {
                connector_id: None,
                kind: None,
                unacknowledged_only: false,
                limit: 100,
            })
            .await;
        assert_eq!(all.events.len(), 2);
        assert_eq!(all.unacknowledged_count, 2);
    }

    #[fcp_async_core::runtime::test]
    async fn query_events_by_kind() {
        let store = HostAdminStateStore::new();

        store
            .emit_event(
                HostEventKind::LifecycleTransition,
                None,
                "transition".to_string(),
                None,
            )
            .await;
        store
            .emit_event(HostEventKind::HealthCheck, None, "check".to_string(), None)
            .await;

        let transitions = store
            .query_events(&EventQueryRequest {
                connector_id: None,
                kind: Some(HostEventKind::LifecycleTransition),
                unacknowledged_only: false,
                limit: 100,
            })
            .await;
        assert_eq!(transitions.events.len(), 1);
        assert_eq!(
            transitions.events[0].kind,
            HostEventKind::LifecycleTransition
        );
    }

    #[fcp_async_core::runtime::test]
    async fn acknowledge_events_and_filter() {
        let store = HostAdminStateStore::new();

        store
            .emit_event(
                HostEventKind::DriftDetected,
                None,
                "drift".to_string(),
                None,
            )
            .await;
        store
            .emit_event(HostEventKind::HealthCheck, None, "ok".to_string(), None)
            .await;

        // Get all events.
        let all = store
            .query_events(&EventQueryRequest {
                connector_id: None,
                kind: None,
                unacknowledged_only: false,
                limit: 100,
            })
            .await;
        assert_eq!(all.events.len(), 2);

        // Acknowledge the first one.
        let ack_response = store
            .acknowledge_events(&EventAcknowledgeRequest {
                event_ids: vec![all.events[0].event_id.clone()],
            })
            .await
            .expect("acknowledgement should commit");
        assert_eq!(ack_response.acknowledged_count, 1);
        assert!(ack_response.not_found.is_empty());

        // Query unacknowledged only.
        let unacked = store
            .query_events(&EventQueryRequest {
                connector_id: None,
                kind: None,
                unacknowledged_only: true,
                limit: 100,
            })
            .await;
        assert_eq!(unacked.events.len(), 1);
        assert_eq!(unacked.unacknowledged_count, 1);
    }

    #[fcp_async_core::runtime::test]
    async fn acknowledge_events_commit_once_and_survive_restart() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("events.json");
        let store = HostAdminStateStore::with_state_path(path.clone()).unwrap();
        for summary in ["first", "second", "third"] {
            store
                .emit_event(HostEventKind::HealthCheck, None, summary.to_owned(), None)
                .await;
        }
        let response = store
            .acknowledge_events(&EventAcknowledgeRequest {
                event_ids: vec![
                    "evt-1".to_owned(),
                    "evt-1".to_owned(),
                    "not-retained".to_owned(),
                    "evt-3".to_owned(),
                ],
            })
            .await
            .expect("acknowledgements must commit before returning success");
        assert_eq!(response.acknowledged_count, 2);
        assert_eq!(response.not_found, vec!["not-retained"]);
        drop(store);

        let reopened = HostAdminStateStore::with_state_path(path.clone()).unwrap();
        let page = reopened
            .query_events_page(&event_page_request(10, None))
            .await;
        assert_eq!(
            page.events
                .iter()
                .map(|event| event.acknowledged)
                .collect::<Vec<_>>(),
            vec![true, false, true]
        );
        let repeated = reopened
            .acknowledge_events(&EventAcknowledgeRequest {
                event_ids: vec!["evt-1".to_owned(), "evt-3".to_owned()],
            })
            .await
            .expect("committed acknowledgements are idempotent after restart");
        assert_eq!(repeated.acknowledged_count, 0);
        assert!(repeated.not_found.is_empty());
        let mut unacknowledged = event_page_request(10, None);
        unacknowledged.query.unacknowledged_only = true;
        let page = reopened.query_events_page(&unacknowledged).await;
        assert_eq!(page.events.len(), 1);
        assert_eq!(page.events[0].event_id, "evt-2");
        drop(reopened);

        let reopened_again = HostAdminStateStore::with_state_path(path).unwrap();
        let page = reopened_again.query_events_page(&unacknowledged).await;
        assert_eq!(page.events.len(), 1);
        assert_eq!(page.events[0].event_id, "evt-2");
    }

    #[fcp_async_core::runtime::test]
    async fn acknowledge_events_persistence_failure_never_reports_success_or_lifts_fence() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("events.json");
        let mut store = HostAdminStateStore::with_state_path(path.clone()).unwrap();
        store
            .emit_event(
                HostEventKind::HealthCheck,
                None,
                "retained".to_owned(),
                None,
            )
            .await;
        let committed = std::fs::read(&path).unwrap();
        let blocked_parent = directory.path().join("not-a-directory");
        std::fs::write(&blocked_parent, b"preserved obstruction").unwrap();
        store.state_path = Some(blocked_parent.join("events.json"));
        let request = EventAcknowledgeRequest {
            event_ids: vec!["evt-1".to_owned()],
        };

        let error = store
            .acknowledge_events(&request)
            .await
            .expect_err("a failed snapshot write cannot acknowledge an event");
        assert!(
            error
                .to_string()
                .contains("could not persist admin state file")
        );
        let page = store.query_events_page(&event_page_request(10, None)).await;
        assert_eq!(page.events.len(), 1);
        assert!(!page.events[0].acknowledged);
        assert_eq!(std::fs::read(&path).unwrap(), committed);

        // Restoring a writable destination does not make an uncertain store
        // reusable. Keep the unrelated obstruction intact throughout recovery.
        store.state_path = Some(path.clone());
        let retry = store
            .acknowledge_events(&request)
            .await
            .expect_err("an uncertain store must remain fenced");
        assert!(retry.to_string().contains("writes are fenced"));
        assert_eq!(std::fs::read(&path).unwrap(), committed);
        assert_eq!(
            std::fs::read(&blocked_parent).unwrap(),
            b"preserved obstruction"
        );
        drop(store);

        let reopened = HostAdminStateStore::with_state_path(path.clone()).unwrap();
        let retained = reopened
            .query_events_page(&event_page_request(10, None))
            .await;
        assert_eq!(retained.events.len(), 1);
        assert!(!retained.events[0].acknowledged);
        let response = reopened.acknowledge_events(&request).await.unwrap();
        assert_eq!(response.acknowledged_count, 1);
        assert!(response.not_found.is_empty());
        drop(reopened);

        let confirmed = HostAdminStateStore::with_state_path(path).unwrap();
        let page = confirmed
            .query_events_page(&event_page_request(10, None))
            .await;
        assert_eq!(page.events.len(), 1);
        assert!(page.events[0].acknowledged);
    }

    fn event_page_request(limit: usize, after: Option<&str>) -> EventPageQueryRequest {
        EventPageQueryRequest {
            query: EventQueryRequest {
                connector_id: None,
                kind: None,
                unacknowledged_only: false,
                limit,
            },
            after_event_id: after.map(str::to_owned),
        }
    }

    #[fcp_async_core::runtime::test]
    async fn event_pages_resume_across_restart_and_new_events() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("events.json");
        let store = HostAdminStateStore::with_state_path(path.clone()).unwrap();
        for summary in ["first", "second", "third"] {
            store
                .emit_event(HostEventKind::HealthCheck, None, summary.to_owned(), None)
                .await;
        }

        let first = store.query_events_page(&event_page_request(2, None)).await;
        assert_eq!(
            first
                .events
                .iter()
                .map(|event| event.summary.as_str())
                .collect::<Vec<_>>(),
            vec!["first", "second"]
        );
        assert!(first.has_more);
        assert_eq!(first.cursor_found, None);
        assert_eq!(first.after_event_id, None);
        assert_eq!(first.next_cursor.as_deref(), Some("evt-2"));
        drop(store);

        let reopened = HostAdminStateStore::with_state_path(path).unwrap();
        reopened
            .emit_event(HostEventKind::HealthCheck, None, "fourth".to_owned(), None)
            .await;
        let second = reopened
            .query_events_page(&event_page_request(2, first.next_cursor.as_deref()))
            .await;
        assert_eq!(
            second
                .events
                .iter()
                .map(|event| event.summary.as_str())
                .collect::<Vec<_>>(),
            vec!["third", "fourth"]
        );
        assert_eq!(second.after_event_id.as_deref(), Some("evt-2"));
        assert_eq!(second.cursor_found, Some(true));
        assert_eq!(second.next_cursor.as_deref(), Some("evt-4"));
        assert!(!second.has_more);

        let idle = reopened
            .query_events_page(&event_page_request(2, second.next_cursor.as_deref()))
            .await;
        assert!(idle.events.is_empty());
        assert_eq!(idle.cursor_found, Some(true));
        assert_eq!(idle.next_cursor, second.next_cursor);
        assert!(!idle.has_more);
    }

    #[fcp_async_core::runtime::test]
    async fn event_pages_resolve_global_cursor_before_filters_and_acknowledgements() {
        let store = HostAdminStateStore::new();
        for (connector, kind) in [
            ("alpha", HostEventKind::HealthCheck),
            ("beta", HostEventKind::LifecycleTransition),
            ("alpha", HostEventKind::HealthCheck),
            ("beta", HostEventKind::HealthCheck),
            ("beta", HostEventKind::LifecycleTransition),
        ] {
            store
                .emit_event(kind, Some(connector), "observed".to_owned(), None)
                .await;
        }
        store
            .acknowledge_events(&EventAcknowledgeRequest {
                event_ids: vec!["evt-1".to_owned()],
            })
            .await
            .expect("acknowledgement should commit");
        let mut request = event_page_request(1, Some("evt-1"));
        request.query.connector_id = Some("alpha".to_owned());
        request.query.kind = Some(HostEventKind::HealthCheck);
        request.query.unacknowledged_only = true;
        let first = store.query_events_page(&request).await;
        assert_eq!(first.cursor_found, Some(true));
        assert_eq!(first.events.len(), 1);
        assert_eq!(first.events[0].event_id, "evt-3");
        assert!(!first.has_more);
        assert_eq!(first.next_cursor.as_deref(), Some("evt-5"));

        // The global resume anchor belongs to another connector and kind.
        // It remains valid, and prior matching history is not replayed.
        request.after_event_id = first.next_cursor;
        store
            .emit_event(
                HostEventKind::HealthCheck,
                Some("beta"),
                "skip".to_owned(),
                None,
            )
            .await;
        store
            .emit_event(
                HostEventKind::HealthCheck,
                Some("alpha"),
                "new".to_owned(),
                None,
            )
            .await;
        let second = store.query_events_page(&request).await;
        assert_eq!(second.cursor_found, Some(true));
        assert_eq!(second.events.len(), 1);
        assert_eq!(second.events[0].event_id, "evt-7");
        assert_eq!(second.next_cursor.as_deref(), Some("evt-7"));
        assert!(!second.has_more);
    }

    #[fcp_async_core::runtime::test]
    async fn event_pages_never_guess_an_unknown_resume_cursor() {
        let store = HostAdminStateStore::new();
        let empty = store.query_events_page(&event_page_request(10, None)).await;
        assert!(empty.events.is_empty());
        assert_eq!(empty.cursor_found, None);
        assert_eq!(empty.next_cursor, None);
        assert!(!empty.has_more);

        store
            .emit_event(HostEventKind::HealthCheck, None, "present".to_owned(), None)
            .await;
        for missing in ["", "evt-0", "evt-2", "evt-01", "another-journal"] {
            let page = store
                .query_events_page(&event_page_request(10, Some(missing)))
                .await;
            assert!(page.events.is_empty());
            assert_eq!(page.cursor_found, Some(false));
            assert_eq!(page.after_event_id.as_deref(), Some(missing));
            assert_eq!(page.next_cursor.as_deref(), Some(missing));
            assert!(!page.has_more);
        }
    }

    #[fcp_async_core::runtime::test]
    async fn event_pages_advance_over_filtered_history_without_losing_matches() {
        let store = HostAdminStateStore::new();
        for kind in [
            HostEventKind::HealthCheck,
            HostEventKind::LifecycleTransition,
            HostEventKind::HealthCheck,
            HostEventKind::LifecycleTransition,
        ] {
            store
                .emit_event(kind, None, "observed".to_owned(), None)
                .await;
        }
        let mut request = event_page_request(1, None);
        request.query.kind = Some(HostEventKind::HealthCheck);
        let first = store.query_events_page(&request).await;
        assert_eq!(first.events[0].event_id, "evt-1");
        assert!(first.has_more);
        assert_eq!(first.next_cursor.as_deref(), Some("evt-1"));
        request.after_event_id = first.next_cursor;
        let second = store.query_events_page(&request).await;
        assert_eq!(second.events[0].event_id, "evt-3");
        assert!(!second.has_more);
        assert_eq!(second.next_cursor.as_deref(), Some("evt-4"));

        request.after_event_id = second.next_cursor;
        store
            .emit_event(
                HostEventKind::LifecycleTransition,
                None,
                "filtered".to_owned(),
                None,
            )
            .await;
        let empty = store.query_events_page(&request).await;
        assert!(empty.events.is_empty());
        assert_eq!(empty.next_cursor.as_deref(), Some("evt-5"));
        assert!(!empty.has_more);
    }

    #[fcp_async_core::runtime::test]
    async fn event_pages_clamp_limits_and_preserve_boundary_events() {
        let store = HostAdminStateStore::new();
        {
            let mut state = store.state.write().await;
            state.events = (1..=1_001)
                .map(|sequence| HostEvent {
                    event_id: format!("evt-{sequence}"),
                    kind: HostEventKind::HealthCheck,
                    connector_id: None,
                    summary: "observed".to_owned(),
                    payload: None,
                    timestamp: Utc::now(),
                    acknowledged: false,
                })
                .collect();
            state.next_event_sequence = 1_002;
        }
        let smallest = store.query_events_page(&event_page_request(0, None)).await;
        assert_eq!(smallest.events.len(), 1);
        assert!(smallest.has_more);
        assert_eq!(smallest.next_cursor.as_deref(), Some("evt-1"));
        let largest = store
            .query_events_page(&event_page_request(usize::MAX, None))
            .await;
        assert_eq!(largest.events.len(), 1_000);
        assert!(largest.has_more);
        assert_eq!(largest.next_cursor.as_deref(), Some("evt-1000"));
        let last = store
            .query_events_page(&event_page_request(1_000, largest.next_cursor.as_deref()))
            .await;
        assert_eq!(last.events.len(), 1);
        assert_eq!(last.events[0].event_id, "evt-1001");
        assert!(!last.has_more);
    }

    #[fcp_async_core::runtime::test]
    async fn event_pages_validate_position_hints_and_accept_opaque_retained_ids() {
        let store = HostAdminStateStore::new();
        for summary in ["first", "second", "third"] {
            store
                .emit_event(HostEventKind::HealthCheck, None, summary.to_owned(), None)
                .await;
        }
        {
            let mut state = store.state.write().await;
            state.events.remove(0);
            state.events[1].event_id = "retained-opaque-id".to_owned();
        }
        let shifted = store
            .query_events_page(&event_page_request(10, Some("evt-2")))
            .await;
        assert_eq!(shifted.cursor_found, Some(true));
        assert_eq!(shifted.events.len(), 1);
        assert_eq!(shifted.events[0].summary, "third");
        assert_eq!(shifted.next_cursor.as_deref(), Some("retained-opaque-id"));
        let opaque = store
            .query_events_page(&event_page_request(10, shifted.next_cursor.as_deref()))
            .await;
        assert_eq!(opaque.cursor_found, Some(true));
        assert!(opaque.events.is_empty());
        assert!(!opaque.has_more);
    }

    #[test]
    fn event_page_wire_contract_preserves_query_defaults_and_cursor_evidence() {
        let request: EventPageQueryRequest =
            serde_json::from_value(serde_json::json!({"query": {}})).unwrap();
        assert_eq!(request.query.limit, 100);
        assert_eq!(request.after_event_id, None);
        let response = EventPageQueryResponse {
            events: Vec::new(),
            after_event_id: Some("evt-42".to_owned()),
            cursor_found: Some(false),
            next_cursor: Some("evt-42".to_owned()),
            has_more: false,
        };
        let json = serde_json::to_value(&response).unwrap();
        assert_eq!(json["cursor_found"], false);
        assert_eq!(json["after_event_id"], "evt-42");
        let parsed: EventPageQueryResponse = serde_json::from_value(json).unwrap();
        assert_eq!(parsed.next_cursor, response.next_cursor);
        assert!(!parsed.has_more);
    }

    #[fcp_async_core::runtime::test]
    async fn acknowledge_nonexistent_event() {
        let store = HostAdminStateStore::new();
        let response = store
            .acknowledge_events(&EventAcknowledgeRequest {
                event_ids: vec!["evt-999".to_string()],
            })
            .await
            .expect("missing event should be reported after commit");
        assert_eq!(response.acknowledged_count, 0);
        assert_eq!(response.not_found, vec!["evt-999"]);
    }

    #[fcp_async_core::runtime::test]
    async fn record_and_query_receipts() {
        let store = HostAdminStateStore::new();

        store
            .record_receipt(test_receipt_summary(
                "github:saas:1.0.0",
                "list_repos",
                true,
            ))
            .await
            .unwrap();

        let result = store
            .query_receipts(&ReceiptQueryRequest {
                connector_id: "github:saas:1.0.0".to_string(),
                operation: None,
                after: None,
                limit: 100,
            })
            .await;
        assert_eq!(result.receipts.len(), 1);
        assert_eq!(result.total_receipts, 1);
        assert!(result.receipts[0].success);
    }

    #[fcp_async_core::runtime::test]
    async fn query_receipts_filter_by_operation() {
        let store = HostAdminStateStore::new();

        store
            .record_receipt(test_receipt_summary(
                "github:saas:1.0.0",
                "list_repos",
                true,
            ))
            .await
            .unwrap();
        store
            .record_receipt(test_receipt_summary(
                "github:saas:1.0.0",
                "create_issue",
                false,
            ))
            .await
            .unwrap();

        let result = store
            .query_receipts(&ReceiptQueryRequest {
                connector_id: "github:saas:1.0.0".to_string(),
                operation: Some("create_issue".to_string()),
                after: None,
                limit: 100,
            })
            .await;
        assert_eq!(result.receipts.len(), 1);
        assert_eq!(result.receipts[0].operation, "create_issue");
        assert_eq!(result.total_receipts, 2);
        assert!(!result.receipts[0].success);
    }

    #[fcp_async_core::runtime::test]
    async fn query_receipts_filter_by_connector() {
        let store = HostAdminStateStore::new();

        store
            .record_receipt(test_receipt_summary(
                "github:saas:1.0.0",
                "list_repos",
                true,
            ))
            .await
            .unwrap();
        store
            .record_receipt(test_receipt_summary(
                "slack:saas:1.0.0",
                "send_message",
                true,
            ))
            .await
            .unwrap();

        let result = store
            .query_receipts(&ReceiptQueryRequest {
                connector_id: "github:saas:1.0.0".to_string(),
                operation: None,
                after: None,
                limit: 100,
            })
            .await;
        assert_eq!(result.receipts.len(), 1);
        assert_eq!(result.total_receipts, 1);
        assert_eq!(result.receipts[0].connector_id, "github:saas:1.0.0");
    }

    // ── Capability issuance tests ──────────────────────────────────────────

    fn test_signing_key() -> fcp_crypto::ed25519::Ed25519SigningKey {
        fcp_crypto::ed25519::Ed25519SigningKey::generate()
    }

    fn test_credential_id(byte: u8) -> CredentialId {
        let raw = match byte {
            0x11 => "11111111-1111-1111-1111-111111111111",
            0x22 => "22222222-2222-2222-2222-222222222222",
            0x33 => "33333333-3333-3333-3333-333333333333",
            0x44 => "44444444-4444-4444-4444-444444444444",
            0x55 => "55555555-5555-5555-5555-555555555555",
            _ => panic!("unsupported credential id test byte: {byte:#04x}"),
        };
        CredentialId::parse(raw).unwrap()
    }

    fn basic_issuance_request() -> CapabilityIssuanceRequest {
        CapabilityIssuanceRequest {
            connector_id: "github:saas:1.0.0".to_string(),
            capability_id: "github.repo".to_string(),
            zone_id: "z:work".to_string(),
            instance_id: None,
            principal_id: "agent:test-agent".to_string(),
            operations: vec!["list_repos".to_string(), "create_issue".to_string()],
            ttl_secs: 3600,
            not_before_delay_secs: None,
            holder_node: None,
            max_delegation_depth: 0,
            resource_allow: Vec::new(),
            resource_deny: Vec::new(),
            max_calls: None,
            max_bytes: None,
            credential_allow: Vec::new(),
            dry_run: false,
        }
    }

    #[fcp_async_core::runtime::test]
    async fn issue_capability_token_basic() {
        let store = HostAdminStateStore::new();
        let key = test_signing_key();
        let request = basic_issuance_request();

        let response = store.issue_capability_token(&request, &key).await.unwrap();

        assert!(!response.dry_run);
        assert!(!response.token_id.is_empty());
        assert!(response.token_cbor_b64.is_some());
        assert_eq!(response.inspection.subject, "agent:test-agent");
        assert_eq!(response.inspection.audience.as_deref(), Some("z:work"));
        assert_eq!(response.inspection.zone_id, "z:work");
        assert_eq!(
            response.inspection.capability_id.as_deref(),
            Some("github.repo")
        );
        assert_eq!(
            response.inspection.operations,
            vec!["list_repos", "create_issue"]
        );
        assert_eq!(response.inspection.resource_allow, vec!["*"]);
        assert!(response.inspection.currently_valid);
        assert!(response.inspection.seconds_remaining > 0);
        assert_eq!(response.inspection.delegation_depth, 0);
    }

    #[fcp_async_core::runtime::test]
    async fn issued_token_verifies_with_core_live_capability_verifier() {
        let store = HostAdminStateStore::new();
        let key = test_signing_key();
        let request = basic_issuance_request();

        let response = store.issue_capability_token(&request, &key).await.unwrap();
        let token_b64 = response.token_cbor_b64.expect("non-dry-run token");
        let token_bytes =
            base64::Engine::decode(&base64::engine::general_purpose::STANDARD, token_b64).unwrap();
        let token = CapabilityToken::from_raw(CoseToken::from_cbor(&token_bytes).unwrap());
        let verifier = fcp_core::CapabilityVerifier::without_instance_binding(
            key.verifying_key().to_bytes(),
            fcp_core::ZoneId::try_from("z:work".to_string()).unwrap(),
        );

        let verified = verifier
            .verify_unbound(
                token.clone(),
                &CapabilityId::new("github.repo").unwrap(),
                &OperationId::new("list_repos").unwrap(),
                &[],
            )
            .expect("host-issued token must satisfy live core verifier");

        assert_eq!(verified.claims().get_capability_id(), Some("github.repo"));

        let bound = fcp_core::CapabilityVerifier::new(
            key.verifying_key().to_bytes(),
            fcp_core::ZoneId::work(),
            InstanceId::new(),
        );
        assert!(matches!(
            bound.verify_bound(
                token,
                &CapabilityId::new("github.repo").unwrap(),
                &OperationId::new("list_repos").unwrap(),
                &[],
            ),
            Err(fcp_core::FcpError::MissingField { field }) if field.contains("instance_id")
        ));
    }

    #[fcp_async_core::runtime::test]
    async fn instance_bound_issued_token_only_verifies_for_requested_instance() {
        let store = HostAdminStateStore::new();
        let key = test_signing_key();
        let instance = InstanceId::new();
        let mut request = basic_issuance_request();
        request.instance_id = Some(instance.clone());
        let response = store.issue_capability_token(&request, &key).await.unwrap();
        let token_bytes = base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            response.token_cbor_b64.expect("non-dry-run token"),
        )
        .unwrap();
        let token = CapabilityToken::from_raw(CoseToken::from_cbor(&token_bytes).unwrap());
        let capability = CapabilityId::new("github.repo").unwrap();
        let operation = OperationId::new("list_repos").unwrap();

        let verified = fcp_core::CapabilityVerifier::new(
            key.verifying_key().to_bytes(),
            fcp_core::ZoneId::work(),
            instance.clone(),
        )
        .verify_bound(token.clone(), &capability, &operation, &[])
        .expect("host-issued token must be bound to the requested instance");
        assert_eq!(
            verified
                .claims()
                .get(fcp_crypto::cose::fcp2_claims::INSTANCE_ID)
                .and_then(ciborium::Value::as_text),
            Some(instance.as_str())
        );

        let mismatched = fcp_core::CapabilityVerifier::new(
            key.verifying_key().to_bytes(),
            fcp_core::ZoneId::work(),
            InstanceId::new(),
        )
        .verify_bound(token, &capability, &operation, &[]);
        assert!(matches!(
            mismatched,
            Err(fcp_core::FcpError::ZoneViolation { message, .. })
                if message.contains("instance mismatch")
        ));
    }

    #[fcp_async_core::runtime::test]
    async fn issue_capability_token_dry_run() {
        let store = HostAdminStateStore::new();
        let key = test_signing_key();
        let mut request = basic_issuance_request();
        request.dry_run = true;

        let response = store.issue_capability_token(&request, &key).await.unwrap();

        assert!(response.dry_run);
        assert!(response.token_cbor_b64.is_none());
        assert!(!response.token_id.is_empty());
        assert_eq!(response.inspection.subject, "agent:test-agent");

        // Dry run should not record in token registry.
        let tokens = store
            .query_issued_tokens(&IssuedTokenQueryRequest {
                connector_id: None,
                principal_id: None,
                active_only: false,
                limit: 100,
            })
            .await;
        assert_eq!(tokens.total_tokens, 0);
    }

    #[fcp_async_core::runtime::test]
    async fn issue_capability_token_with_holder_node() {
        let store = HostAdminStateStore::new();
        let key = test_signing_key();
        let mut request = basic_issuance_request();
        request.holder_node = Some("node:my-laptop".to_string());

        let response = store.issue_capability_token(&request, &key).await.unwrap();

        assert_eq!(
            response.inspection.holder_node.as_deref(),
            Some("node:my-laptop")
        );
    }

    #[fcp_async_core::runtime::test]
    async fn issue_capability_token_with_not_before_delay() {
        let store = HostAdminStateStore::new();
        let key = test_signing_key();
        let mut request = basic_issuance_request();
        request.not_before_delay_secs = Some(60);

        let response = store.issue_capability_token(&request, &key).await.unwrap();

        assert!(response.inspection.not_before.is_some());
        // Token should not be currently valid since nbf is in the future.
        assert!(!response.inspection.currently_valid);
    }

    #[fcp_async_core::runtime::test]
    async fn issue_capability_token_rejects_overflowing_not_before_delay() {
        let store = HostAdminStateStore::new();
        let key = test_signing_key();
        let mut request = basic_issuance_request();
        request.not_before_delay_secs = Some(u64::MAX);

        let err = store
            .issue_capability_token(&request, &key)
            .await
            .unwrap_err();
        let reason = match err {
            LifecycleError::Persistence { reason } => reason,
            _ => String::new(),
        };
        assert!(!reason.is_empty());
        assert!(reason.contains("not_before_delay_secs"));
        assert!(reason.contains("exceeds max"));
    }

    #[fcp_async_core::runtime::test]
    async fn issue_capability_token_rejects_not_before_delay_above_cap() {
        let store = HostAdminStateStore::new();
        let key = test_signing_key();
        let mut request = basic_issuance_request();
        request.not_before_delay_secs = Some(MAX_NOT_BEFORE_DELAY_SECS + 1);

        let err = store
            .issue_capability_token(&request, &key)
            .await
            .unwrap_err();
        let reason = match err {
            LifecycleError::Persistence { reason } => reason,
            _ => String::new(),
        };
        assert!(!reason.is_empty());
        assert!(reason.contains("not_before_delay_secs"));
        assert!(reason.contains("exceeds max"));
    }

    #[fcp_async_core::runtime::test]
    async fn issue_capability_token_with_constraints() {
        let store = HostAdminStateStore::new();
        let key = test_signing_key();
        let credential_id = test_credential_id(0x11);
        let mut request = basic_issuance_request();
        request.resource_allow = vec!["repos/my-org/*".to_string()];
        request.resource_deny = vec!["repos/my-org/secret-repo".to_string()];
        request.max_calls = Some(100);
        request.max_bytes = Some(1_048_576);
        request.credential_allow = vec![credential_id];

        let response = store.issue_capability_token(&request, &key).await.unwrap();

        assert_eq!(response.inspection.resource_allow, vec!["repos/my-org/*"]);
        assert_eq!(
            response.inspection.resource_deny,
            vec!["repos/my-org/secret-repo"]
        );
        assert_eq!(response.inspection.max_calls, Some(100));
        assert_eq!(response.inspection.max_bytes, Some(1_048_576));
        assert_eq!(response.inspection.credential_allow, vec![credential_id]);
    }

    #[fcp_async_core::runtime::test]
    async fn issue_and_inspect_round_trip() {
        let store = HostAdminStateStore::new();
        let key = test_signing_key();
        let credential_id = test_credential_id(0x22);
        let mut request = basic_issuance_request();
        request.resource_allow = vec!["repos/my-org/*".to_string()];
        request.resource_deny = vec!["repos/my-org/secret-repo".to_string()];
        request.max_calls = Some(100);
        request.max_bytes = Some(1_048_576);
        request.credential_allow = vec![credential_id];

        let response = store.issue_capability_token(&request, &key).await.unwrap();
        let token_b64 = response.token_cbor_b64.unwrap();

        let inspection = HostAdminStateStore::inspect_capability_token(&token_b64).unwrap();

        assert_eq!(inspection.subject, "agent:test-agent");
        assert_eq!(inspection.zone_id, "z:work");
        assert_eq!(inspection.operations, vec!["list_repos", "create_issue"]);
        assert_eq!(inspection.resource_allow, vec!["repos/my-org/*"]);
        assert_eq!(inspection.resource_deny, vec!["repos/my-org/secret-repo"]);
        assert_eq!(inspection.max_calls, Some(100));
        assert_eq!(inspection.max_bytes, Some(1_048_576));
        assert_eq!(inspection.credential_allow, vec![credential_id]);
        assert!(inspection.currently_valid);
        assert!(!inspection.token_id.is_empty());
    }

    #[fcp_async_core::runtime::test]
    async fn issued_token_serializes_constraints_claim() {
        let store = HostAdminStateStore::new();
        let key = test_signing_key();
        let credential_id = test_credential_id(0x33);
        let mut request = basic_issuance_request();
        request.resource_allow = vec!["repos/my-org/*".to_string()];
        request.resource_deny = vec!["repos/my-org/secret-repo".to_string()];
        request.max_calls = Some(100);
        request.max_bytes = Some(1_048_576);
        request.credential_allow = vec![credential_id];

        let response = store.issue_capability_token(&request, &key).await.unwrap();
        let token_b64 = response.token_cbor_b64.unwrap();
        let token_bytes =
            base64::Engine::decode(&base64::engine::general_purpose::STANDARD, token_b64).unwrap();
        let token = CoseToken::from_cbor(&token_bytes).unwrap();
        let claims = token.claims_unverified().unwrap();
        let constraints = deserialize_capability_constraints(&claims).unwrap();

        assert_eq!(constraints.resource_allow, request.resource_allow);
        assert_eq!(constraints.resource_deny, request.resource_deny);
        assert_eq!(constraints.max_calls, request.max_calls);
        assert_eq!(constraints.max_bytes, request.max_bytes);
        assert_eq!(constraints.credential_allow, request.credential_allow);
    }

    #[fcp_async_core::runtime::test]
    async fn inspect_invalid_base64_returns_error() {
        let result = HostAdminStateStore::inspect_capability_token("not-valid-base64!!!");
        assert!(result.is_err());
    }

    #[fcp_async_core::runtime::test]
    async fn issue_records_in_token_registry() {
        let store = HostAdminStateStore::new();
        let key = test_signing_key();
        let request = basic_issuance_request();

        store.issue_capability_token(&request, &key).await.unwrap();

        let tokens = store
            .query_issued_tokens(&IssuedTokenQueryRequest {
                connector_id: None,
                principal_id: None,
                active_only: false,
                limit: 100,
            })
            .await;

        assert_eq!(tokens.total_tokens, 1);
        assert_eq!(tokens.active_count, 1);
        assert_eq!(tokens.tokens[0].connector_id, "github:saas:1.0.0");
        assert_eq!(tokens.tokens[0].principal_id, "agent:test-agent");
        assert!(!tokens.tokens[0].revoked);
    }

    #[fcp_async_core::runtime::test]
    async fn revoke_token_success() {
        let store = HostAdminStateStore::new();
        let key = test_signing_key();
        let request = basic_issuance_request();

        let issued = store.issue_capability_token(&request, &key).await.unwrap();

        let revoke_response = store
            .revoke_token(&TokenRevocationRequest {
                token_id: issued.token_id.clone(),
                reason: Some("compromised".to_string()),
            })
            .await
            .unwrap();

        assert!(revoke_response.revoked);
        assert_eq!(revoke_response.token_id, issued.token_id);

        // Query should show revoked.
        let tokens = store
            .query_issued_tokens(&IssuedTokenQueryRequest {
                connector_id: None,
                principal_id: None,
                active_only: false,
                limit: 100,
            })
            .await;
        assert_eq!(tokens.total_tokens, 1);
        assert!(tokens.tokens[0].revoked);
        assert_eq!(
            tokens.tokens[0].revocation_reason.as_deref(),
            Some("compromised")
        );
        assert!(tokens.tokens[0].revoked_at.is_some());
    }

    #[fcp_async_core::runtime::test]
    async fn revoke_nonexistent_token() {
        let store = HostAdminStateStore::new();

        let response = store
            .revoke_token(&TokenRevocationRequest {
                token_id: "nonexistent".to_string(),
                reason: None,
            })
            .await
            .unwrap();

        assert!(!response.revoked);
    }

    #[fcp_async_core::runtime::test]
    async fn revoke_already_revoked_token() {
        let store = HostAdminStateStore::new();
        let key = test_signing_key();
        let request = basic_issuance_request();

        let issued = store.issue_capability_token(&request, &key).await.unwrap();

        // First revocation.
        let r1 = store
            .revoke_token(&TokenRevocationRequest {
                token_id: issued.token_id.clone(),
                reason: Some("first".to_string()),
            })
            .await
            .unwrap();
        assert!(r1.revoked);

        // Second revocation - already revoked.
        let r2 = store
            .revoke_token(&TokenRevocationRequest {
                token_id: issued.token_id.clone(),
                reason: Some("second".to_string()),
            })
            .await
            .unwrap();
        assert!(!r2.revoked);
    }

    #[fcp_async_core::runtime::test]
    async fn query_tokens_filter_by_connector() {
        let store = HostAdminStateStore::new();
        let key = test_signing_key();

        // Issue two tokens for different connectors.
        let mut req1 = basic_issuance_request();
        req1.connector_id = "github:saas:1.0.0".to_string();
        store.issue_capability_token(&req1, &key).await.unwrap();

        let mut req2 = basic_issuance_request();
        req2.connector_id = "slack:saas:1.0.0".to_string();
        store.issue_capability_token(&req2, &key).await.unwrap();

        let github_tokens = store
            .query_issued_tokens(&IssuedTokenQueryRequest {
                connector_id: Some("github:saas:1.0.0".to_string()),
                principal_id: None,
                active_only: false,
                limit: 100,
            })
            .await;
        assert_eq!(github_tokens.tokens.len(), 1);
        assert_eq!(github_tokens.total_tokens, 2);
    }

    #[fcp_async_core::runtime::test]
    async fn query_tokens_filter_by_principal() {
        let store = HostAdminStateStore::new();
        let key = test_signing_key();

        let mut req1 = basic_issuance_request();
        req1.principal_id = "agent:alice".to_string();
        store.issue_capability_token(&req1, &key).await.unwrap();

        let mut req2 = basic_issuance_request();
        req2.principal_id = "agent:bob".to_string();
        store.issue_capability_token(&req2, &key).await.unwrap();

        let alice_tokens = store
            .query_issued_tokens(&IssuedTokenQueryRequest {
                connector_id: None,
                principal_id: Some("agent:alice".to_string()),
                active_only: false,
                limit: 100,
            })
            .await;
        assert_eq!(alice_tokens.tokens.len(), 1);
    }

    #[fcp_async_core::runtime::test]
    async fn query_tokens_active_only_excludes_revoked() {
        let store = HostAdminStateStore::new();
        let key = test_signing_key();

        let issued = store
            .issue_capability_token(&basic_issuance_request(), &key)
            .await
            .unwrap();

        store
            .revoke_token(&TokenRevocationRequest {
                token_id: issued.token_id,
                reason: None,
            })
            .await
            .unwrap();

        let active = store
            .query_issued_tokens(&IssuedTokenQueryRequest {
                connector_id: None,
                principal_id: None,
                active_only: true,
                limit: 100,
            })
            .await;
        assert_eq!(active.tokens.len(), 0);
        assert_eq!(active.active_count, 0);
        assert_eq!(active.total_tokens, 1);
    }

    #[fcp_async_core::runtime::test]
    async fn issue_multiple_tokens_unique_ids() {
        let store = HostAdminStateStore::new();
        let key = test_signing_key();

        let r1 = store
            .issue_capability_token(&basic_issuance_request(), &key)
            .await
            .unwrap();
        let r2 = store
            .issue_capability_token(&basic_issuance_request(), &key)
            .await
            .unwrap();

        assert_ne!(r1.token_id, r2.token_id);
        assert_ne!(r1.journal_sequence, r2.journal_sequence);
    }

    #[fcp_async_core::runtime::test]
    async fn issue_token_with_delegation_depth() {
        let store = HostAdminStateStore::new();
        let key = test_signing_key();
        let mut request = basic_issuance_request();
        request.max_delegation_depth = 3;

        let response = store.issue_capability_token(&request, &key).await.unwrap();

        assert_eq!(response.inspection.delegation_depth, 3);

        // Inspect round-trip should preserve delegation depth.
        let inspection = HostAdminStateStore::inspect_capability_token(
            response.token_cbor_b64.as_ref().unwrap(),
        )
        .unwrap();
        assert_eq!(inspection.delegation_depth, 3);
    }

    #[fcp_async_core::runtime::test]
    async fn issue_token_no_operations_means_all() {
        let store = HostAdminStateStore::new();
        let key = test_signing_key();
        let mut request = basic_issuance_request();
        request.operations.clear();

        let response = store.issue_capability_token(&request, &key).await.unwrap();

        assert!(response.inspection.operations.is_empty());

        let inspection = HostAdminStateStore::inspect_capability_token(
            response.token_cbor_b64.as_ref().unwrap(),
        )
        .unwrap();
        assert!(inspection.operations.is_empty());
    }

    #[fcp_async_core::runtime::test]
    async fn issue_token_custom_ttl() {
        let store = HostAdminStateStore::new();
        let key = test_signing_key();
        let mut request = basic_issuance_request();
        request.ttl_secs = 300; // 5 minutes

        let response = store.issue_capability_token(&request, &key).await.unwrap();

        // seconds_remaining should be close to 300 (allow some wiggle for test execution).
        assert!(response.inspection.seconds_remaining <= 300);
        assert!(response.inspection.seconds_remaining >= 298);
    }

    #[test]
    fn capability_issuance_request_serde_round_trip() {
        let mut request = basic_issuance_request();
        request.credential_allow = vec![test_credential_id(0x44)];
        let json = serde_json::to_string(&request).unwrap();
        let parsed: CapabilityIssuanceRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.connector_id, request.connector_id);
        assert_eq!(parsed.zone_id, request.zone_id);
        assert_eq!(parsed.principal_id, request.principal_id);
        assert_eq!(parsed.operations, request.operations);
        assert_eq!(parsed.ttl_secs, request.ttl_secs);
        assert_eq!(parsed.credential_allow, request.credential_allow);
    }

    #[test]
    fn capability_token_inspection_serde_round_trip() {
        let inspection = CapabilityTokenInspection {
            token_id: "abc123".to_string(),
            issuer: "host:test".to_string(),
            subject: "agent:test".to_string(),
            audience: Some("github:saas:1.0.0".to_string()),
            zone_id: "z:work".to_string(),
            capability_id: None,
            operations: vec!["list_repos".to_string()],
            holder_node: None,
            delegation_depth: 0,
            issued_at: Utc::now(),
            not_before: None,
            expires_at: Utc::now() + Duration::hours(1),
            currently_valid: true,
            seconds_remaining: 3600,
            resource_allow: Vec::new(),
            resource_deny: Vec::new(),
            max_calls: None,
            max_bytes: None,
            credential_allow: vec![test_credential_id(0x55)],
        };

        let json = serde_json::to_string(&inspection).unwrap();
        let parsed: CapabilityTokenInspection = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.token_id, "abc123");
        assert_eq!(parsed.subject, "agent:test");
        assert_eq!(parsed.credential_allow, inspection.credential_allow);
    }

    #[test]
    fn live_request_auth_serde_round_trip() {
        let auth = LiveRequestAuth {
            capability_token_b64: "dGVzdA==".to_string(),
            holder_proof: Some(LiveRequestHolderProof {
                signature_hex: "ab".repeat(64),
                holder_node: "node:laptop".to_string(),
            }),
            approval_tokens: vec![LiveRequestApprovalToken {
                token_id: "apt-1".to_string(),
                issuer: "host:test".to_string(),
                zone_id: "z:work".to_string(),
                scope_kind: "execution".to_string(),
                scope: serde_json::json!({"operation_id": "delete_repo"}),
                expires_at_ms: 9_999_999_999_999,
                signature_b64: None,
            }],
        };

        let json = serde_json::to_string(&auth).unwrap();
        let parsed: LiveRequestAuth = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.capability_token_b64, "dGVzdA==");
        assert!(parsed.holder_proof.is_some());
        assert_eq!(parsed.approval_tokens.len(), 1);
        assert_eq!(parsed.approval_tokens[0].scope_kind, "execution");
    }

    #[test]
    fn token_revocation_request_serde() {
        let req = TokenRevocationRequest {
            token_id: "tok-1".to_string(),
            reason: Some("compromised".to_string()),
        };
        let json = serde_json::to_string(&req).unwrap();
        let parsed: TokenRevocationRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.token_id, "tok-1");
        assert_eq!(parsed.reason.as_deref(), Some("compromised"));
    }

    #[test]
    fn issued_token_record_serde() {
        let record = IssuedTokenRecord {
            token_id: "tok-1".to_string(),
            connector_id: "github:saas:1.0.0".to_string(),
            principal_id: "agent:test".to_string(),
            zone_id: "z:work".to_string(),
            issued_at: Utc::now(),
            expires_at: Utc::now() + Duration::hours(1),
            revoked: false,
            revocation_reason: None,
            revoked_at: None,
        };
        let json = serde_json::to_string(&record).unwrap();
        let parsed: IssuedTokenRecord = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.token_id, "tok-1");
        assert!(!parsed.revoked);
    }

    #[test]
    fn issued_token_query_request_defaults() {
        let json = r#"{"active_only": true}"#;
        let parsed: IssuedTokenQueryRequest = serde_json::from_str(json).unwrap();
        assert!(parsed.active_only);
        assert_eq!(parsed.limit, 100); // default_journal_limit
        assert!(parsed.connector_id.is_none());
    }

    #[test]
    fn live_request_holder_proof_serde() {
        let proof = LiveRequestHolderProof {
            signature_hex: "ff".repeat(64),
            holder_node: "node:test".to_string(),
        };
        let json = serde_json::to_string(&proof).unwrap();
        assert!(json.contains("node:test"));
        let parsed: LiveRequestHolderProof = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.holder_node, "node:test");
        assert_eq!(parsed.signature_hex.len(), 128);
    }

    #[test]
    fn live_request_approval_token_serde() {
        let token = LiveRequestApprovalToken {
            token_id: "apt-1".to_string(),
            issuer: "host:local".to_string(),
            zone_id: "z:work".to_string(),
            scope_kind: "elevation".to_string(),
            scope: serde_json::json!({"operation_id": "admin_action", "target_integrity": "high"}),
            expires_at_ms: 1_700_000_000_000,
            signature_b64: Some("c2lnbmF0dXJl".to_string()),
        };
        let json = serde_json::to_string(&token).unwrap();
        let parsed: LiveRequestApprovalToken = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.scope_kind, "elevation");
        assert!(parsed.signature_b64.is_some());
    }

    #[test]
    fn capability_issuance_response_serde() {
        let response = CapabilityIssuanceResponse {
            dry_run: false,
            token_id: "tok-1".to_string(),
            token_cbor_b64: Some("base64data".to_string()),
            inspection: CapabilityTokenInspection {
                token_id: "tok-1".to_string(),
                issuer: "host:key1".to_string(),
                subject: "agent:test".to_string(),
                audience: None,
                zone_id: "z:work".to_string(),
                capability_id: None,
                operations: Vec::new(),
                holder_node: None,
                delegation_depth: 0,
                issued_at: Utc::now(),
                not_before: None,
                expires_at: Utc::now() + Duration::hours(1),
                currently_valid: true,
                seconds_remaining: 3600,
                resource_allow: Vec::new(),
                resource_deny: Vec::new(),
                max_calls: None,
                max_bytes: None,
                credential_allow: Vec::new(),
            },
            journal_sequence: 1,
            issued_at: Utc::now(),
        };
        let json = serde_json::to_string(&response).unwrap();
        let parsed: CapabilityIssuanceResponse = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.token_id, "tok-1");
    }

    #[test]
    fn capability_token_verify_response_serde() {
        let response = CapabilityTokenVerifyResponse {
            signature_valid: true,
            temporally_valid: true,
            scope_valid: true,
            valid: true,
            inspection: CapabilityTokenInspection {
                token_id: "tok-1".to_string(),
                issuer: "host:key1".to_string(),
                subject: "agent:test".to_string(),
                audience: None,
                zone_id: "z:work".to_string(),
                capability_id: None,
                operations: Vec::new(),
                holder_node: None,
                delegation_depth: 0,
                issued_at: Utc::now(),
                not_before: None,
                expires_at: Utc::now() + Duration::hours(1),
                currently_valid: true,
                seconds_remaining: 3600,
                resource_allow: Vec::new(),
                resource_deny: Vec::new(),
                max_calls: None,
                max_bytes: None,
                credential_allow: Vec::new(),
            },
            rejection_reasons: Vec::new(),
        };
        let json = serde_json::to_string(&response).unwrap();
        let parsed: CapabilityTokenVerifyResponse = serde_json::from_str(&json).unwrap();
        assert!(parsed.valid);
    }

    #[test]
    fn capability_issuance_request_default_ttl() {
        // `capability_id` was added as a required field in
        // CapabilityIssuanceRequest after the live invoke verifier
        // started checking the operation's declared capability rather
        // than just the operation id. The default-ttl test focuses on
        // serde defaults for the TTL/dry_run/max_delegation_depth
        // fields, but it still has to send a complete payload that
        // satisfies the now-mandatory fields — otherwise serde fails
        // with `missing field "capability_id"` before any default kicks
        // in.
        let json = r#"{
            "connector_id": "test:saas:1.0.0",
            "capability_id": "test.invoke",
            "zone_id": "z:work",
            "principal_id": "agent:test"
        }"#;
        let parsed: CapabilityIssuanceRequest = serde_json::from_str(json).unwrap();
        assert_eq!(parsed.ttl_secs, 3600);
        assert!(!parsed.dry_run);
        assert_eq!(parsed.max_delegation_depth, 0);
        assert!(parsed.instance_id.is_none());
        assert!(
            serde_json::to_value(&parsed)
                .unwrap()
                .get("instance_id")
                .is_none()
        );
    }

    #[test]
    fn capability_issuance_request_validates_and_preserves_instance_binding() {
        let mut request = basic_issuance_request();
        let instance = InstanceId::new();
        request.instance_id = Some(instance.clone());
        let mut json = serde_json::to_value(&request).unwrap();
        let decoded: CapabilityIssuanceRequest = serde_json::from_value(json.clone()).unwrap();
        assert_eq!(decoded.instance_id, Some(instance));

        json["instance_id"] = serde_json::json!("instance with whitespace");
        assert!(serde_json::from_value::<CapabilityIssuanceRequest>(json).is_err());
    }

    // ── Simulate RPC tests ─────────────────────────────────────────────────

    fn test_simulate_receipt(
        connector_id: &str,
        operation: &str,
        phase: SimulatePhase,
        would_succeed: bool,
    ) -> SimulateReceipt {
        SimulateReceipt {
            receipt_id: format!("sim-{connector_id}-{operation}"),
            connector_id: connector_id.to_string(),
            operation: operation.to_string(),
            phase,
            would_succeed,
            input_digest: Some("abc123".to_string()),
            duration_ms: 42,
            simulated_at: Utc::now(),
        }
    }

    #[test]
    fn host_simulate_request_serde_round_trip() {
        let request = HostSimulateRequest {
            request_id: "req-1".to_string(),
            connector_id: "github:saas:1.0.0".to_string(),
            operation: "list_repos".to_string(),
            input: Some(serde_json::json!({"org": "test"})),
            zone_id: Some("z:work".to_string()),
            principal: Some("agent:test".to_string()),
            capability_token: None,
            holder_proof: Some(fcp_core::HolderProof::new(
                [0x6b; 64],
                fcp_core::TailscaleNodeId::new("node:simulate-holder"),
            )),
            approval_tokens: Vec::new(),
            lease_seq: Some(u64::MAX),
            estimate_cost: true,
            check_availability: false,
            deadline_ms: 3000,
        };

        let json = serde_json::to_string(&request).unwrap();
        let parsed: HostSimulateRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.request_id, "req-1");
        assert_eq!(parsed.connector_id, "github:saas:1.0.0");
        assert!(parsed.capability_token.is_none());
        let proof = parsed.holder_proof.expect("provided holder proof");
        assert_eq!(proof.signature, [0x6b; 64]);
        assert_eq!(
            proof.holder_node,
            fcp_core::TailscaleNodeId::new("node:simulate-holder")
        );
        assert!(parsed.approval_tokens.is_empty());
        assert_eq!(parsed.lease_seq, Some(u64::MAX));
        assert!(parsed.estimate_cost);
        assert!(!parsed.check_availability);
        assert_eq!(parsed.deadline_ms, 3000);
    }

    #[test]
    fn host_simulate_request_defaults() {
        let json = r#"{
            "request_id": "req-1",
            "connector_id": "github:saas:1.0.0",
            "operation": "list_repos"
        }"#;
        let parsed: HostSimulateRequest = serde_json::from_str(json).unwrap();
        assert!(parsed.capability_token.is_none());
        assert!(parsed.holder_proof.is_none());
        assert!(parsed.approval_tokens.is_empty());
        assert!(parsed.lease_seq.is_none());
        assert!(!parsed.estimate_cost);
        assert!(!parsed.check_availability);
        assert_eq!(parsed.deadline_ms, 5000);
        assert!(parsed.input.is_none());
        let serialized = serde_json::to_value(parsed).unwrap();
        assert!(serialized.get("holder_proof").is_none());
    }

    #[test]
    fn host_simulate_response_success_serde() {
        let response = HostSimulateResponse {
            request_id: "req-1".to_string(),
            would_succeed: true,
            phase: SimulatePhase::ConnectorReached,
            preflight_allowed: true,
            failure_reason: None,
            denial_code: None,
            missing_capabilities: Vec::new(),
            cost_estimate: Some(SimulateCostEstimate {
                api_credits: Some(5),
                estimated_duration_ms: Some(200),
                estimated_bytes: Some(1024),
                confidence: Some(SimulateCostConfidence::Medium),
            }),
            availability: Some(SimulateResourceAvailability {
                available: true,
                rate_limit_remaining: Some(450),
                rate_limit_reset_at: Some(1_700_000_000),
                details: None,
            }),
            duration_ms: 15,
            receipt: test_simulate_receipt(
                "github:saas:1.0.0",
                "list_repos",
                SimulatePhase::ConnectorReached,
                true,
            ),
        };

        let json = serde_json::to_string(&response).unwrap();
        let parsed: HostSimulateResponse = serde_json::from_str(&json).unwrap();
        assert!(parsed.would_succeed);
        assert_eq!(parsed.phase, SimulatePhase::ConnectorReached);
        assert!(parsed.cost_estimate.is_some());
        assert_eq!(parsed.cost_estimate.unwrap().api_credits, Some(5));
        assert!(parsed.availability.is_some());
    }

    #[test]
    fn host_simulate_response_denied_serde() {
        let response = HostSimulateResponse {
            request_id: "req-2".to_string(),
            would_succeed: false,
            phase: SimulatePhase::PreflightOnly,
            preflight_allowed: false,
            failure_reason: Some("missing capability: net.egress".to_string()),
            denial_code: Some("FCP-3001".to_string()),
            missing_capabilities: vec!["net.egress".to_string()],
            cost_estimate: None,
            availability: None,
            duration_ms: 2,
            receipt: test_simulate_receipt(
                "github:saas:1.0.0",
                "create_issue",
                SimulatePhase::PreflightOnly,
                false,
            ),
        };

        let json = serde_json::to_string(&response).unwrap();
        let parsed: HostSimulateResponse = serde_json::from_str(&json).unwrap();
        assert!(!parsed.would_succeed);
        assert_eq!(parsed.phase, SimulatePhase::PreflightOnly);
        assert_eq!(parsed.missing_capabilities, vec!["net.egress"]);
    }

    #[test]
    fn simulate_phase_serde_all_variants() {
        for (phase, expected) in [
            (SimulatePhase::PreflightOnly, "\"preflight_only\""),
            (SimulatePhase::ConnectorReached, "\"connector_reached\""),
            (
                SimulatePhase::ConnectorUnsupported,
                "\"connector_unsupported\"",
            ),
            (SimulatePhase::TimedOut, "\"timed_out\""),
        ] {
            let json = serde_json::to_string(&phase).unwrap();
            assert_eq!(json, expected);
            let parsed: SimulatePhase = serde_json::from_str(&json).unwrap();
            assert_eq!(parsed, phase);
        }
    }

    #[test]
    fn simulate_cost_estimate_serde() {
        let estimate = SimulateCostEstimate {
            api_credits: Some(10),
            estimated_duration_ms: Some(500),
            estimated_bytes: None,
            confidence: Some(SimulateCostConfidence::High),
        };
        let json = serde_json::to_string(&estimate).unwrap();
        let parsed: SimulateCostEstimate = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.api_credits, Some(10));
        assert_eq!(parsed.confidence, Some(SimulateCostConfidence::High));
    }

    #[test]
    fn simulate_cost_confidence_serde() {
        for (conf, expected) in [
            (SimulateCostConfidence::Low, "\"low\""),
            (SimulateCostConfidence::Medium, "\"medium\""),
            (SimulateCostConfidence::High, "\"high\""),
        ] {
            let json = serde_json::to_string(&conf).unwrap();
            assert_eq!(json, expected);
        }
    }

    #[test]
    fn simulate_resource_availability_serde() {
        let avail = SimulateResourceAvailability {
            available: true,
            rate_limit_remaining: Some(100),
            rate_limit_reset_at: None,
            details: Some("API healthy".to_string()),
        };
        let json = serde_json::to_string(&avail).unwrap();
        let parsed: SimulateResourceAvailability = serde_json::from_str(&json).unwrap();
        assert!(parsed.available);
        assert_eq!(parsed.details.as_deref(), Some("API healthy"));
    }

    #[test]
    fn simulate_receipt_serde() {
        let receipt = test_simulate_receipt(
            "github:saas:1.0.0",
            "list_repos",
            SimulatePhase::ConnectorReached,
            true,
        );
        let json = serde_json::to_string(&receipt).unwrap();
        let parsed: SimulateReceipt = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.connector_id, "github:saas:1.0.0");
        assert_eq!(parsed.phase, SimulatePhase::ConnectorReached);
        assert!(parsed.would_succeed);
    }

    #[fcp_async_core::runtime::test]
    async fn record_and_query_simulate_receipts() {
        let store = HostAdminStateStore::new();

        let receipt = test_simulate_receipt(
            "github:saas:1.0.0",
            "list_repos",
            SimulatePhase::ConnectorReached,
            true,
        );
        store.record_simulate_receipt(receipt).await.unwrap();

        let result = store
            .query_simulate_receipts(&SimulateReceiptQueryRequest {
                connector_id: "github:saas:1.0.0".to_string(),
                operation: None,
                after: None,
                limit: 100,
            })
            .await;
        assert_eq!(result.receipts.len(), 1);
        assert_eq!(result.total_receipts, 1);
        assert!(result.receipts[0].would_succeed);
    }

    #[fcp_async_core::runtime::test]
    async fn query_simulate_receipts_filter_by_operation() {
        let store = HostAdminStateStore::new();

        store
            .record_simulate_receipt(test_simulate_receipt(
                "github:saas:1.0.0",
                "list_repos",
                SimulatePhase::ConnectorReached,
                true,
            ))
            .await
            .unwrap();
        store
            .record_simulate_receipt(test_simulate_receipt(
                "github:saas:1.0.0",
                "create_issue",
                SimulatePhase::PreflightOnly,
                false,
            ))
            .await
            .unwrap();

        let result = store
            .query_simulate_receipts(&SimulateReceiptQueryRequest {
                connector_id: "github:saas:1.0.0".to_string(),
                operation: Some("create_issue".to_string()),
                after: None,
                limit: 100,
            })
            .await;
        assert_eq!(result.receipts.len(), 1);
        assert_eq!(result.receipts[0].operation, "create_issue");
        assert_eq!(result.total_receipts, 2);
    }

    #[fcp_async_core::runtime::test]
    async fn query_simulate_receipts_filter_by_connector() {
        let store = HostAdminStateStore::new();

        store
            .record_simulate_receipt(test_simulate_receipt(
                "github:saas:1.0.0",
                "list_repos",
                SimulatePhase::ConnectorReached,
                true,
            ))
            .await
            .unwrap();
        store
            .record_simulate_receipt(test_simulate_receipt(
                "slack:saas:1.0.0",
                "send_message",
                SimulatePhase::ConnectorReached,
                true,
            ))
            .await
            .unwrap();

        let result = store
            .query_simulate_receipts(&SimulateReceiptQueryRequest {
                connector_id: "github:saas:1.0.0".to_string(),
                operation: None,
                after: None,
                limit: 100,
            })
            .await;
        assert_eq!(result.receipts.len(), 1);
        assert_eq!(result.total_receipts, 1);
    }

    #[test]
    fn simulate_support_serde_all_variants() {
        for (support, expected) in [
            (SimulateSupport::Real, "\"real\""),
            (SimulateSupport::Trivial, "\"trivial\""),
            (SimulateSupport::Unsupported, "\"unsupported\""),
            (SimulateSupport::Unknown, "\"unknown\""),
            (SimulateSupport::NotYetMeasured, "\"not_yet_measured\""),
            (SimulateSupport::Unavailable, "\"unavailable\""),
        ] {
            let json = serde_json::to_string(&support).unwrap();
            assert_eq!(json, expected);
            let parsed: SimulateSupport = serde_json::from_str(&json).unwrap();
            assert_eq!(parsed, support);
        }
    }

    #[test]
    fn operation_simulate_metadata_serde() {
        let metadata = OperationSimulateMetadata {
            operation: "list_repos".to_string(),
            simulate_support: SimulateSupport::Real,
            supports_cost_estimate: true,
            supports_availability_check: false,
            max_deadline_ms: Some(10000),
        };
        let json = serde_json::to_string(&metadata).unwrap();
        let parsed: OperationSimulateMetadata = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.simulate_support, SimulateSupport::Real);
        assert!(parsed.supports_cost_estimate);
        assert!(!parsed.supports_availability_check);
        assert_eq!(parsed.max_deadline_ms, Some(10000));
    }

    #[test]
    fn simulate_receipt_query_request_defaults() {
        let json = r#"{"connector_id": "test:saas:1.0.0"}"#;
        let parsed: SimulateReceiptQueryRequest = serde_json::from_str(json).unwrap();
        assert_eq!(parsed.connector_id, "test:saas:1.0.0");
        assert!(parsed.operation.is_none());
        assert!(parsed.after.is_none());
        assert_eq!(parsed.limit, 100);
    }

    #[test]
    fn host_simulate_response_timed_out() {
        let response = HostSimulateResponse {
            request_id: "req-3".to_string(),
            would_succeed: false,
            phase: SimulatePhase::TimedOut,
            preflight_allowed: true,
            failure_reason: Some("simulation deadline exceeded".to_string()),
            denial_code: None,
            missing_capabilities: Vec::new(),
            cost_estimate: None,
            availability: None,
            duration_ms: 5001,
            receipt: test_simulate_receipt(
                "slow-connector:saas:1.0.0",
                "heavy_op",
                SimulatePhase::TimedOut,
                false,
            ),
        };
        let json = serde_json::to_string(&response).unwrap();
        let parsed: HostSimulateResponse = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.phase, SimulatePhase::TimedOut);
        assert!(parsed.preflight_allowed);
        assert!(!parsed.would_succeed);
    }

    #[test]
    fn host_simulate_response_connector_unsupported() {
        let response = HostSimulateResponse {
            request_id: "req-4".to_string(),
            would_succeed: false,
            phase: SimulatePhase::ConnectorUnsupported,
            preflight_allowed: true,
            failure_reason: Some(
                "connector does not support simulation for this operation".to_string(),
            ),
            denial_code: None,
            missing_capabilities: Vec::new(),
            cost_estimate: None,
            availability: None,
            duration_ms: 1,
            receipt: test_simulate_receipt(
                "legacy:saas:1.0.0",
                "old_op",
                SimulatePhase::ConnectorUnsupported,
                false,
            ),
        };
        let json = serde_json::to_string(&response).unwrap();
        let parsed: HostSimulateResponse = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.phase, SimulatePhase::ConnectorUnsupported);
    }

    // ── Auth verification and denial tests ───────────────────────────────

    #[test]
    fn auth_denial_kind_serde_roundtrip() {
        let kinds = [
            AuthDenialKind::MissingToken,
            AuthDenialKind::MalformedToken,
            AuthDenialKind::InvalidSignature,
            AuthDenialKind::TemporallyInvalid,
            AuthDenialKind::InsufficientScope,
            AuthDenialKind::WrongConnector,
            AuthDenialKind::Revoked,
            AuthDenialKind::HolderProofFailed,
            AuthDenialKind::MissingApproval,
            AuthDenialKind::InvalidApproval,
        ];
        for kind in &kinds {
            let json = serde_json::to_string(kind).unwrap();
            let back: AuthDenialKind = serde_json::from_str(&json).unwrap();
            assert_eq!(*kind, back);
        }
    }

    #[test]
    fn auth_denial_missing_token() {
        let denial = AuthDenial::missing_token("invoke");
        assert_eq!(denial.rpc, "invoke");
        assert_eq!(denial.kind, AuthDenialKind::MissingToken);
        assert!(denial.message.contains("required"));
        assert!(denial.inspection.is_none());
        assert!(!denial.remediation.is_empty());
        assert!(denial.denial_id.starts_with("denial-invoke-"));
    }

    #[test]
    fn auth_denial_malformed_token() {
        let denial = AuthDenial::malformed_token("simulate", "invalid base64");
        assert_eq!(denial.kind, AuthDenialKind::MalformedToken);
        assert!(denial.message.contains("invalid base64"));
        assert!(denial.remediation.iter().any(|r| r.contains("COSE_Sign1")));
    }

    #[test]
    fn auth_denial_holder_proof_failed() {
        let denial = AuthDenial::holder_proof_failed("invoke", "signature mismatch");
        assert_eq!(denial.kind, AuthDenialKind::HolderProofFailed);
        assert!(denial.message.contains("signature mismatch"));
        assert!(denial.remediation.iter().any(|r| r.contains("Ed25519")));
    }

    #[test]
    fn auth_denial_missing_approval() {
        let denial = AuthDenial::missing_approval("invoke", "elevation");
        assert_eq!(denial.kind, AuthDenialKind::MissingApproval);
        assert!(denial.message.contains("elevation"));
        assert!(denial.remediation.iter().any(|r| r.contains("elevation")));
    }

    #[test]
    fn auth_denial_from_verify_expired_token() {
        let inspection = CapabilityTokenInspection {
            token_id: "test-token-1".to_owned(),
            issuer: "test-issuer".to_owned(),
            subject: "test-subject".to_owned(),
            audience: None,
            zone_id: "zone-1".to_owned(),
            capability_id: Some("cap-1".to_owned()),
            operations: vec!["read".to_owned()],
            holder_node: None,
            delegation_depth: 0,
            issued_at: Utc::now() - chrono::Duration::hours(2),
            not_before: None,
            expires_at: Utc::now() - chrono::Duration::hours(1),
            currently_valid: false,
            seconds_remaining: 0,
            resource_allow: vec![],
            resource_deny: vec![],
            max_calls: None,
            max_bytes: None,
            credential_allow: vec![],
        };

        let verify = CapabilityTokenVerifyResponse {
            signature_valid: true,
            temporally_valid: false,
            scope_valid: true,
            valid: false,
            inspection,
            rejection_reasons: vec!["Token expired".to_owned()],
        };

        let denial = AuthDenial::from_verify_failure("invoke", &verify);
        assert_eq!(denial.kind, AuthDenialKind::TemporallyInvalid);
        assert!(denial.message.contains("Token expired"));
        assert!(denial.inspection.is_some());
        assert!(denial.remediation.iter().any(|r| r.contains("Re-issue")));
    }

    #[test]
    fn auth_denial_from_verify_insufficient_scope() {
        let inspection = CapabilityTokenInspection {
            token_id: "test-token-2".to_owned(),
            issuer: "test-issuer".to_owned(),
            subject: "test-subject".to_owned(),
            audience: None,
            zone_id: "zone-1".to_owned(),
            capability_id: Some("cap-2".to_owned()),
            operations: vec!["read".to_owned()],
            holder_node: None,
            delegation_depth: 0,
            issued_at: Utc::now(),
            not_before: None,
            expires_at: Utc::now() + chrono::Duration::hours(1),
            currently_valid: true,
            seconds_remaining: 3600,
            resource_allow: vec![],
            resource_deny: vec![],
            max_calls: None,
            max_bytes: None,
            credential_allow: vec![],
        };

        let verify = CapabilityTokenVerifyResponse {
            signature_valid: true,
            temporally_valid: true,
            scope_valid: false,
            valid: false,
            inspection,
            rejection_reasons: vec!["Token does not grant operation 'write'".to_owned()],
        };

        let denial = AuthDenial::from_verify_failure("invoke", &verify);
        assert_eq!(denial.kind, AuthDenialKind::InsufficientScope);
        assert!(denial.remediation.iter().any(|r| r.contains("scope")));
    }

    #[test]
    fn auth_denial_from_verify_revoked() {
        let inspection = CapabilityTokenInspection {
            token_id: "test-token-3".to_owned(),
            issuer: "test-issuer".to_owned(),
            subject: "test-subject".to_owned(),
            audience: None,
            zone_id: "zone-1".to_owned(),
            capability_id: Some("cap-3".to_owned()),
            operations: vec!["read".to_owned()],
            holder_node: None,
            delegation_depth: 0,
            issued_at: Utc::now(),
            not_before: None,
            expires_at: Utc::now() + chrono::Duration::hours(1),
            currently_valid: true,
            seconds_remaining: 3600,
            resource_allow: vec![],
            resource_deny: vec![],
            max_calls: None,
            max_bytes: None,
            credential_allow: vec![],
        };

        let verify = CapabilityTokenVerifyResponse {
            signature_valid: true,
            temporally_valid: true,
            scope_valid: true,
            valid: false,
            inspection,
            rejection_reasons: vec!["Token has been revoked".to_owned()],
        };

        let denial = AuthDenial::from_verify_failure("batch", &verify);
        assert_eq!(denial.kind, AuthDenialKind::Revoked);
        assert!(
            denial
                .remediation
                .iter()
                .any(|r| r.contains("new capability token"))
        );
    }

    #[test]
    fn auth_denial_serde_roundtrip() {
        let denial = AuthDenial::missing_token("simulate");
        let json = serde_json::to_string(&denial).unwrap();
        let parsed: AuthDenial = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.rpc, "simulate");
        assert_eq!(parsed.kind, AuthDenialKind::MissingToken);
    }

    #[test]
    fn auth_denial_json_has_required_fields() {
        let denial = AuthDenial::missing_token("invoke");
        let value: Value = serde_json::to_value(&denial).unwrap();
        assert!(value.get("rpc").is_some());
        assert!(value.get("kind").is_some());
        assert!(value.get("message").is_some());
        assert!(value.get("remediation").is_some());
        assert!(value.get("denial_id").is_some());
        assert!(value.get("denied_at").is_some());
    }

    #[test]
    fn auth_denial_each_kind_has_distinct_serde() {
        let kinds = [
            AuthDenialKind::MissingToken,
            AuthDenialKind::MalformedToken,
            AuthDenialKind::InvalidSignature,
            AuthDenialKind::TemporallyInvalid,
            AuthDenialKind::InsufficientScope,
            AuthDenialKind::WrongConnector,
            AuthDenialKind::Revoked,
            AuthDenialKind::HolderProofFailed,
            AuthDenialKind::MissingApproval,
            AuthDenialKind::InvalidApproval,
        ];
        let serialized: Vec<String> = kinds
            .iter()
            .map(|k| serde_json::to_string(k).unwrap())
            .collect();
        let unique: std::collections::HashSet<_> = serialized.iter().collect();
        assert_eq!(
            unique.len(),
            serialized.len(),
            "Each kind should serialize distinctly"
        );
    }

    #[fcp_async_core::runtime::test]
    async fn verify_token_from_issued_token() {
        let store = HostAdminStateStore::new();
        let signing_key = fcp_crypto::Ed25519SigningKey::generate();

        let request = CapabilityIssuanceRequest {
            connector_id: "test:saas:1.0.0".to_owned(),
            capability_id: "test.read".to_owned(),
            zone_id: "zone-test".to_owned(),
            instance_id: None,
            principal_id: "agent-1".to_owned(),
            operations: vec!["read".to_owned(), "write".to_owned()],
            ttl_secs: 3600,
            not_before_delay_secs: None,
            holder_node: None,
            max_delegation_depth: 0,
            resource_allow: vec![],
            resource_deny: vec![],
            max_calls: None,
            max_bytes: None,
            credential_allow: vec![],
            dry_run: false,
        };

        let issued = store
            .issue_capability_token(&request, &signing_key)
            .await
            .expect("issue token");

        // Verify the issued token
        let verify_request = CapabilityTokenVerifyRequest {
            token_cbor_b64: issued.token_cbor_b64.expect("non-dry-run token"),
            operation_id: Some("read".to_owned()),
            connector_id: Some("test:saas:1.0.0".to_owned()),
        };

        let result = store
            .verify_capability_token(&verify_request)
            .await
            .expect("verify token");

        assert!(result.signature_valid);
        assert!(result.temporally_valid);
        assert!(result.scope_valid);
        assert!(result.valid);
        assert_eq!(result.inspection.audience.as_deref(), Some("zone-test"));
        assert!(result.rejection_reasons.is_empty());
    }

    #[fcp_async_core::runtime::test]
    async fn verify_issued_token_wrong_connector_fails_scope() {
        let store = HostAdminStateStore::new();
        let signing_key = fcp_crypto::Ed25519SigningKey::generate();

        let request = CapabilityIssuanceRequest {
            connector_id: "test:saas:1.0.0".to_owned(),
            capability_id: "test.read".to_owned(),
            zone_id: "zone-test".to_owned(),
            instance_id: None,
            principal_id: "agent-1".to_owned(),
            operations: vec!["read".to_owned()],
            ttl_secs: 3600,
            not_before_delay_secs: None,
            holder_node: None,
            max_delegation_depth: 0,
            resource_allow: vec![],
            resource_deny: vec![],
            max_calls: None,
            max_bytes: None,
            credential_allow: vec![],
            dry_run: false,
        };

        let issued = store
            .issue_capability_token(&request, &signing_key)
            .await
            .expect("issue token");

        let verify_request = CapabilityTokenVerifyRequest {
            token_cbor_b64: issued.token_cbor_b64.expect("non-dry-run token"),
            operation_id: Some("read".to_owned()),
            connector_id: Some("wrong:saas:1.0.0".to_owned()),
        };

        let result = store
            .verify_capability_token(&verify_request)
            .await
            .expect("verify token");

        assert!(result.signature_valid);
        assert!(result.temporally_valid);
        assert!(!result.scope_valid);
        assert!(!result.valid);
        assert!(
            result
                .rejection_reasons
                .iter()
                .any(|reason| reason.contains("wrong:saas:1.0.0"))
        );
    }

    #[fcp_async_core::runtime::test]
    async fn verify_token_wrong_operation_fails_scope() {
        let store = HostAdminStateStore::new();
        let signing_key = fcp_crypto::Ed25519SigningKey::generate();

        let request = CapabilityIssuanceRequest {
            connector_id: "test:saas:1.0.0".to_owned(),
            capability_id: "test.read".to_owned(),
            zone_id: "zone-test".to_owned(),
            instance_id: None,
            principal_id: "agent-1".to_owned(),
            operations: vec!["read".to_owned()],
            ttl_secs: 3600,
            not_before_delay_secs: None,
            holder_node: None,
            max_delegation_depth: 0,
            resource_allow: vec![],
            resource_deny: vec![],
            max_calls: None,
            max_bytes: None,
            credential_allow: vec![],
            dry_run: false,
        };

        let issued = store
            .issue_capability_token(&request, &signing_key)
            .await
            .expect("issue token");

        let verify_request = CapabilityTokenVerifyRequest {
            token_cbor_b64: issued.token_cbor_b64.expect("non-dry-run token"),
            operation_id: Some("write".to_owned()),
            connector_id: None,
        };

        let result = store
            .verify_capability_token(&verify_request)
            .await
            .expect("verify token");

        assert!(!result.scope_valid);
        assert!(!result.valid);
        assert!(!result.rejection_reasons.is_empty());
        assert!(result.rejection_reasons[0].contains("write"));
    }

    #[fcp_async_core::runtime::test]
    async fn verify_revoked_token_fails() {
        let store = HostAdminStateStore::new();
        let signing_key = fcp_crypto::Ed25519SigningKey::generate();

        let issue_request = CapabilityIssuanceRequest {
            connector_id: "test:saas:1.0.0".to_owned(),
            capability_id: "test.read".to_owned(),
            zone_id: "zone-test".to_owned(),
            instance_id: None,
            principal_id: "agent-1".to_owned(),
            operations: vec!["read".to_owned()],
            ttl_secs: 3600,
            not_before_delay_secs: None,
            holder_node: None,
            max_delegation_depth: 0,
            resource_allow: vec![],
            resource_deny: vec![],
            max_calls: None,
            max_bytes: None,
            credential_allow: vec![],
            dry_run: false,
        };

        let issued = store
            .issue_capability_token(&issue_request, &signing_key)
            .await
            .expect("issue token");

        // Revoke the token
        let revoke_request = TokenRevocationRequest {
            token_id: issued.token_id.clone(),
            reason: Some("test revocation".to_owned()),
        };
        let revoke_result = store.revoke_token(&revoke_request).await.expect("revoke");
        assert!(revoke_result.revoked);

        // Verify should fail
        let verify_request = CapabilityTokenVerifyRequest {
            token_cbor_b64: issued.token_cbor_b64.expect("non-dry-run token"),
            operation_id: None,
            connector_id: None,
        };

        let result = store
            .verify_capability_token(&verify_request)
            .await
            .expect("verify token");

        assert!(!result.valid);
        assert!(
            result
                .rejection_reasons
                .iter()
                .any(|r| r.contains("revoked"))
        );
    }

    #[fcp_async_core::runtime::test]
    async fn verify_token_no_operation_check_passes_scope() {
        let store = HostAdminStateStore::new();
        let signing_key = fcp_crypto::Ed25519SigningKey::generate();

        let request = CapabilityIssuanceRequest {
            connector_id: "test:saas:1.0.0".to_owned(),
            capability_id: "test.read".to_owned(),
            zone_id: "zone-test".to_owned(),
            instance_id: None,
            principal_id: "agent-1".to_owned(),
            operations: vec!["read".to_owned()],
            ttl_secs: 3600,
            not_before_delay_secs: None,
            holder_node: None,
            max_delegation_depth: 0,
            resource_allow: vec![],
            resource_deny: vec![],
            max_calls: None,
            max_bytes: None,
            credential_allow: vec![],
            dry_run: false,
        };

        let issued = store
            .issue_capability_token(&request, &signing_key)
            .await
            .expect("issue token");

        // Verify without specifying an operation — should pass scope check
        let verify_request = CapabilityTokenVerifyRequest {
            token_cbor_b64: issued.token_cbor_b64.expect("non-dry-run token"),
            operation_id: None,
            connector_id: None,
        };

        let result = store
            .verify_capability_token(&verify_request)
            .await
            .expect("verify token");

        assert!(result.valid);
    }

    #[fcp_async_core::runtime::test]
    async fn verify_token_stays_expired_after_clock_moves_backward() {
        let store = HostAdminStateStore::new();
        let signing_key = fcp_crypto::Ed25519SigningKey::generate();

        let request = CapabilityIssuanceRequest {
            connector_id: "test:saas:1.0.0".to_owned(),
            capability_id: "test.read".to_owned(),
            zone_id: "zone-test".to_owned(),
            instance_id: None,
            principal_id: "agent-1".to_owned(),
            operations: vec!["read".to_owned()],
            ttl_secs: 60,
            not_before_delay_secs: None,
            holder_node: None,
            max_delegation_depth: 0,
            resource_allow: vec![],
            resource_deny: vec![],
            max_calls: None,
            max_bytes: None,
            credential_allow: vec![],
            dry_run: false,
        };

        let issued = store
            .issue_capability_token(&request, &signing_key)
            .await
            .expect("issue token");
        let token_cbor_b64 = issued.token_cbor_b64.clone().expect("non-dry-run token");
        let verify_request = CapabilityTokenVerifyRequest {
            token_cbor_b64,
            operation_id: Some("read".to_owned()),
            connector_id: None,
        };

        let forward_time = issued.issued_at + chrono::Duration::minutes(2);
        let expired = store
            .verify_capability_token_at(&verify_request, forward_time)
            .await
            .expect("verify token after expiry");
        assert!(!expired.temporally_valid);
        assert!(!expired.valid);
        assert!(
            expired
                .rejection_reasons
                .iter()
                .any(|reason| reason.contains("expired"))
        );

        let rewound = store
            .verify_capability_token_at(&verify_request, issued.issued_at)
            .await
            .expect("verify token after clock rewind");
        assert!(!rewound.temporally_valid);
        assert!(!rewound.valid);
        assert_eq!(
            store.state.read().await.last_observed_time_ms,
            forward_time.timestamp_millis()
        );
    }

    #[fcp_async_core::runtime::test]
    async fn verify_tampered_token_fails_signature() {
        let store = HostAdminStateStore::new();
        let signing_key = fcp_crypto::Ed25519SigningKey::generate();

        let request = CapabilityIssuanceRequest {
            connector_id: "test:saas:1.0.0".to_owned(),
            capability_id: "test.read".to_owned(),
            zone_id: "zone-test".to_owned(),
            instance_id: None,
            principal_id: "agent-1".to_owned(),
            operations: vec!["read".to_owned()],
            ttl_secs: 3600,
            not_before_delay_secs: None,
            holder_node: None,
            max_delegation_depth: 0,
            resource_allow: vec![],
            resource_deny: vec![],
            max_calls: None,
            max_bytes: None,
            credential_allow: vec![],
            dry_run: false,
        };

        let issued = store
            .issue_capability_token(&request, &signing_key)
            .await
            .expect("issue token");
        let mut token_bytes = base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            issued.token_cbor_b64.expect("non-dry-run token"),
        )
        .expect("decode token");
        *token_bytes.last_mut().expect("signature byte") ^= 0x01;
        let tampered_b64 =
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, token_bytes);

        let verify_request = CapabilityTokenVerifyRequest {
            token_cbor_b64: tampered_b64,
            operation_id: Some("read".to_owned()),
            connector_id: None,
        };

        let result = store
            .verify_capability_token(&verify_request)
            .await
            .expect("verify tampered token");

        assert!(!result.signature_valid);
        assert!(!result.valid);
        assert!(
            result
                .rejection_reasons
                .iter()
                .any(|reason| reason.contains("signature verification failed"))
        );
    }

    #[test]
    fn scope_check_wildcard_operation_passes() {
        let inspection = CapabilityTokenInspection {
            token_id: String::new(),
            issuer: String::new(),
            subject: String::new(),
            audience: None,
            zone_id: String::new(),
            capability_id: None,
            operations: vec!["*".to_owned()],
            holder_node: None,
            delegation_depth: 0,
            issued_at: Utc::now(),
            not_before: None,
            expires_at: Utc::now() + chrono::Duration::hours(1),
            currently_valid: true,
            seconds_remaining: 3600,
            resource_allow: vec![],
            resource_deny: vec![],
            max_calls: None,
            max_bytes: None,
            credential_allow: vec![],
        };

        let mut reasons = Vec::new();
        let valid = HostAdminStateStore::check_scope_validity(
            &inspection,
            Some("any_operation"),
            None,
            &mut reasons,
        );
        assert!(valid, "Wildcard operation should pass scope check");
        assert!(reasons.is_empty());
    }

    #[test]
    fn scope_check_wrong_connector_fails() {
        let inspection = CapabilityTokenInspection {
            token_id: String::new(),
            issuer: String::new(),
            subject: "correct:saas:1.0.0".to_owned(),
            audience: Some("correct:saas:1.0.0".to_owned()),
            zone_id: String::new(),
            capability_id: None,
            operations: vec![],
            holder_node: None,
            delegation_depth: 0,
            issued_at: Utc::now(),
            not_before: None,
            expires_at: Utc::now() + chrono::Duration::hours(1),
            currently_valid: true,
            seconds_remaining: 3600,
            resource_allow: vec![],
            resource_deny: vec![],
            max_calls: None,
            max_bytes: None,
            credential_allow: vec![],
        };

        let mut reasons = Vec::new();
        let valid = HostAdminStateStore::check_scope_validity(
            &inspection,
            None,
            Some("wrong:saas:1.0.0"),
            &mut reasons,
        );
        assert!(!valid, "Wrong connector should fail scope check");
        assert!(!reasons.is_empty());
        assert!(reasons[0].contains("wrong:saas:1.0.0"));
    }

    // ── Artifact provenance validation tests ─────────────────────────────

    fn valid_provenance() -> ArtifactProvenance {
        ArtifactProvenance {
            source_kind: ArtifactSourceKind::Registry,
            source_uri: "registry://connectors/test:saas:1.0.0".to_owned(),
            content_hash: "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2"
                .to_owned(),
            hash_verified: true,
            signature_b64: Some("dGVzdC1zaWduYXR1cmU=".to_owned()),
            signature_verified: true,
            manifest_version: Some("1.0.0".to_owned()),
            size_bytes: 1024,
        }
    }

    #[test]
    fn valid_artifact_passes_all_gates() {
        let result = validate_artifact_provenance(
            "test:saas:1.0.0",
            &valid_provenance(),
            true,
            Some(10_000),
        );
        assert!(result.is_none(), "Valid provenance should pass");
    }

    #[test]
    fn placeholder_hash_rejected() {
        let mut prov = valid_provenance();
        prov.content_hash = "PLACEHOLDER_HASH".to_owned();
        let result = validate_artifact_provenance("test:saas:1.0.0", &prov, false, None);
        assert!(result.is_some());
        let rejection = result.unwrap();
        assert_eq!(rejection.kind, ArtifactRejectionKind::PlaceholderHash);
        assert!(rejection.message.contains("placeholder"));
        assert_eq!(rejection.policy_gate, "provenance.hash.no_placeholder");
    }

    #[test]
    fn empty_hash_rejected() {
        let mut prov = valid_provenance();
        prov.content_hash = String::new();
        let result = validate_artifact_provenance("test:saas:1.0.0", &prov, false, None);
        assert!(result.is_some());
        assert_eq!(result.unwrap().kind, ArtifactRejectionKind::PlaceholderHash);
    }

    #[test]
    fn zero_hash_rejected() {
        let mut prov = valid_provenance();
        prov.content_hash =
            "0000000000000000000000000000000000000000000000000000000000000000".to_owned();
        let result = validate_artifact_provenance("test:saas:1.0.0", &prov, false, None);
        assert!(result.is_some());
        assert_eq!(result.unwrap().kind, ArtifactRejectionKind::PlaceholderHash);
    }

    #[test]
    fn sha256_empty_hash_rejected() {
        let mut prov = valid_provenance();
        prov.content_hash =
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_owned();
        let result = validate_artifact_provenance("test:saas:1.0.0", &prov, false, None);
        assert!(result.is_some());
        assert_eq!(result.unwrap().kind, ArtifactRejectionKind::PlaceholderHash);
    }

    #[test]
    fn unverified_hash_rejected() {
        let mut prov = valid_provenance();
        prov.hash_verified = false;
        let result = validate_artifact_provenance("test:saas:1.0.0", &prov, false, None);
        assert!(result.is_some());
        assert_eq!(result.unwrap().kind, ArtifactRejectionKind::HashMismatch);
    }

    #[test]
    fn missing_signature_when_required_rejected() {
        let mut prov = valid_provenance();
        prov.signature_b64 = None;
        prov.signature_verified = false;
        let result = validate_artifact_provenance("test:saas:1.0.0", &prov, true, None);
        assert!(result.is_some());
        let rejection = result.unwrap();
        assert_eq!(rejection.kind, ArtifactRejectionKind::MissingSignature);
        assert!(rejection.message.contains("no supply-chain signature"));
    }

    #[test]
    fn missing_signature_when_not_required_passes() {
        let mut prov = valid_provenance();
        prov.signature_b64 = None;
        prov.signature_verified = false;
        let result = validate_artifact_provenance("test:saas:1.0.0", &prov, false, None);
        assert!(result.is_none(), "Signature not required should pass");
    }

    #[test]
    fn invalid_signature_rejected() {
        let mut prov = valid_provenance();
        prov.signature_verified = false;
        let result = validate_artifact_provenance("test:saas:1.0.0", &prov, false, None);
        assert!(result.is_some());
        assert_eq!(
            result.unwrap().kind,
            ArtifactRejectionKind::InvalidSignature
        );
    }

    #[test]
    fn oversized_artifact_rejected() {
        let mut prov = valid_provenance();
        prov.size_bytes = 100_000_000;
        let result =
            validate_artifact_provenance("test:saas:1.0.0", &prov, false, Some(50_000_000));
        assert!(result.is_some());
        let rejection = result.unwrap();
        assert_eq!(rejection.kind, ArtifactRejectionKind::OversizedArtifact);
        assert!(rejection.message.contains("100000000"));
    }

    #[test]
    fn artifact_under_size_limit_passes() {
        let prov = valid_provenance();
        let result = validate_artifact_provenance("test:saas:1.0.0", &prov, false, Some(10_000));
        assert!(result.is_none());
    }

    #[test]
    fn artifact_rejection_kind_serde_roundtrip() {
        let kinds = [
            ArtifactRejectionKind::PlaceholderHash,
            ArtifactRejectionKind::EmptyHash,
            ArtifactRejectionKind::HashMismatch,
            ArtifactRejectionKind::DemoBundle,
            ArtifactRejectionKind::InvalidManifest,
            ArtifactRejectionKind::MissingSignature,
            ArtifactRejectionKind::InvalidSignature,
            ArtifactRejectionKind::OversizedArtifact,
            ArtifactRejectionKind::DisallowedSource,
        ];
        for kind in &kinds {
            let json_str = serde_json::to_string(kind).unwrap();
            let back: ArtifactRejectionKind = serde_json::from_str(&json_str).unwrap();
            assert_eq!(*kind, back);
        }
    }

    #[test]
    fn artifact_source_kind_serde_roundtrip() {
        let kinds = [
            ArtifactSourceKind::Registry,
            ArtifactSourceKind::MeshMirror,
            ArtifactSourceKind::LocalPath,
            ArtifactSourceKind::RemoteUrl,
            ArtifactSourceKind::InlineBlob,
        ];
        for kind in &kinds {
            let json_str = serde_json::to_string(kind).unwrap();
            let back: ArtifactSourceKind = serde_json::from_str(&json_str).unwrap();
            assert_eq!(*kind, back);
        }
    }

    #[test]
    fn artifact_rejection_has_remediation() {
        let mut prov = valid_provenance();
        prov.content_hash = "PLACEHOLDER_HASH".to_owned();
        let result = validate_artifact_provenance("test:saas:1.0.0", &prov, false, None);
        let rejection = result.unwrap();
        assert!(!rejection.remediation.is_empty());
        assert!(!rejection.policy_gate.is_empty());
    }

    #[test]
    fn is_placeholder_hash_detects_known_placeholders() {
        assert!(is_placeholder_hash("PLACEHOLDER_HASH"));
        assert!(is_placeholder_hash(""));
        assert!(is_placeholder_hash(
            "0000000000000000000000000000000000000000000000000000000000000000"
        ));
        assert!(!is_placeholder_hash(
            "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2"
        ));
    }

    #[test]
    fn is_placeholder_hash_case_insensitive() {
        assert!(is_placeholder_hash("placeholder_hash"));
        assert!(is_placeholder_hash("Placeholder_Hash"));
    }

    #[test]
    fn artifact_rejection_json_has_required_fields() {
        let mut prov = valid_provenance();
        prov.content_hash = "PLACEHOLDER_HASH".to_owned();
        let rejection =
            validate_artifact_provenance("test:saas:1.0.0", &prov, false, None).unwrap();
        let value: Value = serde_json::to_value(&rejection).unwrap();
        assert!(value.get("connector_id").is_some());
        assert!(value.get("kind").is_some());
        assert!(value.get("message").is_some());
        assert!(value.get("provenance").is_some());
        assert!(value.get("remediation").is_some());
        assert!(value.get("policy_gate").is_some());
    }

    #[test]
    fn provenance_validation_gate_order_placeholder_first() {
        // Even with other issues, placeholder hash should be caught first
        let mut prov = valid_provenance();
        prov.content_hash = "PLACEHOLDER_HASH".to_owned();
        prov.hash_verified = false;
        prov.signature_b64 = None;
        prov.size_bytes = 999_999_999;
        let rejection =
            validate_artifact_provenance("test:saas:1.0.0", &prov, true, Some(100)).unwrap();
        assert_eq!(rejection.kind, ArtifactRejectionKind::PlaceholderHash);
    }

    // ── Config RPC methods ─────────────────────────────────────────────

    #[fcp_async_core::runtime::test]
    async fn get_config_snapshot_returns_none_for_unknown_connector() {
        let store = HostAdminStateStore::new();
        let cid = connector_id();
        assert!(store.get_config_snapshot(&cid).await.is_none());
    }

    #[fcp_async_core::runtime::test]
    async fn get_config_snapshot_returns_managed_inventory_when_no_revisions() {
        let store = HostAdminStateStore::new();
        let cid = connector_id();
        // Create an entry by saving a lifecycle record.
        let record = LifecycleRecord::new(cid.clone(), Version::new(1, 0, 0));
        store.save(&record).await.expect("save");
        let snapshot = store.get_config_snapshot(&cid).await.expect("snapshot");
        assert_eq!(
            snapshot.source,
            ConnectorConfigSnapshotSource::ManagedInventory
        );
        assert!(snapshot.active_revision_id.is_none());
        assert!(snapshot.active_revision.is_none());
        assert_eq!(snapshot.revision_count, 0);
    }

    #[fcp_async_core::runtime::test]
    async fn get_config_snapshot_returns_active_revision_after_append() {
        let store = HostAdminStateStore::new();
        let cid = connector_id();
        let payload = config_payload("prod");
        store
            .append_config_revision(&cid, payload.clone(), Some("test".to_owned()), None)
            .await
            .expect("append");
        let snapshot = store.get_config_snapshot(&cid).await.expect("snapshot");
        assert_eq!(
            snapshot.source,
            ConnectorConfigSnapshotSource::ActiveRevision
        );
        assert!(snapshot.active_revision_id.is_some());
        assert!(snapshot.active_revision.is_some());
        assert_eq!(snapshot.revision_count, 1);
        assert_eq!(snapshot.current.payload["profile"], "prod");
    }

    #[fcp_async_core::runtime::test]
    async fn config_revisions_returns_none_for_unknown() {
        let store = HostAdminStateStore::new();
        let cid = connector_id();
        assert!(store.config_revisions(&cid).await.is_none());
    }

    #[fcp_async_core::runtime::test]
    async fn config_revisions_returns_history_after_multiple_appends() {
        let store = HostAdminStateStore::new();
        let cid = connector_id();
        store
            .append_config_revision(&cid, config_payload("v1"), None, None)
            .await
            .expect("v1");
        store
            .append_config_revision(&cid, config_payload("v2"), None, None)
            .await
            .expect("v2");
        let history = store.config_revisions(&cid).await.expect("history");
        assert_eq!(history.revision_count, 2);
        assert_eq!(history.revisions.len(), 2);
        assert!(history.active_revision_id.is_some());
    }

    #[fcp_async_core::runtime::test]
    async fn validate_config_succeeds_without_concurrency_guard() {
        let store = HostAdminStateStore::new();
        let cid = connector_id();
        store
            .append_config_revision(&cid, config_payload("v1"), None, None)
            .await
            .expect("v1");
        let request = ConnectorConfigValidateRequest {
            payload: config_payload("v2"),
            expected_active_revision_id: None,
        };
        let response = store
            .validate_config(&cid, &request)
            .await
            .expect("validate");
        assert!(response.valid);
        assert!(response.error.is_none());
        assert!(!response.diff.is_empty());
    }

    #[fcp_async_core::runtime::test]
    async fn validate_config_detects_stale_revision() {
        let store = HostAdminStateStore::new();
        let cid = connector_id();
        store
            .append_config_revision(&cid, config_payload("v1"), None, None)
            .await
            .expect("v1");
        let request = ConnectorConfigValidateRequest {
            payload: config_payload("v2"),
            expected_active_revision_id: Some(999), // wrong revision
        };
        let response = store
            .validate_config(&cid, &request)
            .await
            .expect("validate");
        assert!(!response.valid);
        assert!(response.error.is_some());
        assert!(response.error.unwrap().contains("stale"));
    }

    #[fcp_async_core::runtime::test]
    async fn validate_config_fails_for_unknown_connector() {
        let store = HostAdminStateStore::new();
        let cid = connector_id();
        let request = ConnectorConfigValidateRequest {
            payload: config_payload("v1"),
            expected_active_revision_id: None,
        };
        let result = store.validate_config(&cid, &request).await;
        assert!(result.is_err());
    }

    #[fcp_async_core::runtime::test]
    async fn apply_config_creates_new_revision() {
        let store = HostAdminStateStore::new();
        let cid = connector_id();
        store
            .append_config_revision(&cid, config_payload("v1"), None, None)
            .await
            .expect("v1");
        let request = ConnectorConfigApplyRequest {
            payload: config_payload("v2"),
            expected_active_revision_id: None,
            created_by: Some("test-suite".to_owned()),
            change_reason: Some("upgrade".to_owned()),
        };
        let response = store.apply_config(&cid, &request).await.expect("apply");
        assert!(response.changed);
        assert!(response.previous.is_some());
        assert!(response.revision.is_some());
        assert_eq!(response.current.payload["profile"], "v2");
        assert!(response.current_active_revision_id.is_some());
        // Verify revision count increased.
        let snapshot = store.get_config_snapshot(&cid).await.expect("snapshot");
        assert_eq!(snapshot.revision_count, 2);
    }

    #[fcp_async_core::runtime::test]
    async fn apply_config_rejects_stale_revision() {
        let store = HostAdminStateStore::new();
        let cid = connector_id();
        store
            .append_config_revision(&cid, config_payload("v1"), None, None)
            .await
            .expect("v1");
        let request = ConnectorConfigApplyRequest {
            payload: config_payload("v2"),
            expected_active_revision_id: Some(999),
            created_by: None,
            change_reason: None,
        };
        let result = store.apply_config(&cid, &request).await;
        assert!(result.is_err());
    }

    #[fcp_async_core::runtime::test]
    async fn rollback_config_reverts_to_target_revision() {
        let store = HostAdminStateStore::new();
        let cid = connector_id();
        let rev1 = store
            .append_config_revision(&cid, config_payload("v1"), None, None)
            .await
            .expect("v1");
        store
            .append_config_revision(&cid, config_payload("v2"), None, None)
            .await
            .expect("v2");
        // Rollback to v1.
        let request = ConnectorConfigRollbackRequest {
            revision_id: rev1.revision_id,
            expected_active_revision_id: None,
            created_by: Some("rollback-test".to_owned()),
            change_reason: Some("reverting".to_owned()),
        };
        let response = store
            .rollback_config(&cid, &request)
            .await
            .expect("rollback");
        assert!(response.changed);
        assert_eq!(response.current.payload["profile"], "v1");
        // Rollback creates a new revision (3rd total).
        let snapshot = store.get_config_snapshot(&cid).await.expect("snapshot");
        assert_eq!(snapshot.revision_count, 3);
    }

    #[fcp_async_core::runtime::test]
    async fn rollback_config_fails_for_unknown_revision() {
        let store = HostAdminStateStore::new();
        let cid = connector_id();
        store
            .append_config_revision(&cid, config_payload("v1"), None, None)
            .await
            .expect("v1");
        let request = ConnectorConfigRollbackRequest {
            revision_id: 999,
            expected_active_revision_id: None,
            created_by: None,
            change_reason: None,
        };
        let result = store.rollback_config(&cid, &request).await;
        assert!(result.is_err());
    }

    #[fcp_async_core::runtime::test]
    async fn apply_config_no_diff_still_creates_revision() {
        let store = HostAdminStateStore::new();
        let cid = connector_id();
        let payload = config_payload("same");
        store
            .append_config_revision(&cid, payload.clone(), None, None)
            .await
            .expect("first");
        let request = ConnectorConfigApplyRequest {
            payload,
            expected_active_revision_id: None,
            created_by: None,
            change_reason: None,
        };
        let response = store.apply_config(&cid, &request).await.expect("apply");
        // No material change but revision still created.
        assert!(!response.changed);
        assert!(response.revision.is_some());
    }

    #[fcp_async_core::runtime::test]
    async fn validate_config_no_diff_returns_valid() {
        let store = HostAdminStateStore::new();
        let cid = connector_id();
        let payload = config_payload("same");
        store
            .append_config_revision(&cid, payload.clone(), None, None)
            .await
            .expect("first");
        let request = ConnectorConfigValidateRequest {
            payload,
            expected_active_revision_id: None,
        };
        let response = store
            .validate_config(&cid, &request)
            .await
            .expect("validate");
        assert!(response.valid);
        assert!(response.diff.is_empty());
    }

    #[fcp_async_core::runtime::test]
    async fn apply_config_with_correct_expected_revision_succeeds() {
        let store = HostAdminStateStore::new();
        let cid = connector_id();
        let rev1 = store
            .append_config_revision(&cid, config_payload("v1"), None, None)
            .await
            .expect("v1");
        let request = ConnectorConfigApplyRequest {
            payload: config_payload("v2"),
            expected_active_revision_id: Some(rev1.revision_id),
            created_by: None,
            change_reason: None,
        };
        let response = store.apply_config(&cid, &request).await.expect("apply");
        assert!(response.changed);
    }

    #[fcp_async_core::runtime::test]
    async fn rollback_config_rejects_stale_revision_guard() {
        let store = HostAdminStateStore::new();
        let cid = connector_id();
        let rev1 = store
            .append_config_revision(&cid, config_payload("v1"), None, None)
            .await
            .expect("v1");
        store
            .append_config_revision(&cid, config_payload("v2"), None, None)
            .await
            .expect("v2");
        let request = ConnectorConfigRollbackRequest {
            revision_id: rev1.revision_id,
            expected_active_revision_id: Some(999), // wrong
            created_by: None,
            change_reason: None,
        };
        let result = store.rollback_config(&cid, &request).await;
        assert!(result.is_err());
    }

    #[fcp_async_core::runtime::test]
    async fn register_connector_artifact_dry_run_does_not_persist() {
        let store = HostAdminStateStore::new();
        let cid = connector_id();
        let summaries = [connector_summary(
            cid.clone(),
            true,
            ConnectorHealth::healthy(),
        )];
        store
            .reconcile_registered_connectors(&summaries)
            .await
            .unwrap();

        let request = ConnectorArtifactRegistrationRequest {
            dry_run: true,
            provenance: valid_provenance(),
            placement: Some(placement_policy()),
            require_signature: true,
            max_size_bytes: Some(100_000),
            initiated_by: Some("preview-agent".to_owned()),
        };

        let response = store
            .register_connector_artifact(&cid, &request)
            .await
            .unwrap();
        assert!(response.accepted);
        assert!(response.dry_run);
        assert!(response.previous.is_none());
        assert!(response.journal_sequence.is_none());
        let current = response.current.expect("dry run should project metadata");
        assert_eq!(
            current.provenance.source_uri,
            "registry://connectors/test:saas:1.0.0"
        );
        assert!(current.placement.is_some());

        let metadata = store.connector_artifact_metadata(&cid).await.unwrap();
        assert!(metadata.artifact.is_none(), "dry run must not persist");
        let status = store.connector_status(&cid).await.unwrap();
        assert!(status.artifact.is_none(), "status should remain unchanged");
    }

    #[fcp_async_core::runtime::test]
    async fn register_connector_artifact_persists_and_surfaces_in_status() {
        let store = HostAdminStateStore::new();
        let cid = connector_id();
        let summaries = [connector_summary(
            cid.clone(),
            true,
            ConnectorHealth::healthy(),
        )];
        store
            .reconcile_registered_connectors(&summaries)
            .await
            .unwrap();

        let request = ConnectorArtifactRegistrationRequest {
            dry_run: false,
            provenance: valid_provenance(),
            placement: Some(placement_policy()),
            require_signature: true,
            max_size_bytes: Some(100_000),
            initiated_by: Some("registry-sync".to_owned()),
        };

        let response = store
            .register_connector_artifact(&cid, &request)
            .await
            .unwrap();
        assert!(response.accepted);
        assert!(!response.dry_run);
        assert!(response.rejection.is_none());
        assert!(response.journal_sequence.is_some());

        let metadata = store.connector_artifact_metadata(&cid).await.unwrap();
        let artifact = metadata.artifact.expect("artifact metadata should persist");
        assert_eq!(
            artifact.provenance.source_kind,
            ArtifactSourceKind::Registry
        );
        assert_eq!(artifact.recorded_by.as_deref(), Some("registry-sync"));
        assert!(artifact.placement.is_some());

        let status = store.connector_status(&cid).await.unwrap();
        assert!(
            status.artifact.is_some(),
            "status should expose artifact metadata"
        );
        assert_eq!(
            status
                .artifact
                .as_ref()
                .and_then(|value| value.recorded_by.as_deref()),
            Some("registry-sync")
        );

        let journal = store.journal(Some(&cid)).await;
        let last = journal
            .last()
            .expect("artifact registration should journal");
        assert!(matches!(
            &last.mutation,
            AdminStateMutation::ArtifactMetadataUpdated {
                source_kind: ArtifactSourceKind::Registry,
                placement_present: true,
                ..
            }
        ));
    }

    #[fcp_async_core::runtime::test]
    async fn register_connector_artifact_rejects_placeholder_hash_without_persisting() {
        let store = HostAdminStateStore::new();
        let cid = connector_id();
        let summaries = [connector_summary(
            cid.clone(),
            true,
            ConnectorHealth::healthy(),
        )];
        store
            .reconcile_registered_connectors(&summaries)
            .await
            .unwrap();

        let mut provenance = valid_provenance();
        provenance.content_hash = "PLACEHOLDER_HASH".to_owned();
        let request = ConnectorArtifactRegistrationRequest {
            dry_run: false,
            provenance,
            placement: None,
            require_signature: true,
            max_size_bytes: Some(100_000),
            initiated_by: Some("registry-sync".to_owned()),
        };

        let response = store
            .register_connector_artifact(&cid, &request)
            .await
            .unwrap();
        assert!(!response.accepted);
        assert!(response.current.is_none());
        assert!(response.journal_sequence.is_none());
        assert!(matches!(
            response.rejection.as_ref().map(|value| &value.kind),
            Some(&ArtifactRejectionKind::PlaceholderHash)
        ));

        let metadata = store.connector_artifact_metadata(&cid).await.unwrap();
        assert!(metadata.artifact.is_none());
        let journal = store.journal(Some(&cid)).await;
        assert!(
            journal.iter().all(|entry| !matches!(
                &entry.mutation,
                AdminStateMutation::ArtifactMetadataUpdated { .. }
            )),
            "rejected artifact registrations must not mutate persisted state"
        );
    }

    // ── Placeholder hash detection (bead 29.12) ─────────────────────────

    fn make_provenance(hash: &str) -> ArtifactProvenance {
        ArtifactProvenance {
            source_kind: ArtifactSourceKind::Registry,
            source_uri: "registry:fcp.test:1.0.0".to_owned(),
            content_hash: hash.to_owned(),
            hash_verified: true,
            signature_b64: Some("dGVzdC1zaWduYXR1cmU=".to_owned()),
            signature_verified: true,
            manifest_version: Some("1.0.0".to_owned()),
            size_bytes: 1024,
        }
    }

    #[test]
    fn placeholder_hash_detects_placeholder_hash_literal() {
        assert!(is_placeholder_hash("PLACEHOLDER_HASH"));
    }

    #[test]
    fn placeholder_hash_detects_all_zeros_64() {
        assert!(is_placeholder_hash(
            "0000000000000000000000000000000000000000000000000000000000000000"
        ));
    }

    #[test]
    fn placeholder_hash_detects_sha256_of_empty() {
        assert!(is_placeholder_hash(
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        ));
    }

    #[test]
    fn placeholder_hash_detects_blake3_of_empty() {
        assert!(is_placeholder_hash(
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        ));
    }

    #[test]
    fn placeholder_hash_every_known_entry_is_detected() {
        for hash in KNOWN_PLACEHOLDER_HASHES {
            assert!(
                is_placeholder_hash(hash),
                "KNOWN_PLACEHOLDER_HASHES entry '{hash}' was not detected"
            );
        }
    }

    #[test]
    fn placeholder_hash_empty_string_is_placeholder() {
        assert!(is_placeholder_hash(""));
    }

    #[test]
    fn placeholder_hash_whitespace_only_is_not_matched() {
        // Whitespace-only strings are not empty (is_empty check) and after trim+lowercase
        // become "" which doesn't match any KNOWN_PLACEHOLDER_HASHES entry.
        assert!(!is_placeholder_hash("  "));
    }

    // ── Case insensitivity ───────────────────────────────────────────────

    #[test]
    fn placeholder_hash_case_insensitive_placeholder_hash() {
        assert!(is_placeholder_hash("placeholder_hash"));
        assert!(is_placeholder_hash("Placeholder_Hash"));
        assert!(is_placeholder_hash("PLACEHOLDER_HASH"));
    }

    #[test]
    fn placeholder_hash_case_insensitive_all_zeros() {
        // All zeros is case-insensitive by nature (no letters), but verify trim works
        assert!(is_placeholder_hash(
            "  0000000000000000000000000000000000000000000000000000000000000000  "
        ));
    }

    #[test]
    fn placeholder_hash_case_insensitive_sha256_empty_uppercase() {
        assert!(is_placeholder_hash(
            "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855"
        ));
    }

    #[test]
    fn placeholder_hash_case_insensitive_blake3_empty_mixed() {
        assert!(is_placeholder_hash(
            "AF1349B9F5F9A1A6A0404DEA36DCC9499BCB25C9ADC112B7CC9A93CAE41F3262"
        ));
    }

    // ── Real hashes are NOT falsely rejected ─────────────────────────────

    #[test]
    fn real_blake3_hash_not_rejected() {
        assert!(!is_placeholder_hash(
            "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae"
        ));
    }

    #[test]
    fn real_sha256_hash_not_rejected() {
        assert!(!is_placeholder_hash(
            "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
        ));
    }

    #[test]
    fn real_arbitrary_hex_hash_not_rejected() {
        assert!(!is_placeholder_hash(
            "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2"
        ));
    }

    #[test]
    fn real_short_hash_not_rejected() {
        assert!(!is_placeholder_hash("abc123def456"));
    }

    #[test]
    fn real_production_hash_samples_not_rejected() {
        let hashes = [
            "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9",
            "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8",
            "6ca13d52ca70c883e0f0bb101e425a89e8624de51db2d2392593af6a84118090",
            "3e23e8160039594a33894f6564e1b1348bbd7a0088d42c4acb73eeaed59c009d",
        ];
        for hash in &hashes {
            assert!(
                !is_placeholder_hash(hash),
                "Real hash '{hash}' must not be treated as placeholder"
            );
        }
    }

    // ── validate_artifact_provenance with placeholder hashes ─────────────

    #[test]
    fn validate_provenance_rejects_placeholder_hash_literal() {
        let prov = make_provenance("PLACEHOLDER_HASH");
        let rejection = validate_artifact_provenance("fcp.test:util:1.0", &prov, false, None);
        assert!(rejection.is_some());
        let r = rejection.unwrap();
        assert!(matches!(r.kind, ArtifactRejectionKind::PlaceholderHash));
        assert!(r.message.contains("placeholder") || r.message.contains("PLACEHOLDER"));
    }

    #[test]
    fn validate_provenance_rejects_all_zeros_hash() {
        let prov =
            make_provenance("0000000000000000000000000000000000000000000000000000000000000000");
        let rejection = validate_artifact_provenance("fcp.test:util:1.0", &prov, false, None);
        assert!(rejection.is_some());
        assert!(matches!(
            rejection.unwrap().kind,
            ArtifactRejectionKind::PlaceholderHash
        ));
    }

    #[test]
    fn validate_provenance_rejects_empty_hash() {
        let prov = make_provenance("");
        let rejection = validate_artifact_provenance("fcp.test:util:1.0", &prov, false, None);
        assert!(rejection.is_some());
        assert!(matches!(
            rejection.unwrap().kind,
            ArtifactRejectionKind::PlaceholderHash
        ));
    }

    #[test]
    fn validate_provenance_rejection_has_informative_message() {
        let prov = make_provenance("PLACEHOLDER_HASH");
        let r = validate_artifact_provenance("fcp.slack:comm:2.0", &prov, false, None).unwrap();
        assert!(r.message.contains("fcp.slack:comm:2.0"));
        assert!(r.message.contains("PLACEHOLDER_HASH"));
        assert!(!r.remediation.is_empty());
        assert_eq!(r.policy_gate, "provenance.hash.no_placeholder");
        assert_eq!(r.connector_id, "fcp.slack:comm:2.0");
    }

    #[test]
    fn validate_provenance_rejection_includes_provenance() {
        let prov = make_provenance("PLACEHOLDER_HASH");
        let r = validate_artifact_provenance("fcp.test:util:1.0", &prov, false, None).unwrap();
        assert!(r.provenance.is_some());
        assert_eq!(r.provenance.unwrap().content_hash, "PLACEHOLDER_HASH");
    }

    #[test]
    fn validate_provenance_rejection_remediation_is_actionable() {
        let prov = make_provenance("PLACEHOLDER_HASH");
        let r = validate_artifact_provenance("fcp.test:util:1.0", &prov, false, None).unwrap();
        assert!(r.remediation.len() >= 2);
        for hint in &r.remediation {
            assert!(!hint.is_empty(), "remediation hint must not be empty");
            assert!(hint.len() > 10, "remediation should be meaningful: {hint}");
        }
    }

    #[test]
    fn validate_provenance_accepts_real_hash() {
        let prov =
            make_provenance("b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9");
        let result = validate_artifact_provenance("fcp.test:util:1.0", &prov, false, None);
        assert!(
            result.is_none(),
            "Real hash should pass provenance validation"
        );
    }

    // ── diff_config_values edge cases ───────────────────────────────────

    #[test]
    fn diff_config_values_identical_objects_produces_no_entries() {
        let val = serde_json::json!({"a": 1, "b": "two"});
        let entries = diff_config_values(&val, &val);
        assert!(entries.is_empty());
    }

    #[test]
    fn diff_config_values_both_null_produces_no_entries() {
        let entries = diff_config_values(&Value::Null, &Value::Null);
        assert!(entries.is_empty());
    }

    #[test]
    fn diff_config_values_root_type_change_scalar_to_object() {
        let before = serde_json::json!("hello");
        let after = serde_json::json!({"greeting": "hello"});
        let entries = diff_config_values(&before, &after);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].path, "/");
        assert_eq!(entries[0].kind, ConfigDiffKind::Changed);
    }

    #[test]
    fn diff_config_values_added_key() {
        let before = serde_json::json!({"a": 1});
        let after = serde_json::json!({"a": 1, "b": 2});
        let entries = diff_config_values(&before, &after);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].path, "/b");
        assert_eq!(entries[0].kind, ConfigDiffKind::Added);
        assert_eq!(entries[0].after, Some(serde_json::json!(2)));
    }

    #[test]
    fn diff_config_values_removed_key() {
        let before = serde_json::json!({"a": 1, "b": 2});
        let after = serde_json::json!({"a": 1});
        let entries = diff_config_values(&before, &after);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].path, "/b");
        assert_eq!(entries[0].kind, ConfigDiffKind::Removed);
        assert_eq!(entries[0].before, Some(serde_json::json!(2)));
    }

    #[test]
    fn diff_config_values_array_element_added() {
        let before = serde_json::json!([1, 2]);
        let after = serde_json::json!([1, 2, 3]);
        let entries = diff_config_values(&before, &after);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].path, "/2");
        assert_eq!(entries[0].kind, ConfigDiffKind::Added);
    }

    #[test]
    fn diff_config_values_array_element_removed() {
        let before = serde_json::json!([1, 2, 3]);
        let after = serde_json::json!([1, 2]);
        let entries = diff_config_values(&before, &after);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].path, "/2");
        assert_eq!(entries[0].kind, ConfigDiffKind::Removed);
    }

    #[test]
    fn diff_config_values_array_element_changed() {
        let before = serde_json::json!([1, 2, 3]);
        let after = serde_json::json!([1, 99, 3]);
        let entries = diff_config_values(&before, &after);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].path, "/1");
        assert_eq!(entries[0].kind, ConfigDiffKind::Changed);
        assert_eq!(entries[0].before, Some(serde_json::json!(2)));
        assert_eq!(entries[0].after, Some(serde_json::json!(99)));
    }

    #[test]
    fn diff_config_values_deeply_nested_change() {
        let before = serde_json::json!({"a": {"b": {"c": 1}}});
        let after = serde_json::json!({"a": {"b": {"c": 2}}});
        let entries = diff_config_values(&before, &after);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].path, "/a/b/c");
        assert_eq!(entries[0].kind, ConfigDiffKind::Changed);
    }

    #[test]
    fn diff_config_values_entries_sorted_by_path() {
        let before = serde_json::json!({"z": 1, "a": 2, "m": 3});
        let after = serde_json::json!({"z": 10, "a": 20, "m": 30});
        let entries = diff_config_values(&before, &after);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].path, "/a");
        assert_eq!(entries[1].path, "/m");
        assert_eq!(entries[2].path, "/z");
    }

    #[test]
    fn diff_config_values_empty_objects_no_diff() {
        let before = serde_json::json!({});
        let after = serde_json::json!({});
        let entries = diff_config_values(&before, &after);
        assert!(entries.is_empty());
    }

    #[test]
    fn diff_config_values_empty_arrays_no_diff() {
        let before = serde_json::json!([]);
        let after = serde_json::json!([]);
        let entries = diff_config_values(&before, &after);
        assert!(entries.is_empty());
    }

    // ── join_json_pointer and config_diff_path ──────────────────────────

    #[test]
    fn join_json_pointer_escapes_tilde() {
        let result = join_json_pointer("", "key~with~tilde");
        assert_eq!(result, "/key~0with~0tilde");
    }

    #[test]
    fn join_json_pointer_escapes_slash() {
        let result = join_json_pointer("", "key/with/slash");
        assert_eq!(result, "/key~1with~1slash");
    }

    #[test]
    fn join_json_pointer_appends_to_existing_path() {
        let result = join_json_pointer("/a/b", "c");
        assert_eq!(result, "/a/b/c");
    }

    #[test]
    fn config_diff_path_empty_becomes_root() {
        let result = config_diff_path("");
        assert_eq!(result, "/");
    }

    #[test]
    fn config_diff_path_nonempty_passes_through() {
        let result = config_diff_path("/a/b");
        assert_eq!(result, "/a/b");
    }

    // ── should_redact_config_key ────────────────────────────────────────

    #[test]
    fn should_redact_config_key_recognizes_all_secret_patterns() {
        let secret_keys = [
            "token",
            "secret",
            "password",
            "api_key",
            "apikey",
            "access_token",
            "refresh_token",
            "client_secret",
            "private_key",
        ];
        for key in secret_keys {
            assert!(
                should_redact_config_key(key),
                "key '{key}' should be redacted"
            );
        }
    }

    #[test]
    fn should_redact_config_key_case_insensitive() {
        assert!(should_redact_config_key("API_KEY"));
        assert!(should_redact_config_key("Access_Token"));
        assert!(should_redact_config_key("CLIENT_SECRET"));
    }

    #[test]
    fn should_redact_config_key_does_not_redact_safe_keys() {
        assert!(!should_redact_config_key("profile"));
        assert!(!should_redact_config_key("name"));
        assert!(!should_redact_config_key("endpoint"));
        assert!(!should_redact_config_key("max_retries"));
    }

    #[test]
    fn should_redact_config_key_credential_id_is_not_redacted() {
        assert!(!should_redact_config_key("credential_id"));
        assert!(!should_redact_config_key("my_credential_id"));
    }

    // ── is_credential_reference_key ─────────────────────────────────────

    #[fcp_async_core::runtime::test]
    async fn credential_reference_containers_are_sanitized_in_live_and_legacy_history() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("admin.json");
        let id = connector_id();
        let public_id = test_credential_id(7).to_string();
        let raw = serde_json::json!({
            "service_credential_ids": [public_id.clone(), {"password": "private-nested"}],
            "credential_id_client_secret": "private-adjacent",
            "api_key_credential_id": "private-invalid-ref",
            "valid_token_credential_id": public_id.clone(),
        });
        let store = HostAdminStateStore::with_state_path(path.clone()).unwrap();
        let record = store.append_config_revision(&id, raw.clone(), None, None).await.unwrap();
        let diff = diff_sanitized_config_values(&serde_json::json!({}), &raw).unwrap();
        for encoded in [serde_json::to_string(&diff).unwrap(), serde_json::to_string(&record).unwrap()] {
            assert!(encoded.contains(&public_id));
            assert!(!encoded.contains("private-"));
        }
        assert_eq!(record.payload["valid_token_credential_id"], public_id);
        drop(store);

        let mut legacy = load_admin_state_snapshot(&path).unwrap();
        let old = &mut legacy.connectors.get_mut(&id).unwrap().config_revisions[0];
        old.payload = raw;
        old.redacted_fields.clear();
        old.contains_inline_secrets = false;
        persist_admin_state_snapshot(Some(&path), &legacy).unwrap();
        let reopened = HostAdminStateStore::with_state_path(path.clone()).unwrap();
        let known = reopened.connector_state(&id).await.unwrap();
        assert_eq!(known.config_revisions[0].payload_digest, record.payload_digest);
        assert_eq!(known.config_revisions[0].revision_id, record.revision_id);
        assert!(!known.config_revisions[0].is_replayable());
        assert!(!std::fs::read_to_string(path).unwrap().contains("private-"));
    }

    #[test]
    fn is_credential_reference_key_matches_credential_id() {
        assert!(is_credential_reference_key("credential_id"));
        assert!(is_credential_reference_key("CREDENTIAL_ID"));
        assert!(is_credential_reference_key("my_credential_id"));
    }

    #[test]
    fn is_credential_reference_key_rejects_non_credential_keys() {
        assert!(!is_credential_reference_key("password"));
        assert!(!is_credential_reference_key("api_key"));
        assert!(!is_credential_reference_key("profile"));
    }

    // ── DesiredRuntimeState / ObservedRuntimeState from_lifecycle_state ──

    #[test]
    fn desired_runtime_state_from_lifecycle_state_all_variants() {
        assert_eq!(
            DesiredRuntimeState::from_lifecycle_state(LifecycleState::Pending),
            DesiredRuntimeState::Enabled
        );
        assert_eq!(
            DesiredRuntimeState::from_lifecycle_state(LifecycleState::Installing),
            DesiredRuntimeState::Enabled
        );
        assert_eq!(
            DesiredRuntimeState::from_lifecycle_state(LifecycleState::Canary),
            DesiredRuntimeState::Enabled
        );
        assert_eq!(
            DesiredRuntimeState::from_lifecycle_state(LifecycleState::Production),
            DesiredRuntimeState::Enabled
        );
        assert_eq!(
            DesiredRuntimeState::from_lifecycle_state(LifecycleState::RolledBack),
            DesiredRuntimeState::Enabled
        );
        assert_eq!(
            DesiredRuntimeState::from_lifecycle_state(LifecycleState::Disabled),
            DesiredRuntimeState::Disabled
        );
        assert_eq!(
            DesiredRuntimeState::from_lifecycle_state(LifecycleState::Uninstalled),
            DesiredRuntimeState::Uninstalled
        );
    }

    #[test]
    fn observed_runtime_state_from_lifecycle_state_all_variants() {
        assert_eq!(
            ObservedRuntimeState::from_lifecycle_state(LifecycleState::Pending),
            ObservedRuntimeState::Starting
        );
        assert_eq!(
            ObservedRuntimeState::from_lifecycle_state(LifecycleState::Installing),
            ObservedRuntimeState::Starting
        );
        assert_eq!(
            ObservedRuntimeState::from_lifecycle_state(LifecycleState::Canary),
            ObservedRuntimeState::Running
        );
        assert_eq!(
            ObservedRuntimeState::from_lifecycle_state(LifecycleState::Production),
            ObservedRuntimeState::Running
        );
        assert_eq!(
            ObservedRuntimeState::from_lifecycle_state(LifecycleState::RolledBack),
            ObservedRuntimeState::Degraded
        );
        assert_eq!(
            ObservedRuntimeState::from_lifecycle_state(LifecycleState::Disabled),
            ObservedRuntimeState::Stopped
        );
        assert_eq!(
            ObservedRuntimeState::from_lifecycle_state(LifecycleState::Uninstalled),
            ObservedRuntimeState::Missing
        );
    }

    // ── DesiredRuntimeState / ObservedRuntimeState defaults and serde ────

    #[test]
    fn desired_runtime_state_default_is_unspecified() {
        assert_eq!(
            DesiredRuntimeState::default(),
            DesiredRuntimeState::Unspecified
        );
    }

    #[test]
    fn observed_runtime_state_default_is_unknown() {
        assert_eq!(
            ObservedRuntimeState::default(),
            ObservedRuntimeState::Unknown
        );
    }

    #[test]
    fn desired_runtime_state_serde_all_variants() {
        let variants = [
            DesiredRuntimeState::Unspecified,
            DesiredRuntimeState::Enabled,
            DesiredRuntimeState::Disabled,
            DesiredRuntimeState::Uninstalled,
        ];
        for variant in &variants {
            let json = serde_json::to_string(variant).unwrap();
            let back: DesiredRuntimeState = serde_json::from_str(&json).unwrap();
            assert_eq!(*variant, back);
        }
    }

    #[test]
    fn observed_runtime_state_serde_all_variants() {
        let variants = [
            ObservedRuntimeState::Unknown,
            ObservedRuntimeState::Starting,
            ObservedRuntimeState::Running,
            ObservedRuntimeState::Degraded,
            ObservedRuntimeState::Stopped,
            ObservedRuntimeState::Missing,
        ];
        for variant in &variants {
            let json = serde_json::to_string(variant).unwrap();
            let back: ObservedRuntimeState = serde_json::from_str(&json).unwrap();
            assert_eq!(*variant, back);
        }
    }

    // ── connector_drift_status additional combos ────────────────────────

    #[test]
    fn drift_enabled_but_stopped() {
        let state = ConnectorAdminState {
            lifecycle: None,
            desired_state: DesiredRuntimeState::Enabled,
            observed_state: ObservedRuntimeState::Stopped,
            pinned_version: None,
            config_revisions: Vec::new(),
            active_config_revision_id: None,
            last_journal_sequence: 0,
            artifact: None,
            telegram_polling_restart: None,
            native_checkpoint: None,
        };
        let drift = connector_drift_status(&state, Utc::now()).expect("should drift");
        assert_eq!(drift.kind, ConnectorDriftKind::EnabledButNotRunning);
        assert_eq!(drift.recovery_action, RecoveryAction::RestartConnector);
    }

    #[test]
    fn drift_enabled_but_degraded() {
        let state = ConnectorAdminState {
            lifecycle: None,
            desired_state: DesiredRuntimeState::Enabled,
            observed_state: ObservedRuntimeState::Degraded,
            pinned_version: None,
            config_revisions: Vec::new(),
            active_config_revision_id: None,
            last_journal_sequence: 0,
            artifact: None,
            telegram_polling_restart: None,
            native_checkpoint: None,
        };
        let drift = connector_drift_status(&state, Utc::now()).expect("should drift");
        assert_eq!(drift.kind, ConnectorDriftKind::EnabledButDegraded);
        assert_eq!(drift.recovery_action, RecoveryAction::RepairConnector);
    }

    #[test]
    fn drift_enabled_but_missing() {
        let state = ConnectorAdminState {
            lifecycle: None,
            desired_state: DesiredRuntimeState::Enabled,
            observed_state: ObservedRuntimeState::Missing,
            pinned_version: None,
            config_revisions: Vec::new(),
            active_config_revision_id: None,
            last_journal_sequence: 0,
            artifact: None,
            telegram_polling_restart: None,
            native_checkpoint: None,
        };
        let drift = connector_drift_status(&state, Utc::now()).expect("should drift");
        assert_eq!(drift.kind, ConnectorDriftKind::EnabledButMissing);
        assert_eq!(drift.recovery_action, RecoveryAction::ReinstallConnector);
    }

    #[test]
    fn drift_enabled_and_running_no_drift() {
        let state = ConnectorAdminState {
            lifecycle: None,
            desired_state: DesiredRuntimeState::Enabled,
            observed_state: ObservedRuntimeState::Running,
            pinned_version: None,
            config_revisions: Vec::new(),
            active_config_revision_id: None,
            last_journal_sequence: 0,
            artifact: None,
            telegram_polling_restart: None,
            native_checkpoint: None,
        };
        assert!(connector_drift_status(&state, Utc::now()).is_none());
    }

    #[test]
    fn drift_disabled_but_running() {
        let state = ConnectorAdminState {
            lifecycle: None,
            desired_state: DesiredRuntimeState::Disabled,
            observed_state: ObservedRuntimeState::Running,
            pinned_version: None,
            config_revisions: Vec::new(),
            active_config_revision_id: None,
            last_journal_sequence: 0,
            artifact: None,
            telegram_polling_restart: None,
            native_checkpoint: None,
        };
        let drift = connector_drift_status(&state, Utc::now()).expect("should drift");
        assert_eq!(drift.kind, ConnectorDriftKind::DisabledButRunning);
        assert_eq!(drift.recovery_action, RecoveryAction::DisableConnector);
    }

    #[test]
    fn drift_disabled_but_degraded() {
        let state = ConnectorAdminState {
            lifecycle: None,
            desired_state: DesiredRuntimeState::Disabled,
            observed_state: ObservedRuntimeState::Degraded,
            pinned_version: None,
            config_revisions: Vec::new(),
            active_config_revision_id: None,
            last_journal_sequence: 0,
            artifact: None,
            telegram_polling_restart: None,
            native_checkpoint: None,
        };
        let drift = connector_drift_status(&state, Utc::now()).expect("should drift");
        assert_eq!(drift.kind, ConnectorDriftKind::DisabledButRunning);
    }

    #[test]
    fn drift_disabled_and_stopped_no_drift() {
        let state = ConnectorAdminState {
            lifecycle: None,
            desired_state: DesiredRuntimeState::Disabled,
            observed_state: ObservedRuntimeState::Stopped,
            pinned_version: None,
            config_revisions: Vec::new(),
            active_config_revision_id: None,
            last_journal_sequence: 0,
            artifact: None,
            telegram_polling_restart: None,
            native_checkpoint: None,
        };
        assert!(connector_drift_status(&state, Utc::now()).is_none());
    }

    #[test]
    fn drift_uninstalled_but_running() {
        let state = ConnectorAdminState {
            lifecycle: None,
            desired_state: DesiredRuntimeState::Uninstalled,
            observed_state: ObservedRuntimeState::Running,
            pinned_version: None,
            config_revisions: Vec::new(),
            active_config_revision_id: None,
            last_journal_sequence: 0,
            artifact: None,
            telegram_polling_restart: None,
            native_checkpoint: None,
        };
        let drift = connector_drift_status(&state, Utc::now()).expect("should drift");
        assert_eq!(drift.kind, ConnectorDriftKind::UninstalledButPresent);
        assert_eq!(drift.recovery_action, RecoveryAction::DisableConnector);
    }

    #[test]
    fn drift_uninstalled_and_missing_no_drift() {
        let state = ConnectorAdminState {
            lifecycle: None,
            desired_state: DesiredRuntimeState::Uninstalled,
            observed_state: ObservedRuntimeState::Missing,
            pinned_version: None,
            config_revisions: Vec::new(),
            active_config_revision_id: None,
            last_journal_sequence: 0,
            artifact: None,
            telegram_polling_restart: None,
            native_checkpoint: None,
        };
        assert!(connector_drift_status(&state, Utc::now()).is_none());
    }

    #[test]
    fn drift_unspecified_never_drifts() {
        for observed in [
            ObservedRuntimeState::Unknown,
            ObservedRuntimeState::Running,
            ObservedRuntimeState::Stopped,
            ObservedRuntimeState::Missing,
        ] {
            let state = ConnectorAdminState {
                lifecycle: None,
                desired_state: DesiredRuntimeState::Unspecified,
                observed_state: observed,
                pinned_version: None,
                config_revisions: Vec::new(),
                active_config_revision_id: None,
                last_journal_sequence: 0,
                artifact: None,
                telegram_polling_restart: None,
                native_checkpoint: None,
            };
            assert!(
                connector_drift_status(&state, Utc::now()).is_none(),
                "Unspecified desired should never drift with observed={observed:?}"
            );
        }
    }

    // ── ConnectorAdminState methods ─────────────────────────────────────

    #[test]
    fn connector_admin_state_config_revision_by_id() {
        let mut state = ConnectorAdminState::default();
        let revision = ConfigRevisionRecord::new(42, None, config_payload("test"), None, None)
            .expect("revision");
        state.config_revisions.push(revision);
        assert!(state.config_revision(42).is_some());
        assert!(state.config_revision(999).is_none());
    }

    #[test]
    fn connector_admin_state_active_config_revision_none_when_empty() {
        let state = ConnectorAdminState::default();
        assert!(state.active_config_revision().is_none());
    }

    #[test]
    fn connector_admin_state_active_config_revision_none_when_id_does_not_match() {
        let mut state = ConnectorAdminState {
            active_config_revision_id: Some(999),
            ..ConnectorAdminState::default()
        };
        let revision = ConfigRevisionRecord::new(42, None, config_payload("test"), None, None)
            .expect("revision");
        state.config_revisions.push(revision);
        assert!(state.active_config_revision().is_none());
    }

    // ── SanitizedConnectorConfig ────────────────────────────────────────

    #[test]
    fn sanitized_connector_config_from_payload_with_secrets() {
        let payload = serde_json::json!({
            "profile": "work",
            "api_key": "my-secret-key",
        });
        let sanitized = SanitizedConnectorConfig::from_payload(payload).unwrap();
        assert_eq!(
            sanitized.payload["api_key"],
            Value::String(REDACTED_CONFIG_VALUE.to_string())
        );
        assert!(sanitized.contains_inline_secrets);
        assert!(!sanitized.is_replayable());
    }

    #[test]
    fn sanitized_connector_config_from_payload_without_secrets() {
        let payload = serde_json::json!({"profile": "work", "endpoint": "https://api.test"});
        let sanitized = SanitizedConnectorConfig::from_payload(payload).unwrap();
        assert!(!sanitized.contains_inline_secrets);
        assert!(sanitized.is_replayable());
        assert!(sanitized.redacted_fields.is_empty());
    }

    #[test]
    fn sanitized_connector_config_from_config_revision_record() {
        let revision = ConfigRevisionRecord::new(
            1,
            None,
            serde_json::json!({"api_key": "hidden"}),
            None,
            None,
        )
        .expect("revision");
        let sanitized = SanitizedConnectorConfig::from(&revision);
        assert_eq!(sanitized.payload, revision.payload);
        assert_eq!(sanitized.payload_digest, revision.payload_digest);
        assert_eq!(
            sanitized.contains_inline_secrets,
            revision.contains_inline_secrets
        );
    }

    // ── ConfigRevisionRecord::is_replayable ─────────────────────────────

    #[test]
    fn config_revision_record_is_replayable_when_no_secrets() {
        let revision =
            ConfigRevisionRecord::new(1, None, serde_json::json!({"profile": "work"}), None, None)
                .expect("revision");
        assert!(revision.is_replayable());
    }

    #[test]
    fn config_revision_record_not_replayable_with_secrets() {
        let revision = ConfigRevisionRecord::new(
            1,
            None,
            serde_json::json!({"password": "secret"}),
            None,
            None,
        )
        .expect("revision");
        assert!(!revision.is_replayable());
    }

    // ── is_false helper ─────────────────────────────────────────────────

    #[test]
    fn is_false_returns_true_for_false() {
        assert!(is_false(&false));
    }

    #[test]
    fn is_false_returns_false_for_true() {
        assert!(!is_false(&true));
    }

    // ── ConnectorInventoryMutationKind serde ─────────────────────────────

    #[test]
    fn connector_inventory_mutation_kind_serde_roundtrip() {
        for kind in [
            ConnectorInventoryMutationKind::Install,
            ConnectorInventoryMutationKind::Update,
        ] {
            let json = serde_json::to_string(&kind).unwrap();
            let back: ConnectorInventoryMutationKind = serde_json::from_str(&json).unwrap();
            assert_eq!(kind, back);
        }
    }

    // ── SecretReferenceStatus serde and defaults ────────────────────────

    #[test]
    fn secret_reference_status_default_is_unknown() {
        assert_eq!(
            SecretReferenceStatus::default(),
            SecretReferenceStatus::Unknown
        );
    }

    #[test]
    fn secret_reference_status_serde_all_variants() {
        let variants = [
            SecretReferenceStatus::Unknown,
            SecretReferenceStatus::Available,
            SecretReferenceStatus::Rotated,
            SecretReferenceStatus::Missing,
            SecretReferenceStatus::Inaccessible,
        ];
        for variant in &variants {
            let json = serde_json::to_string(variant).unwrap();
            let back: SecretReferenceStatus = serde_json::from_str(&json).unwrap();
            assert_eq!(*variant, back);
        }
    }

    // ── ConnectorConfigSnapshotSource serde ──────────────────────────────

    #[test]
    fn connector_config_snapshot_source_serde_roundtrip() {
        for source in [
            ConnectorConfigSnapshotSource::ActiveRevision,
            ConnectorConfigSnapshotSource::ManagedInventory,
        ] {
            let json = serde_json::to_string(&source).unwrap();
            let back: ConnectorConfigSnapshotSource = serde_json::from_str(&json).unwrap();
            assert_eq!(source, back);
        }
    }

    // ── ConfigDiffKind serde ────────────────────────────────────────────

    #[test]
    fn config_diff_kind_serde_all_variants() {
        for kind in [
            ConfigDiffKind::Added,
            ConfigDiffKind::Removed,
            ConfigDiffKind::Changed,
        ] {
            let json = serde_json::to_string(&kind).unwrap();
            let back: ConfigDiffKind = serde_json::from_str(&json).unwrap();
            assert_eq!(kind, back);
        }
    }

    // ── AdminStateMutation serde ────────────────────────────────────────

    #[test]
    fn admin_state_mutation_serde_lifecycle_record_saved() {
        let mutation = AdminStateMutation::LifecycleRecordSaved {
            version: Version::new(1, 0, 0),
            state: LifecycleState::Production,
        };
        let json = serde_json::to_string(&mutation).unwrap();
        let back: AdminStateMutation = serde_json::from_str(&json).unwrap();
        assert_eq!(mutation, back);
    }

    #[test]
    fn admin_state_mutation_serde_desired_state_set() {
        let mutation = AdminStateMutation::DesiredStateSet {
            desired_state: DesiredRuntimeState::Enabled,
        };
        let json = serde_json::to_string(&mutation).unwrap();
        let back: AdminStateMutation = serde_json::from_str(&json).unwrap();
        assert_eq!(mutation, back);
    }

    #[test]
    fn admin_state_mutation_serde_pin_cleared() {
        let mutation = AdminStateMutation::PinCleared;
        let json = serde_json::to_string(&mutation).unwrap();
        let back: AdminStateMutation = serde_json::from_str(&json).unwrap();
        assert_eq!(mutation, back);
    }

    #[test]
    fn admin_state_mutation_serde_config_revision_appended() {
        let mutation = AdminStateMutation::ConfigRevisionAppended {
            revision_id: 42,
            payload_digest: "abc123".to_owned(),
        };
        let json = serde_json::to_string(&mutation).unwrap();
        let back: AdminStateMutation = serde_json::from_str(&json).unwrap();
        assert_eq!(mutation, back);
    }

    // ── sanitize_config_payload edge cases ──────────────────────────────

    #[test]
    fn sanitize_config_payload_handles_array_with_secrets() {
        let payload = serde_json::json!({
            "entries": [
                {"name": "safe", "password": "hidden1"},
                {"name": "also_safe", "client_secret": "hidden2"}
            ]
        });
        let sanitized = sanitize_config_payload(payload);
        assert!(sanitized.contains_inline_secrets);
        let entries = sanitized.payload["entries"].as_array().expect("array");
        assert_eq!(
            entries[0]["password"],
            Value::String(REDACTED_CONFIG_VALUE.to_string())
        );
        assert_eq!(
            entries[1]["client_secret"],
            Value::String(REDACTED_CONFIG_VALUE.to_string())
        );
        assert_eq!(entries[0]["name"], "safe");
    }

    #[test]
    fn sanitize_config_payload_preserves_non_object_non_array_values() {
        let payload = serde_json::json!("plain string");
        let sanitized = sanitize_config_payload(payload);
        assert_eq!(sanitized.payload, serde_json::json!("plain string"));
        assert!(!sanitized.contains_inline_secrets);
    }

    #[test]
    fn sanitize_config_payload_null_value() {
        let sanitized = sanitize_config_payload(Value::Null);
        assert_eq!(sanitized.payload, Value::Null);
        assert!(!sanitized.contains_inline_secrets);
    }

    // ── install_stuck and canary_stuck boundary conditions ───────────────

    #[test]
    fn install_stuck_false_when_below_threshold() {
        let now = Utc::now();
        let record = LifecycleRecord {
            connector_id: connector_id(),
            version: Version::new(1, 0, 0),
            state: LifecycleState::Installing,
            deployed_at: now,
            state_changed_at: now - Duration::seconds(299), // just below 300s
            transitions: Vec::new(),
            health: HealthMetrics::default(),
            canary_policy: CanaryPolicy::default(),
            previous_version: None,
        };
        assert!(!install_stuck(&record, now));
    }

    #[test]
    fn install_stuck_true_at_exact_threshold() {
        let now = Utc::now();
        let record = LifecycleRecord {
            connector_id: connector_id(),
            version: Version::new(1, 0, 0),
            state: LifecycleState::Installing,
            deployed_at: now,
            state_changed_at: now - Duration::seconds(300), // exactly 300s
            transitions: Vec::new(),
            health: HealthMetrics::default(),
            canary_policy: CanaryPolicy::default(),
            previous_version: None,
        };
        assert!(install_stuck(&record, now));
    }

    #[test]
    fn install_stuck_false_for_canary_state() {
        let now = Utc::now();
        let record = LifecycleRecord {
            connector_id: connector_id(),
            version: Version::new(1, 0, 0),
            state: LifecycleState::Canary,
            deployed_at: now,
            state_changed_at: now - Duration::seconds(600),
            transitions: Vec::new(),
            health: HealthMetrics::default(),
            canary_policy: CanaryPolicy::default(),
            previous_version: None,
        };
        assert!(!install_stuck(&record, now));
    }

    #[test]
    fn install_stuck_true_for_pending_state() {
        let now = Utc::now();
        let record = LifecycleRecord {
            connector_id: connector_id(),
            version: Version::new(1, 0, 0),
            state: LifecycleState::Pending,
            deployed_at: now,
            state_changed_at: now - Duration::seconds(600),
            transitions: Vec::new(),
            health: HealthMetrics::default(),
            canary_policy: CanaryPolicy::default(),
            previous_version: None,
        };
        assert!(install_stuck(&record, now));
    }

    // ── desired_state_from_summary / observed_state_from_summary ────────

    #[test]
    fn desired_state_from_summary_enabled() {
        let summary = connector_summary(connector_id(), true, ConnectorHealth::healthy());
        assert_eq!(
            desired_state_from_summary(&summary),
            DesiredRuntimeState::Enabled
        );
    }

    #[test]
    fn desired_state_from_summary_disabled() {
        let summary = connector_summary(connector_id(), false, ConnectorHealth::healthy());
        assert_eq!(
            desired_state_from_summary(&summary),
            DesiredRuntimeState::Disabled
        );
    }

    #[test]
    fn observed_state_from_summary_disabled_is_stopped() {
        let summary = connector_summary(connector_id(), false, ConnectorHealth::healthy());
        assert_eq!(
            observed_state_from_summary(&summary),
            ObservedRuntimeState::Stopped
        );
    }

    #[test]
    fn observed_state_from_summary_enabled_healthy_is_running() {
        let summary = connector_summary(connector_id(), true, ConnectorHealth::healthy());
        assert_eq!(
            observed_state_from_summary(&summary),
            ObservedRuntimeState::Running
        );
    }

    #[test]
    fn observed_state_from_summary_enabled_degraded() {
        let summary = connector_summary(
            connector_id(),
            true,
            ConnectorHealth::Degraded {
                reason: "flaky".to_string(),
            },
        );
        assert_eq!(
            observed_state_from_summary(&summary),
            ObservedRuntimeState::Degraded
        );
    }

    #[test]
    fn observed_state_from_summary_unavailable_health_is_not_exit_evidence() {
        let summary = connector_summary(
            connector_id(),
            true,
            ConnectorHealth::Unavailable {
                reason: "health transport failed".to_string(),
                since: Utc::now(),
            },
        );
        assert_eq!(
            observed_state_from_summary(&summary),
            ObservedRuntimeState::Degraded
        );
    }

    // ── RecoveryAction and ConnectorDriftKind serde ──────────────────────

    #[test]
    fn recovery_action_serde_all_variants() {
        let variants = [
            RecoveryAction::RestartConnector,
            RecoveryAction::RepairConnector,
            RecoveryAction::ReinstallConnector,
            RecoveryAction::CompleteRollout,
            RecoveryAction::DisableConnector,
            RecoveryAction::Investigate,
        ];
        for variant in &variants {
            let json = serde_json::to_string(variant).unwrap();
            let back: RecoveryAction = serde_json::from_str(&json).unwrap();
            assert_eq!(*variant, back);
        }
    }

    #[test]
    fn connector_drift_kind_serde_all_variants() {
        let variants = [
            ConnectorDriftKind::EnabledButNotRunning,
            ConnectorDriftKind::EnabledButMissing,
            ConnectorDriftKind::EnabledButDegraded,
            ConnectorDriftKind::DisabledButRunning,
            ConnectorDriftKind::UninstalledButPresent,
            ConnectorDriftKind::InstallStuck,
            ConnectorDriftKind::CanaryStuck,
        ];
        for variant in &variants {
            let json = serde_json::to_string(variant).unwrap();
            let back: ConnectorDriftKind = serde_json::from_str(&json).unwrap();
            assert_eq!(*variant, back);
        }
    }

    // ── extend_json_pointer ─────────────────────────────────────────────

    #[test]
    fn extend_json_pointer_escapes_tilde_and_slash() {
        let result = extend_json_pointer("/root", "key~with/both");
        assert_eq!(result, "/root/key~0with~1both");
    }

    #[test]
    fn extend_json_pointer_from_empty_prefix() {
        let result = extend_json_pointer("", "first");
        assert_eq!(result, "/first");
    }

    // ── ManagedConnectorConfig serde ────────────────────────────────────

    #[test]
    fn managed_connector_config_minimal_serde() {
        let json = r#"{"id":"test","binary":"/bin/test"}"#;
        let config: ManagedConnectorConfig = serde_json::from_str(json).unwrap();
        assert_eq!(config.id, "test");
        assert_eq!(config.binary, "/bin/test");
        assert!(config.binary_sha256.is_none());
        assert!(config.name.is_none());
        assert!(config.args.is_empty());
        assert!(config.env.is_empty());
        assert_eq!(config.prewarm, ConnectorPrewarmConfig::default());
    }

    #[test]
    fn managed_connector_config_full_roundtrip() {
        let config = ManagedConnectorConfig {
            cancellation_deadline_ms: None,
            id: "test-connector".to_string(),
            binary: "/usr/bin/test".to_string(),
            binary_sha256: Some("ab".repeat(32)),
            manifest_path: None,
            name: Some("Test".to_string()),
            description: Some("A test connector".to_string()),
            args: vec!["--verbose".to_string()],
            env: BTreeMap::from([("KEY".to_string(), "val".to_string())]),
            config: Some(serde_json::json!({"port": 8080})),
            categories: vec!["test".to_string()],
            version: Some("1.0.0".to_string()),
            allowed_zones: Vec::new(),
            allowed_operations: Vec::new(),
            enforce_operation_network_constraints: false,
            enforce_empty_allow_lists: false,
            runtime_network_enforcement: RuntimeNetworkEnforcement::LegacyUnspecified,
            prewarm: ConnectorPrewarmConfig::default(),
            operation_network_constraints: BTreeMap::new(),
        };
        let json = serde_json::to_string(&config).unwrap();
        let back: ManagedConnectorConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(config, back);
    }

    #[test]
    fn managed_connector_config_serializes_explicit_prewarm_policy() {
        let config = ManagedConnectorConfig {
            cancellation_deadline_ms: None,
            id: "test-connector".to_string(),
            binary: "/usr/bin/test".to_string(),
            binary_sha256: None,
            manifest_path: None,
            name: None,
            description: None,
            args: Vec::new(),
            env: BTreeMap::new(),
            config: None,
            categories: Vec::new(),
            version: None,
            allowed_zones: Vec::new(),
            allowed_operations: Vec::new(),
            enforce_operation_network_constraints: false,
            enforce_empty_allow_lists: false,
            runtime_network_enforcement: RuntimeNetworkEnforcement::LegacyUnspecified,
            prewarm: ConnectorPrewarmConfig::warm_pool(
                1,
                2,
                std::time::Duration::from_secs(30),
                std::time::Duration::from_millis(50),
            ),
            operation_network_constraints: BTreeMap::new(),
        };

        let value = serde_json::to_value(&config).unwrap();
        assert_eq!(value["prewarm"]["strategy"], "warm_pool");
        let back: ManagedConnectorConfig = serde_json::from_value(value).unwrap();
        assert_eq!(back.prewarm, config.prewarm);
    }

    #[test]
    #[allow(clippy::too_many_lines)] // Snapshot intentionally covers the full admin request/response surface.
    fn admin_api_request_response_shape_snapshot() {
        let fixed_at = Utc.with_ymd_and_hms(2026, 4, 20, 1, 14, 0).unwrap();

        let inventory_mutation_request = ConnectorInventoryMutationRequest {
            kind: ConnectorInventoryMutationKind::Update,
            dry_run: true,
            connector: ManagedConnectorConfig {
                cancellation_deadline_ms: None,
                id: "fcp.github".to_string(),
                binary: "[connector-binary]".to_string(),
                binary_sha256: None,
                manifest_path: Some("connectors/github/manifest.toml".to_string()),
                name: Some("GitHub".to_string()),
                description: Some("GitHub connector".to_string()),
                args: vec![
                    "serve".to_string(),
                    "--zone".to_string(),
                    "z:work".to_string(),
                ],
                env: BTreeMap::from([
                    ("FCP_LOG".to_string(), "info".to_string()),
                    ("FCP_PROFILE".to_string(), "work".to_string()),
                ]),
                config: Some(serde_json::json!({
                    "credential_id": "[credential-id]",
                    "webhook_secret": "[redacted]",
                    "workspace_root": "[workspace-root]",
                })),
                categories: vec!["issues".to_string(), "scm".to_string()],
                version: Some("1.2.3".to_string()),
                allowed_zones: Vec::new(),
                allowed_operations: Vec::new(),
                enforce_operation_network_constraints: true,
                enforce_empty_allow_lists: false,
                runtime_network_enforcement: RuntimeNetworkEnforcement::LegacyUnspecified,
                prewarm: ConnectorPrewarmConfig::default(),
                operation_network_constraints: BTreeMap::new(),
            },
        };

        let lifecycle_transition_request = LifecycleTransitionRequest {
            action: LifecycleAction::Reload,
            reason: Some("config rollout".to_string()),
            initiated_by: Some("admin-cli".to_string()),
            dry_run: false,
        };

        let lifecycle_transition_response = LifecycleTransitionResponse {
            connector_id: "fcp.github".to_string(),
            action: LifecycleAction::Reload,
            dry_run: false,
            previous_desired_state: DesiredRuntimeState::Enabled,
            current_desired_state: DesiredRuntimeState::Enabled,
            observed_state: ObservedRuntimeState::Running,
            lifecycle_status: None,
            journal_sequence: 42,
            transitioned_at: fixed_at,
        };

        let host_simulate_request = HostSimulateRequest {
            request_id: "[request-id]".to_string(),
            connector_id: "fcp.github".to_string(),
            operation: "issues.create".to_string(),
            input: Some(serde_json::json!({
                "body": "[redacted]",
                "labels": ["bug", "triage"],
                "repository": "flywheel-ai/flywheel_connectors",
                "title": "Snapshot drift",
            })),
            zone_id: Some("z:work".to_string()),
            principal: Some("agent://cod-p9".to_string()),
            capability_token: None,
            holder_proof: None,
            approval_tokens: Vec::new(),
            lease_seq: None,
            estimate_cost: true,
            check_availability: true,
            deadline_ms: 2_500,
        };

        let host_simulate_response = HostSimulateResponse {
            request_id: "[request-id]".to_string(),
            would_succeed: false,
            phase: SimulatePhase::ConnectorReached,
            preflight_allowed: true,
            failure_reason: Some(
                "upstream dry-run rejected stale repository permissions".to_string(),
            ),
            denial_code: Some("FCP-3007".to_string()),
            missing_capabilities: vec!["github.repo:issues.write".to_string()],
            cost_estimate: Some(SimulateCostEstimate {
                api_credits: Some(1),
                estimated_duration_ms: Some(120),
                estimated_bytes: Some(2_048),
                confidence: Some(SimulateCostConfidence::High),
            }),
            availability: Some(SimulateResourceAvailability {
                available: true,
                rate_limit_remaining: Some(4_998),
                rate_limit_reset_at: Some(1_776_625_600),
                details: Some("shared org quota".to_string()),
            }),
            duration_ms: 37,
            receipt: SimulateReceipt {
                receipt_id: "[receipt-id]".to_string(),
                connector_id: "fcp.github".to_string(),
                operation: "issues.create".to_string(),
                phase: SimulatePhase::ConnectorReached,
                would_succeed: false,
                input_digest: Some("[input-digest]".to_string()),
                duration_ms: 37,
                simulated_at: fixed_at,
            },
        };

        let mut snapshot = serde_json::json!({
            "inventory_mutation_request": inventory_mutation_request,
            "lifecycle_transition_request": lifecycle_transition_request,
            "lifecycle_transition_response": lifecycle_transition_response,
            "host_simulate_request": host_simulate_request,
            "host_simulate_response": host_simulate_response,
        });
        for pointer in [
            "/lifecycle_transition_response/transitioned_at",
            "/host_simulate_response/receipt/simulated_at",
        ] {
            scrub_json_pointer(&mut snapshot, pointer, "[timestamp]");
        }

        insta::assert_json_snapshot!(
            "admin_api_request_response_shape_snapshot",
            canonicalize_json(snapshot)
        );
    }

    // ── HostAdminStateSnapshot default values ───────────────────────────

    #[test]
    fn host_admin_state_snapshot_default_initial_values() {
        let snapshot = HostAdminStateSnapshot::default();
        assert_eq!(snapshot.schema_version, HOST_ADMIN_STATE_SNAPSHOT_VERSION);
        assert!(snapshot.connectors.is_empty());
        assert!(snapshot.journal.is_empty());
        assert_eq!(snapshot.next_config_revision_id, 1);
        assert_eq!(snapshot.next_journal_sequence, 1);
        assert_eq!(snapshot.next_event_sequence, 1);
        assert_eq!(snapshot.next_log_sequence, 1);
        assert_eq!(snapshot.next_token_sequence, 1);
        assert!(snapshot.issuer_verifying_keys.is_empty());
    }

    // ── HostAdminStateStore::new default ────────────────────────────────

    #[test]
    fn host_admin_state_store_default_equals_new() {
        // The Default impl delegates to new(), verify both produce valid stores
        let _default_store = HostAdminStateStore::default();
        let _new_store = HostAdminStateStore::new();
    }
}
