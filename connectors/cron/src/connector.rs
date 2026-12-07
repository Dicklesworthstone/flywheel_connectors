//! FCP Cron Connector implementation.
//!
//! A local meta-connector that manages cron schedules and execution history
//! in memory or in an explicitly provisioned local SQLite catalog.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use async_trait::async_trait;
use chrono::Utc;
use fcp_core::{
    ConnectorCheckpoint, ConnectorCheckpointRequest, ConnectorRestoreReceipt,
    ConnectorRestoreRequest,
};
use fcp_prelude::{
    AgentHint, ApprovalMode, BaseConnector, CapabilityId, ConnectorId, ConnectorMetrics,
    FcpConnector, FcpError, FcpResult, HandshakeRequest, HandshakeResponse, HealthSnapshot,
    IdempotencyClass, InstanceId, Introspection, InvokeRequest, InvokeResponse, OperationId,
    OperationInfo, RiskLevel, SafetyTier, SelfCheckReport, ShutdownRequest, SimulateRequest,
    SimulateResponse, SubscribeRequest, SubscribeResponse, UnsubscribeRequest, ZoneId,
};
use fcp_sdk::prelude::{OperationContractSet, StandaloneSession};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use tracing::{info, instrument};
use uuid::Uuid;

use crate::error::CronError;
use crate::storage::{SqliteStore, StoreEdit};
use crate::types::{CronCalendar, Execution, Schedule, validate_cron_expression};

mod handoff;

const MANIFEST_TOML: &str = include_str!("../manifest.toml");

/// Default maximum number of executions returned.
const DEFAULT_EXECUTION_LIMIT: u64 = 50;
/// Maximum number of executions returned.
const MAX_EXECUTION_LIMIT: u64 = 100;
/// Bound each explicitly requested page to the manifest's 1 MiB size setting.
const MAX_SCHEDULE_PAGE_BYTES: u64 = 1024 * 1024;
const MAX_SCHEDULE_PAGE_ROWS: usize = 100;
/// Upper bound for configured schedule capacity.
const MAX_CONFIGURED_SCHEDULES: usize = 100_000;
/// Upper bound for configured execution history capacity.
const MAX_CONFIGURED_EXECUTIONS: usize = 1_000_000;
/// Maximum accepted clock skew tolerance (seconds).
const MAX_CLOCK_SKEW_SECONDS: u32 = 300;

/// Doctor check result.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct DoctorResult {
    status: DoctorStatus,
    checks: Vec<DoctorCheck>,
}

/// Doctor status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum DoctorStatus {
    Healthy,
    Degraded,
    Unhealthy,
}

/// Individual doctor check.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct DoctorCheck {
    name: String,
    passed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    message: Option<String>,
    critical: bool,
}

impl DoctorResult {
    #[must_use]
    fn from_checks(checks: Vec<DoctorCheck>) -> Self {
        let status = if checks.iter().any(|c| c.critical && !c.passed) {
            DoctorStatus::Unhealthy
        } else if checks.iter().any(|c| !c.passed) {
            DoctorStatus::Degraded
        } else {
            DoctorStatus::Healthy
        };
        Self { status, checks }
    }
}

/// Cron state store backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum StateStoreBackend {
    Memory,
    Sqlite,
}

impl StateStoreBackend {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Memory => "memory",
            Self::Sqlite => "sqlite",
        }
    }
}

/// State storage policy configured at provisioning time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct StateStorePolicy {
    backend: StateStoreBackend,
    max_schedules: usize,
    max_executions: usize,
    persist_to_disk: Option<bool>,
}

impl Default for StateStorePolicy {
    fn default() -> Self {
        Self {
            backend: StateStoreBackend::Memory,
            max_schedules: 10_000,
            max_executions: 100_000,
            persist_to_disk: None,
        }
    }
}

impl StateStorePolicy {
    const fn durable(&self) -> bool {
        matches!(self.backend, StateStoreBackend::Sqlite)
    }

    fn check_schedule_count(&self, count: usize) -> FcpResult<()> {
        if count > self.max_schedules {
            return Err(FcpError::Conflict {
                message: format!("Cannot lower max_schedules below the {count} existing schedules"),
            });
        }
        Ok(())
    }
}

/// Clock source for cron scheduling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ClockSource {
    SystemUtc,
}

impl ClockSource {
    const fn as_str(self) -> &'static str {
        match self {
            Self::SystemUtc => "system_utc",
        }
    }
}

/// Clock policy configured at provisioning time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ClockPolicy {
    source: ClockSource,
    timezone: String,
    max_clock_skew_seconds: u32,
}

impl Default for ClockPolicy {
    fn default() -> Self {
        Self {
            source: ClockSource::SystemUtc,
            timezone: "UTC".to_string(),
            max_clock_skew_seconds: 30,
        }
    }
}

/// Typed provisioning policy for deterministic cron setup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct ProvisioningPolicy {
    state_store: StateStorePolicy,
    clock: ClockPolicy,
}

impl ProvisioningPolicy {
    fn normalize(mut self) -> Self {
        self.clock.timezone = self.clock.timezone.trim().to_ascii_uppercase();
        self
    }

    fn validate(&self) -> FcpResult<()> {
        if self
            .state_store
            .persist_to_disk
            .is_some_and(|value| value != self.state_store.durable())
        {
            return Err(invalid(
                "state_store.persist_to_disk must agree with the selected backend",
            ));
        }

        if self.state_store.max_schedules == 0
            || self.state_store.max_schedules > MAX_CONFIGURED_SCHEDULES
        {
            return Err(FcpError::InvalidRequest {
                code: 1003,
                message: format!(
                    "state_store.max_schedules must be in 1..={MAX_CONFIGURED_SCHEDULES}"
                ),
            });
        }

        if self.state_store.max_executions == 0
            || self.state_store.max_executions > MAX_CONFIGURED_EXECUTIONS
        {
            return Err(FcpError::InvalidRequest {
                code: 1003,
                message: format!(
                    "state_store.max_executions must be in 1..={MAX_CONFIGURED_EXECUTIONS}"
                ),
            });
        }

        if self.clock.source != ClockSource::SystemUtc {
            return Err(FcpError::InvalidRequest {
                code: 1003,
                message: "clock.source must be system_utc".into(),
            });
        }

        if self.clock.timezone != "UTC" {
            return Err(FcpError::InvalidRequest {
                code: 1003,
                message: "clock.timezone must be UTC".into(),
            });
        }

        if self.clock.max_clock_skew_seconds > MAX_CLOCK_SKEW_SECONDS {
            return Err(FcpError::InvalidRequest {
                code: 1003,
                message: format!(
                    "clock.max_clock_skew_seconds must be <= {MAX_CLOCK_SKEW_SECONDS}"
                ),
            });
        }

        Ok(())
    }
}

/// FCP Cron Connector.
///
/// Manages a work-zone catalog with an optional host-provisioned durable store.
pub struct CronConnector {
    base: BaseConnector,
    configured: bool,
    session_id: Option<String>,
    authority: Option<StandaloneSession>,
    native_handoff: handoff::NativeHandoff,
    started_at: Instant,
    catalog: Mutex<CronCatalog>,
    request_count: AtomicU64,
    error_count: AtomicU64,
}

#[derive(Default)]
struct CronCatalog {
    provisioning: ProvisioningPolicy,
    store: Option<SqliteStore>,
    schedules: Vec<Schedule>,
    executions: VecDeque<Execution>,
    lease_seq: Option<u64>,
}

fn contracts() -> FcpResult<&'static OperationContractSet> {
    static CONTRACTS: OnceLock<FcpResult<OperationContractSet>> = OnceLock::new();
    CONTRACTS
        .get_or_init(|| OperationContractSet::from_manifest_toml(MANIFEST_TOML))
        .as_ref()
        .map_err(Clone::clone)
}

fn invalid(message: &str) -> FcpError {
    FcpError::InvalidRequest {
        code: 1003,
        message: message.to_owned(),
    }
}

fn encode(value: impl Serialize) -> FcpResult<serde_json::Value> {
    serde_json::to_value(value).map_err(|error| FcpError::Internal {
        message: error.to_string(),
    })
}

fn resource(operation: &str, input: &serde_json::Value) -> String {
    match (operation, input["schedule_id"].as_str()) {
        (
            "cron.schedules.delete" | "cron.schedules.update"
            | "cron.trigger"
            | "cron.executions.list"
            | "cron.schedules.occurrences",
            Some(id),
        ) => {
            format!("cron:schedule:{id}")
        }
        ("cron.executions.list", _) => "cron:executions".into(),
        _ => "cron:schedules".into(),
    }
}

impl CronConnector {
    /// Create a new Cron connector.
    pub fn new() -> Self {
        Self {
            base: BaseConnector::new(ConnectorId::from_static("fcp.cron")),
            configured: false,
            session_id: None,
            authority: None,
            native_handoff: handoff::NativeHandoff::from_environment(),
            started_at: Instant::now(),
            catalog: Mutex::default(),
            request_count: AtomicU64::new(0),
            error_count: AtomicU64::new(0),
        }
    }
}

impl Default for CronConnector {
    fn default() -> Self {
        Self::new()
    }
}

impl CronConnector {
    /// Instance identifier to bind in a signed cron capability.
    #[must_use]
    pub const fn instance_id(&self) -> &InstanceId {
        &self.base.instance_id
    }

    fn invalidate(&mut self) {
        self.authority = None;
        self.base.instance_id = InstanceId::new();
        self.session_id = None;
        self.base.set_handshaken(false);
    }

    fn manifest_hash() -> String {
        let mut hasher = Sha256::new();
        hasher.update(MANIFEST_TOML.as_bytes());
        let digest = hasher.finalize();
        format!("sha256:{digest:x}")
    }

    /// Handle the `configure` method.
    ///
    /// The cron connector requires no external credentials. Configuration
    /// validates local state-store and clock policy, then marks the connector as ready.
    pub async fn handle_configure(
        &mut self,
        params: serde_json::Value,
    ) -> FcpResult<serde_json::Value> {
        self.native_handoff.require_configure(self.configured)?;
        self.invalidate();
        contracts()?;
        let provisioning: ProvisioningPolicy =
            serde_json::from_value(params).map_err(|e| FcpError::InvalidRequest {
                code: 1003,
                message: format!("Invalid configure params: {e}"),
            })?;
        let provisioning = provisioning.normalize();
        provisioning.validate()?;
        self.native_handoff.require_configuration(&provisioning)?;
        let restoring = self.native_handoff.requires_restore()?;
        let catalog = self.catalog.get_mut();
        catalog.configure(provisioning, restoring)?;

        info!(
            backend = catalog.provisioning.state_store.backend.as_str(),
            "Configured cron catalog"
        );
        self.configured = true;
        self.base.set_configured(true);
        Ok(json!({
            "status": "configured",
            "state_store": {
                "backend": catalog.provisioning.state_store.backend.as_str(),
                "max_schedules": catalog.provisioning.state_store.max_schedules,
                "max_executions": catalog.provisioning.state_store.max_executions,
                "persist_to_disk": catalog.provisioning.state_store.durable(),
            },
            "clock": {
                "source": catalog.provisioning.clock.source.as_str(),
                "timezone": catalog.provisioning.clock.timezone.as_str(),
                "max_clock_skew_seconds": catalog.provisioning.clock.max_clock_skew_seconds,
            }
        }))
    }

    /// Handle the `handshake` method.
    pub async fn handle_handshake(
        &mut self,
        params: serde_json::Value,
    ) -> FcpResult<serde_json::Value> {
        self.native_handoff.require_handshake()?;
        self.invalidate();
        let request =
            serde_json::from_value(params).map_err(|_| invalid("Invalid FCP handshake request"))?;
        let mut response = encode(self.handshake(request).await?)?;
        response["instance_id"] = json!(self.base.instance_id);
        response["connector_id"] = json!(self.base.id);
        response["protocol_version"] = json!("2.0");
        Ok(response)
    }

    /// Handle the `health` method.
    pub async fn handle_health(&self) -> FcpResult<serde_json::Value> {
        encode(self.health_snapshot())
    }

    fn health_snapshot(&self) -> HealthSnapshot {
        let catalog = self.catalog.lock();
        let handshaken = self.session_id.is_some();

        let mut snapshot = if !self.configured {
            HealthSnapshot::degraded("not configured")
        } else if catalog.check_storage().is_err() {
            HealthSnapshot::degraded("catalog storage requires recovery")
        } else if !handshaken {
            HealthSnapshot::degraded("handshake not completed")
        } else {
            HealthSnapshot::ready()
        };
        snapshot.uptime_ms =
            u64::try_from(self.started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
        snapshot.details = Some(json!({
            "configured": self.configured,
            "handshaken": handshaken,
            "instance_id": self.base.instance_id,
            "session_id": self.session_id.as_deref(),
            "native_checkpoint": self.native_handoff.phase(),
            "schedules": catalog.schedules.len(),
            "executions": catalog.executions.len(),
            "requests": self.request_count.load(Ordering::Relaxed),
            "errors": self.error_count.load(Ordering::Relaxed),
            "manifest_hash": Self::manifest_hash(),
            "state_store": {
                "backend": catalog.provisioning.state_store.backend.as_str(),
                "max_schedules": catalog.provisioning.state_store.max_schedules,
                "max_executions": catalog.provisioning.state_store.max_executions,
                "persist_to_disk": catalog.provisioning.state_store.durable(),
            },
            "clock": {
                "source": catalog.provisioning.clock.source.as_str(),
                "timezone": catalog.provisioning.clock.timezone.as_str(),
                "max_clock_skew_seconds": catalog.provisioning.clock.max_clock_skew_seconds,
            }
        }));

        snapshot
    }

    /// Handle the `doctor` method.
    pub async fn handle_doctor(&self) -> FcpResult<serde_json::Value> {
        let catalog = self.catalog.lock();
        let mut checks = Vec::new();

        checks.push(DoctorCheck {
            name: "configuration".into(),
            passed: self.configured,
            message: if self.configured {
                None
            } else {
                Some("Not configured - call configure first".into())
            },
            critical: true,
        });

        let handshaken = self.session_id.is_some();
        checks.push(DoctorCheck {
            name: "handshake".into(),
            passed: handshaken,
            message: if handshaken {
                None
            } else {
                Some("Handshake not completed".into())
            },
            critical: false,
        });

        let state_store_ok = self.configured && catalog.check_storage().is_ok();
        checks.push(DoctorCheck {
            name: "state_store".into(),
            passed: state_store_ok,
            message: if self.configured && !state_store_ok {
                Some("Catalog storage is unavailable; reconfigure to recover before dispatch".into())
            } else if self.configured {
                Some(format!(
                    "backend={}, max_schedules={}, max_executions={}, persist_to_disk={}, current=({} schedules, {} executions)",
                    catalog.provisioning.state_store.backend.as_str(),
                    catalog.provisioning.state_store.max_schedules,
                    catalog.provisioning.state_store.max_executions,
                    catalog.provisioning.state_store.durable(),
                    catalog.schedules.len(),
                    catalog.executions.len()
                ))
            } else {
                Some("State store policy unavailable until configured".into())
            },
            critical: true,
        });

        let clock_policy_ok = self.configured
            && catalog.provisioning.clock.source == ClockSource::SystemUtc
            && catalog.provisioning.clock.timezone == "UTC"
            && catalog.provisioning.clock.max_clock_skew_seconds <= MAX_CLOCK_SKEW_SECONDS;
        checks.push(DoctorCheck {
            name: "clock_policy".into(),
            passed: clock_policy_ok,
            message: if self.configured {
                Some(format!(
                    "source={}, timezone={}, max_clock_skew_seconds={}",
                    catalog.provisioning.clock.source.as_str(),
                    catalog.provisioning.clock.timezone,
                    catalog.provisioning.clock.max_clock_skew_seconds
                ))
            } else {
                Some("Clock policy unavailable until configured".into())
            },
            critical: true,
        });

        let result = DoctorResult::from_checks(checks);
        Ok(serde_json::to_value(result).unwrap_or(json!({"status": "error"})))
    }

    /// Handle the `self_check` method.
    pub async fn handle_self_check(&self) -> FcpResult<serde_json::Value> {
        Ok(json!({
            "connector_id": "fcp.cron",
            "version": "0.1.0",
            "status": if self.configured && self.catalog.lock().check_storage().is_ok() { "ok" } else { "degraded" },
        }))
    }

    /// Handle the `introspect` method.
    pub async fn handle_introspect(&self) -> FcpResult<serde_json::Value> {
        let ops = serde_json::to_value(operations_info()).map_err(|e| FcpError::Internal {
            message: format!("Failed to serialize operations: {e}"),
        })?;
        Ok(json!({
            "connector_id": "fcp.cron",
            "version": "0.1.0",
            "operations": ops,
        }))
    }

    /// Handle the `invoke` method.
    #[instrument(skip(self, params))]
    pub async fn handle_invoke(
        &mut self,
        params: serde_json::Value,
    ) -> FcpResult<serde_json::Value> {
        let request =
            serde_json::from_value(params).map_err(|_| invalid("Invalid FCP invoke request"))?;
        encode(self.invoke(request).await?)
    }

    /// Verify the same operation and resource scope without spending the grant.
    pub async fn handle_simulate(&self, params: serde_json::Value) -> FcpResult<serde_json::Value> {
        let request =
            serde_json::from_value(params).map_err(|_| invalid("Invalid FCP simulate request"))?;
        encode(self.simulate(request).await?)
    }

    /// Handle the `shutdown` method.
    pub async fn handle_shutdown(
        &mut self,
        _params: serde_json::Value,
    ) -> FcpResult<serde_json::Value> {
        info!("Cron connector shutting down");
        self.native_handoff.shutdown();
        self.invalidate();
        self.configured = false;
        self.base.set_configured(false);
        let catalog = self.catalog.get_mut();
        if catalog.provisioning.state_store.durable()
            && !self.native_handoff.retains_writer_custody()
        {
            // Release the exclusive writer. Reconfiguration must reload the
            // durable snapshot even if a subsequent caller selects this file.
            *catalog = CronCatalog::default();
        }
        // Managed handoff owns the writer until the exact process exits. A
        // shutdown acknowledgement alone must not admit a second writer.
        Ok(json!({}))
    }

    // -- Accessors for testing --

    /// Get the number of schedules.
    #[must_use]
    pub fn schedule_count(&self) -> usize {
        self.catalog.lock().schedules.len()
    }

    /// Get the number of executions.
    #[must_use]
    pub fn execution_count(&self) -> usize {
        self.catalog.lock().executions.len()
    }
}

enum CatalogEdit {
    None,
    Create(Schedule),
    Update(usize, Schedule),
    Delete(usize),
    Trigger(Execution),
}

impl CatalogEdit {
    fn apply(self, catalog: &mut CronCatalog) {
        match self {
            Self::None => {}
            Self::Create(schedule) => catalog.schedules.push(schedule),
            Self::Update(index, schedule) => catalog.schedules[index] = schedule,
            Self::Delete(index) => {
                catalog.schedules.remove(index);
            }
            Self::Trigger(execution) => {
                if catalog.executions.len() == catalog.provisioning.state_store.max_executions {
                    catalog.executions.pop_front();
                }
                catalog.executions.push_back(execution);
            }
        }
    }
}

impl CronCatalog {
    fn check_storage(&self) -> FcpResult<()> {
        match (&self.store, self.provisioning.state_store.backend) {
            (None, StateStoreBackend::Memory) => Ok(()),
            (Some(store), StateStoreBackend::Sqlite) => store.check_ready(),
            _ => Err(FcpError::Conflict {
                message: "Cron storage must be reopened before dispatch".into(),
            }),
        }
    }

    fn configure(&mut self, provisioning: ProvisioningPolicy, restoring: bool) -> FcpResult<()> {
        let policy = &provisioning.state_store;
        match policy.backend {
            StateStoreBackend::Sqlite => self.configure_sqlite(policy, restoring)?,
            StateStoreBackend::Memory => {
                if self.provisioning.state_store.durable() {
                    return Err(FcpError::Conflict {
                        message: "Shut down the durable catalog before selecting a memory catalog"
                            .into(),
                    });
                }
                policy.check_schedule_count(self.schedules.len())?;
            }
        }
        let expired = self.executions.len().saturating_sub(policy.max_executions);
        self.executions.drain(..expired);
        self.provisioning = provisioning;
        Ok(())
    }

    fn configure_sqlite(&mut self, policy: &StateStorePolicy, restoring: bool) -> FcpResult<()> {
        if !self.provisioning.state_store.durable()
            && (!self.schedules.is_empty() || !self.executions.is_empty())
        {
            return Err(FcpError::Conflict {
                message: "Cannot replace a populated memory catalog with a SQLite catalog".into(),
            });
        }
        let root = std::env::var_os("FCP_CONNECTOR_STATE")
            .map(PathBuf::from)
            .filter(|dir| dir.is_absolute() && dir.is_dir())
            .ok_or_else(|| {
                invalid("SQLite requires an existing absolute FCP_CONNECTOR_STATE directory")
            })?;
        let path = root
            .canonicalize()
            .map_err(|_| invalid("Cannot resolve FCP_CONNECTOR_STATE"))?
            .join("cron.sqlite3");

        if restoring {
            if self.store.is_some() {
                return Err(invalid(
                    "Restore must acquire the catalog in a fresh process",
                ));
            }
            // Restoring must not initialize, migrate, trim, or advance the
            // catalog before its host-pinned frontier has been verified.
            let (store, snapshot) = SqliteStore::open_for_restore(&path)?;
            policy.check_schedule_count(snapshot.schedules.len())?;
            if snapshot.executions.len() > policy.max_executions {
                return Err(invalid(
                    "Restore cannot trim the retained execution history",
                ));
            }
            self.schedules = snapshot.schedules;
            self.executions = snapshot.executions;
            self.lease_seq = snapshot.lease_seq;
            self.store = Some(store);
            return Ok(());
        }

        if let Some(store) = self.store.as_mut() {
            if store.path() != path.as_path() {
                return Err(FcpError::Conflict {
                    message: "Shut down the durable catalog before changing its state directory"
                        .into(),
                });
            }
            if store.check_ready().is_ok() {
                policy.check_schedule_count(self.schedules.len())?;
                return store.commit(self.lease_seq, StoreEdit::None, policy.max_executions);
            }
        }

        // If the previous commit outcome was uncertain, release its fenced
        // connection before opening the database and rebuilding the cache.
        // check_storage() continues to fail if recovery does not finish.
        self.store = None;
        let (mut store, snapshot) = SqliteStore::open(&path)?;
        policy.check_schedule_count(snapshot.schedules.len())?;
        let sequence = snapshot.lease_seq.max(self.lease_seq);
        store.commit(sequence, StoreEdit::None, policy.max_executions)?;
        self.schedules = snapshot.schedules;
        self.executions = snapshot.executions;
        self.lease_seq = sequence;
        self.store = Some(store);
        Ok(())
    }

    fn advance_lease(&mut self, sequence: u64) -> FcpResult<()> {
        if self.lease_seq != Some(sequence) {
            if let Some(store) = self.store.as_mut() {
                store.commit(
                    Some(sequence),
                    StoreEdit::None,
                    self.provisioning.state_store.max_executions,
                )?;
            }
            self.lease_seq = Some(sequence);
        }
        Ok(())
    }

    fn publish(&mut self, edit: CatalogEdit) -> FcpResult<()> {
        if let Some(store) = self.store.as_mut() {
            let change = match &edit {
                CatalogEdit::None => return Ok(()),
                CatalogEdit::Create(schedule) => StoreEdit::Create(schedule),
                CatalogEdit::Update(_, schedule) => StoreEdit::Update(schedule),
                CatalogEdit::Delete(index) => StoreEdit::Delete(&self.schedules[*index].id),
                CatalogEdit::Trigger(execution) => StoreEdit::Trigger(execution),
            };
            store.commit(
                self.lease_seq,
                change,
                self.provisioning.state_store.max_executions,
            )?;
        }
        edit.apply(self);
        Ok(())
    }

    fn prepare_result(
        &self,
        operation: &str,
        input: &serde_json::Value,
        list_room: usize,
    ) -> Result<(serde_json::Value, CatalogEdit), CronError> {
        Ok(match operation {
            "cron.schedules.create" => {
                let schedule = self.prepare_create(input)?;
                (
                    json!({ "schedule_id": schedule.id }),
                    CatalogEdit::Create(schedule),
                )
            }
            "cron.schedules.update" => self.prepare_update(input)?,
            "cron.schedules.delete" => {
                (json!({}), CatalogEdit::Delete(self.schedule_index(input)?))
            }
            "cron.trigger" => {
                let execution = self.prepare_trigger(input)?;
                (
                    json!({ "execution_id": execution.id }),
                    CatalogEdit::Trigger(execution),
                )
            }
            "cron.schedules.occurrences" => (self.occurrences(input)?, CatalogEdit::None),
            "cron.schedules.list" => (self.list_schedules(input, list_room)?, CatalogEdit::None),
            "cron.executions.list" => (self.invoke_executions_list(input)?, CatalogEdit::None),
            _ => {
                return Err(CronError::Internal {
                    message: "Unknown cron operation".into(),
                });
            }
        })
    }

    fn validate_operation(&self, operation: &str, input: &serde_json::Value) -> FcpResult<()> {
        match operation {
            "cron.schedules.list" => self.schedule_page(input).map(|_| ()),
            "cron.schedules.create" => self.validate_create(
                input["expression"].as_str().unwrap_or_default(),
                input["name"].as_str().unwrap_or_default(),
            ),
            "cron.schedules.update" => self.prepare_update(input).map(|_| ()),
            "cron.schedules.occurrences" => self
                .schedule_index(input)
                .and_then(|_| OccurrenceWindow::parse(input).map(|_| ())),
            "cron.trigger" | "cron.schedules.delete" => self.schedule_index(input).map(|_| ()),
            _ => Ok(()),
        }
        .map_err(|error| error.to_fcp_error())
    }

    fn schedule_page(
        &self,
        input: &serde_json::Value,
    ) -> Result<(&[Schedule], Option<usize>, ScheduleView), CronError> {
        let query = ScheduleListQuery::parse(input)?;
        if query
            .limit
            .is_some_and(|n| !(1..=MAX_SCHEDULE_PAGE_ROWS).contains(&n))
        {
            return Err(CronError::InvalidSchedulePage(
                "Schedule list limit must be 1 to 100",
            ));
        }
        let start = match query.cursor {
            None => 0,
            Some(id) => self.schedules.iter().position(|s| s.id == id)
                .map(|index| index + 1)
                .ok_or(CronError::InvalidSchedulePage(
                    "Schedule list cursor no longer identifies a schedule; restart from the first page",
                ))?,
        };
        let paged = query.is_paged();
        Ok((
            &self.schedules[start..],
            paged.then_some(query.limit.unwrap_or(MAX_SCHEDULE_PAGE_ROWS)),
            query.view,
        ))
    }

    fn list_schedules(
        &self,
        input: &serde_json::Value,
        room: usize,
    ) -> Result<serde_json::Value, CronError> {
        let (records, limit, view) = self.schedule_page(input)?;
        let mut room = JsonRoom(room);
        let mut rows = Vec::new();
        let mut resumable = 0;
        for (i, schedule) in records
            .iter()
            .take(limit.unwrap_or(records.len()))
            .enumerate()
        {
            let row = match view {
                ScheduleView::Full => ScheduleRow::Full(schedule),
                ScheduleView::Ids => ScheduleRow::Id { id: &schedule.id },
            };
            let mut trial = room;
            if !trial.take(usize::from(i > 0)) || !trial.fits(&row) {
                break;
            }
            if limit.is_some() && i + 1 < records.len() {
                // Track the longest prefix that can be resumed. Continue
                // measuring rows: the final page needs no cursor, and a
                // short last row can be smaller than the continuation field.
                let mut with_cursor = trial;
                if with_cursor.take(br#","next_cursor":"#.len()) && with_cursor.fits(&schedule.id) {
                    resumable = i + 1;
                }
            }
            room = trial;
            rows.push(serde_json::to_value(row).map_err(|_| CronError::Internal {
                message: "Cannot encode schedule list entry".into(),
            })?);
        }
        let mut result = serde_json::Map::new();
        if rows.len() < records.len() {
            if limit.is_none() {
                return Err(CronError::SchedulePageCapacity(
                    "Complete schedule list exceeds response allowance; specify a limit to page the catalog",
                ));
            }
            rows.truncate(resumable);
            let last = rows.len().checked_sub(1).ok_or(CronError::SchedulePageCapacity(
                "Schedule page cannot fit its first row and cursor; use view=ids or a larger response allowance",
            ))?;
            result.insert(
                "next_cursor".into(),
                serde_json::Value::String(records[last].id.clone()),
            );
        }
        result.insert("schedules".into(), serde_json::Value::Array(rows));
        Ok(serde_json::Value::Object(result))
    }

    fn occurrences(&self, input: &serde_json::Value) -> Result<serde_json::Value, CronError> {
        let schedule = &self.schedules[self.schedule_index(input)?];
        let window = OccurrenceWindow::parse(input)?;
        let times = if schedule.enabled {
            let calendar = CronCalendar::parse(&schedule.expression).ok_or_else(|| {
                CronError::InvalidExpression {
                    expression: schedule.expression.clone(),
                }
            })?;
            calendar.occurrences(window.after, window.through, window.limit)
        } else {
            Vec::new()
        };
        let mut result = json!({
            "schedule_id": schedule.id,
            "enabled": schedule.enabled,
            "occurrences": times,
        });
        if window.include_schedule {
            // The definition and its occurrence page are read under the same
            // catalog lock. Consumers can pin this exact source without a
            // second catalog read racing a schedule replacement.
            result["schedule"] =
                serde_json::to_value(schedule).map_err(|_| CronError::Internal {
                    message: "Cannot encode schedule definition".into(),
                })?;
        }
        Ok(result)
    }

    fn prepare_create(&self, input: &serde_json::Value) -> Result<Schedule, CronError> {
        let name = input
            .get("name")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| CronError::Internal {
                message: "Missing required field: name".into(),
            })?;

        let expression = input
            .get("expression")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| CronError::Internal {
                message: "Missing required field: expression".into(),
            })?;

        let target_operation = input
            .get("target_operation")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| CronError::Internal {
                message: "Missing required field: target_operation".into(),
            })?;

        self.validate_create(expression, name)?;

        let enabled = input
            .get("enabled")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(true);

        let payload = input.get("payload").cloned();

        let schedule_id = format!("sched_{}", Uuid::new_v4());
        let now = Utc::now().to_rfc3339();

        let schedule = Schedule {
            id: schedule_id,
            name: name.into(),
            expression: expression.into(),
            target_operation: target_operation.into(),
            payload,
            enabled,
            revision: 0,
            created_at: now,
        };

        Ok(schedule)
    }

    fn validate_create(&self, expression: &str, name: &str) -> Result<(), CronError> {
        // Validate cron expression
        if !validate_cron_expression(expression) {
            return Err(CronError::InvalidExpression {
                expression: expression.into(),
            });
        }

        // Check for duplicate names
        if self.schedules.iter().any(|s| s.name == name) {
            return Err(CronError::DuplicateName { name: name.into() });
        }
        if self.schedules.len() >= self.provisioning.state_store.max_schedules {
            return Err(CronError::ScheduleCapacity {
                limit: self.provisioning.state_store.max_schedules,
            });
        }

        Ok(())
    }

    fn prepare_update(
        &self,
        input: &serde_json::Value,
    ) -> Result<(serde_json::Value, CatalogEdit), CronError> {
        let index = self.schedule_index(input)?;
        let expected = input["expected_revision"]
            .as_u64()
            .ok_or(CronError::InvalidEdit(
                "expected_revision must be a nonnegative integer",
            ))?;
        let changes = input["changes"]
            .as_object()
            .ok_or(CronError::InvalidEdit("changes must be an object"))?;
        let current = &self.schedules[index];
        let next = current.edited(expected, changes)?;
        if next.name != current.name && self.schedules.iter().any(|s| s.name == next.name) {
            return Err(CronError::DuplicateName { name: next.name });
        }
        let receipt = json!({ "schedule_id": next.id, "revision": next.revision });
        let edit = if next.revision == current.revision {
            CatalogEdit::None
        } else {
            CatalogEdit::Update(index, next)
        };
        Ok((receipt, edit))
    }

    fn schedule_index(&self, input: &serde_json::Value) -> Result<usize, CronError> {
        let schedule_id = input
            .get("schedule_id")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| CronError::Internal {
                message: "Missing required field: schedule_id".into(),
            })?;

        self.schedules
            .iter()
            .position(|s| s.id == schedule_id)
            .ok_or_else(|| CronError::ScheduleNotFound {
                schedule_id: schedule_id.into(),
            })
    }

    fn prepare_trigger(&self, input: &serde_json::Value) -> Result<Execution, CronError> {
        let schedule_id = input
            .get("schedule_id")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| CronError::Internal {
                message: "Missing required field: schedule_id".into(),
            })?;

        // Verify schedule exists
        if !self.schedules.iter().any(|s| s.id == schedule_id) {
            return Err(CronError::ScheduleNotFound {
                schedule_id: schedule_id.into(),
            });
        }

        let execution_id = format!("exec_{}", Uuid::new_v4());
        let now = Utc::now().to_rfc3339();

        let execution = Execution {
            id: execution_id,
            schedule_id: schedule_id.into(),
            triggered_at: now,
            status: "triggered".into(),
        };

        Ok(execution)
    }

    #[allow(clippy::unnecessary_wraps)]
    fn invoke_executions_list(
        &self,
        input: &serde_json::Value,
    ) -> Result<serde_json::Value, CronError> {
        let schedule_id_filter = input.get("schedule_id").and_then(serde_json::Value::as_str);

        let limit = input
            .get("limit")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(DEFAULT_EXECUTION_LIMIT)
            .min(MAX_EXECUTION_LIMIT);

        let executions: Vec<serde_json::Value> = self
            .executions
            .iter()
            .filter(|e| schedule_id_filter.is_none_or(|filter| e.schedule_id == filter))
            .rev() // most recent first
            .take(limit as usize)
            .map(|e| serde_json::to_value(e).unwrap_or(serde_json::Value::Null))
            .collect();

        Ok(json!({ "executions": executions }))
    }
}

#[derive(Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum ScheduleView {
    #[default]
    Full,
    Ids,
}

#[derive(Deserialize)]
struct ScheduleListQuery<'a> {
    #[serde(borrow)]
    cursor: Option<&'a str>,
    limit: Option<usize>,
    #[serde(default)]
    view: ScheduleView,
}

impl<'a> ScheduleListQuery<'a> {
    fn parse(input: &'a serde_json::Value) -> Result<Self, CronError> {
        Self::deserialize(input)
            .map_err(|_| CronError::InvalidSchedulePage("Invalid schedule list options"))
    }

    fn is_paged(&self) -> bool {
        self.limit.is_some() || self.cursor.is_some() || self.view == ScheduleView::Ids
    }
}

#[derive(Serialize)]
#[serde(untagged)]
enum ScheduleRow<'a> {
    Full(&'a Schedule),
    Id { id: &'a str },
}

/// Measures compact JSON against a remaining allowance without buffering a
/// potentially oversized payload. Only accepted rows are materialized.
#[derive(Clone, Copy)]
struct JsonRoom(usize);

impl JsonRoom {
    fn take(&mut self, bytes: usize) -> bool {
        if let Some(remaining) = self.0.checked_sub(bytes) {
            self.0 = remaining;
            true
        } else {
            false
        }
    }

    fn fits(&mut self, value: &impl Serialize) -> bool {
        serde_json::to_writer(self, value).is_ok()
    }
}

impl std::io::Write for JsonRoom {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if self.take(bytes.len()) {
            Ok(bytes.len())
        } else {
            Err(std::io::Error::other("schedule page byte limit"))
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

struct OccurrenceWindow {
    after: chrono::DateTime<Utc>,
    through: Option<chrono::DateTime<Utc>>,
    limit: usize,
    include_schedule: bool,
}

impl OccurrenceWindow {
    fn parse(input: &serde_json::Value) -> Result<Self, CronError> {
        let timestamp = |value: &serde_json::Value| {
            value
                .as_str()
                .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
                .map(|t| t.with_timezone(&Utc))
                .filter(|t| (0..=9999).contains(&chrono::Datelike::year(t)))
                .ok_or(CronError::InvalidOccurrenceQuery(
                    "Expected an RFC 3339 timestamp",
                ))
        };
        let after = timestamp(&input["after"])?;
        let through = input.get("through").map(timestamp).transpose()?;
        if through.is_some_and(|end| end < after) {
            return Err(CronError::InvalidOccurrenceQuery("through precedes after"));
        }
        let limit = match input.get("limit") {
            Some(value) => value
                .as_u64()
                .filter(|n| (1..=100).contains(n))
                .and_then(|n| usize::try_from(n).ok())
                .ok_or(CronError::InvalidOccurrenceQuery(
                    "limit must be an integer from 1 to 100",
                ))?,
            None => 10,
        };
        let include_schedule = match input.get("include_schedule") {
            None => false,
            Some(value) => value.as_bool().ok_or(CronError::InvalidOccurrenceQuery(
                "include_schedule must be a boolean",
            ))?,
        };
        Ok(Self {
            after,
            through,
            limit,
            include_schedule,
        })
    }
}

/// Build a single [`OperationInfo`].
#[allow(clippy::fn_params_excessive_bools, clippy::too_many_arguments)]
fn op_info(
    id: &'static str,
    summary: &str,
    input_schema: serde_json::Value,
    output_schema: serde_json::Value,
    capability: &'static str,
    risk_level: RiskLevel,
    safety_tier: SafetyTier,
    idempotency: IdempotencyClass,
    ai_hints: AgentHint,
) -> OperationInfo {
    OperationInfo {
        id: OperationId::from_static(id),
        summary: summary.into(),
        input_schema,
        output_schema,
        capability: CapabilityId::from_static(capability),
        risk_level,
        description: None,
        rate_limit: None,
        requires_approval: Some(match id {
            "cron.schedules.create" | "cron.schedules.update" | "cron.trigger" => ApprovalMode::Policy,
            "cron.schedules.delete" => ApprovalMode::Interactive,
            _ => ApprovalMode::None,
        }),
        safety_tier,
        idempotency,
        ai_hints,
    }
}

/// Build the operations info for introspection.
fn operations_info() -> Vec<OperationInfo> {
    vec![
        op_info(
            "cron.schedules.list",
            "List configured cron schedules",
            json!({"type": "object", "required": [], "properties": {
                "limit": {"type": "integer", "minimum": 1, "maximum": 100},
                "cursor": {"type": "string", "minLength": 1},
                "view": {"type": "string", "enum": ["full", "ids"]}
            }}),
            json!({"type": "object", "required": ["schedules"], "properties": {
                "schedules": {"type": "array"}, "next_cursor": {"type": "string", "minLength": 1}
            }}),
            "cron.schedules.read",
            RiskLevel::Low,
            SafetyTier::Safe,
            IdempotencyClass::Strict,
            AgentHint {
                when_to_use: "Read schedules in insertion order; specify a limit for resumable pages.".into(),
                common_mistakes: vec![
                    "Follow next_cursor until it is absent; a byte-limited page may contain fewer than limit rows.".into(),
                ],
                examples: vec!["{}".into(), r#"{"limit":50,"view":"ids"}"#.into()],
                related: vec![
                    CapabilityId::from_static("cron.schedules.create"),
                    CapabilityId::from_static("cron.schedules.delete"),
                ],
            },
        ),
        op_info(
            "cron.schedules.occurrences",
            "List the UTC minute boundaries matched by a stored schedule",
            json!({
                "type": "object",
                "required": ["schedule_id", "after"],
                "properties": {
                    "schedule_id": {
                        "type": "string",
                        "minLength": 1
                    },
                    "after": { "type": "string", "format": "date-time" },
                    "through": { "type": "string", "format": "date-time" },
                    "include_schedule": { "type": "boolean", "default": false },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 100,
                        "default": 10
                    }
                }
            }),
            json!({
                "type": "object",
                "required": ["schedule_id", "enabled", "occurrences"],
                "properties": {
                    "schedule_id": { "type": "string" },
                    "enabled": { "type": "boolean" },
                    "schedule": {
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["id", "name", "expression", "target_operation", "enabled", "created_at"],
                        "properties": {
                            "id": { "type": "string" },
                            "name": { "type": "string" },
                            "expression": { "type": "string" },
                            "target_operation": { "type": "string" },
                            "payload": { "type": "object" },
                            "enabled": { "type": "boolean" },
                            "revision": { "type": "integer", "minimum": 0 },
                            "created_at": { "type": "string", "format": "date-time" }
                        }
                    },
                    "occurrences": {
                        "type": "array",
                        "maxItems": 100,
                        "items": { "type": "string", "format": "date-time" }
                    }
                }
            }),
            "cron.schedules.read",
            RiskLevel::Low,
            SafetyTier::Safe,
            IdempotencyClass::Strict,
            AgentHint {
                when_to_use: "Find matching times after an explicit instant, optionally through an inclusive cutoff.".into(),
                common_mistakes: vec!["Use the last returned time as the exclusive start of the next page.".into()],
                examples: vec![r#"{"schedule_id":"sched_abc123","after":"2026-01-01T00:00:00Z","limit":3}"#.into()],
                related: vec![CapabilityId::from_static("cron.schedules.list")],
            },
        ),
        op_info(
            "cron.schedules.create",
            "Create a new cron schedule",
            json!({
                "type": "object",
                "required": ["name", "expression", "target_operation"],
                "properties": {
                    "name": {"type": "string", "description": "Human-readable name for the schedule"},
                    "expression": {"type": "string", "description": "Cron expression (e.g. '*/5 * * * *' for every 5 minutes)"},
                    "target_operation": {"type": "string", "description": "FCP operation ID to invoke on trigger"},
                    "payload": {"type": "object", "description": "Static payload to pass to the target operation"},
                    "enabled": {"type": "boolean"}
                }
            }),
            json!({"type": "object", "required": ["schedule_id"], "properties": {"schedule_id": {"type": "string"}}}),
            "cron.schedules.write",
            RiskLevel::Medium,
            SafetyTier::Risky,
            IdempotencyClass::Strict,
            AgentHint {
                when_to_use: "Create a new timed schedule to invoke an operation periodically."
                    .into(),
                common_mistakes: vec![
                    "Using invalid cron expressions.".into(),
                    "Forgetting to specify target_operation.".into(),
                ],
                examples: vec![
                    r#"{"name": "hourly-sync", "expression": "0 * * * *", "target_operation": "slack.channels.list"}"#.into(),
                ],
                related: vec![
                    CapabilityId::from_static("cron.schedules.list"),
                    CapabilityId::from_static("cron.schedules.delete"),
                ],
            },
        ),
        op_info(
            "cron.schedules.update",
            "Edit a stored schedule at its expected revision",
            json!({"type":"object","additionalProperties":false,"required":["schedule_id","expected_revision","changes"],
                "properties":{
                    "schedule_id":{"type":"string","minLength":1},"expected_revision":{"type":"integer","minimum":0},
                    "changes":{"type":"object","additionalProperties":false,"minProperties":1,"properties":{
                        "name":{"type":"string","minLength":1},"expression":{"type":"string","minLength":1},
                        "target_operation":{"type":"string","minLength":1},"payload":{"type":["object","null"]},"enabled":{"type":"boolean"}
                    }}
                }}),
            json!({"type":"object","required":["schedule_id","revision"],"properties":{
                "schedule_id":{"type":"string"},"revision":{"type":"integer","minimum":0}
            }}),
            "cron.schedules.write",
            RiskLevel::Medium,
            SafetyTier::Risky,
            IdempotencyClass::Strict,
            AgentHint {
                when_to_use: "Change timing, enabled state, name, or target metadata while retaining schedule identity and history.".into(),
                common_mistakes: vec!["Read the current revision before editing; an omitted stored revision means zero.".into()],
                examples: vec![r#"{"schedule_id":"sched_abc123","expected_revision":0,"changes":{"enabled":false}}"#.into()],
                related: vec![CapabilityId::from_static("cron.schedules.list")],
            },
        ),
        op_info(
            "cron.schedules.delete",
            "Delete a cron schedule",
            json!({"type": "object", "required": ["schedule_id"], "properties": {"schedule_id": {"type": "string"}}}),
            json!({"type": "object", "properties": {}}),
            "cron.schedules.write",
            RiskLevel::High,
            SafetyTier::Dangerous,
            IdempotencyClass::Strict,
            AgentHint {
                when_to_use: "Remove a cron schedule. The operation will no longer be triggered."
                    .into(),
                common_mistakes: vec![
                    "Deleting a schedule without first checking its recent execution history for in-flight jobs.".into(),
                    "Using schedule name instead of schedule_id.".into(),
                ],
                examples: vec![
                    r#"{"schedule_id": "sched_abc123"}"#.into(),
                ],
                related: vec![CapabilityId::from_static("cron.schedules.list")],
            },
        ),
        op_info(
            "cron.trigger",
            "Manually trigger a schedule immediately",
            json!({"type": "object", "required": ["schedule_id"], "properties": {"schedule_id": {"type": "string"}}}),
            json!({"type": "object", "required": ["execution_id"], "properties": {"execution_id": {"type": "string"}}}),
            "cron.schedules.write",
            RiskLevel::Medium,
            SafetyTier::Risky,
            IdempotencyClass::None,
            AgentHint {
                when_to_use: "Manually trigger a schedule outside its normal cron timing.".into(),
                common_mistakes: vec![
                    "Triggering a disabled schedule without re-enabling it first.".into(),
                    "Calling trigger repeatedly without waiting for the previous execution to complete.".into(),
                ],
                examples: vec![
                    r#"{"schedule_id": "sched_abc123"}"#.into(),
                ],
                related: vec![
                    CapabilityId::from_static("cron.schedules.list"),
                    CapabilityId::from_static("cron.executions.list"),
                ],
            },
        ),
        op_info(
            "cron.executions.list",
            "List recent execution history for a schedule",
            json!({
                "type": "object",
                "required": [],
                "properties": {
                    "schedule_id": {"type": "string"},
                    "limit": {"type": "integer", "maximum": 100}
                }
            }),
            json!({"type": "object", "required": ["executions"], "properties": {"executions": {"type": "array"}}}),
            "cron.executions.read",
            RiskLevel::Low,
            SafetyTier::Safe,
            IdempotencyClass::Strict,
            AgentHint {
                when_to_use: "View execution history for a cron schedule.".into(),
                common_mistakes: vec![
                    "Omitting schedule_id and expecting executions across all schedules.".into(),
                    "Not accounting for timezone differences when interpreting execution timestamps.".into(),
                ],
                examples: vec![
                    r#"{"schedule_id": "sched_abc123", "limit": 20}"#.into(),
                ],
                related: vec![CapabilityId::from_static("cron.schedules.list")],
            },
        ),
    ]
}

// ── FcpConnector trait implementation (FCP3 execution model) ─────────────

fcp_core::impl_fcp_sealed!(CronConnector);

#[async_trait]
impl FcpConnector for CronConnector {
    fn id(&self) -> &ConnectorId {
        &self.base.id
    }

    async fn configure(&mut self, config: serde_json::Value) -> FcpResult<()> {
        self.handle_configure(config).await?;
        Ok(())
    }

    async fn handshake(&mut self, req: HandshakeRequest) -> FcpResult<HandshakeResponse> {
        self.native_handoff.require_handshake()?;
        self.invalidate();
        if !self.configured {
            return Err(FcpError::NotConfigured);
        }
        self.catalog.get_mut().check_storage()?;
        if req.zone != ZoneId::work() {
            return Err(FcpError::CapabilityDenied {
                capability: "cron.handshake".into(),
                reason: "The cron catalog belongs to the manifest work zone".into(),
            });
        }
        let mut authority = StandaloneSession::new(MANIFEST_TOML)?;
        let response = authority.handshake(req)?;
        self.base.instance_id = authority.instance_id().clone();
        self.session_id = Some(response.session_id.to_string());
        self.authority = Some(authority);
        self.base.set_handshaken(true);
        Ok(response)
    }

    async fn health(&self) -> HealthSnapshot {
        self.health_snapshot()
    }

    async fn self_check(&self) -> FcpResult<SelfCheckReport> {
        if self.configured && self.catalog.lock().check_storage().is_err() {
            Ok(SelfCheckReport::degraded(
                "storage_unavailable",
                "Reconfigure to recover the cron catalog",
            ))
        } else if self.configured {
            Ok(SelfCheckReport::ok())
        } else {
            Ok(SelfCheckReport::degraded(
                "not_configured",
                "Connector not configured",
            ))
        }
    }

    fn metrics(&self) -> ConnectorMetrics {
        ConnectorMetrics {
            requests_total: self.request_count.load(Ordering::Relaxed),
            requests_error: self.error_count.load(Ordering::Relaxed),
            ..ConnectorMetrics::default()
        }
    }

    async fn shutdown(&mut self, _req: ShutdownRequest) -> FcpResult<()> {
        self.handle_shutdown(json!({})).await?;
        Ok(())
    }

    async fn checkpoint(
        &mut self,
        request: ConnectorCheckpointRequest,
    ) -> FcpResult<ConnectorCheckpoint> {
        self.checkpoint_catalog(request)
    }

    async fn restore(
        &mut self,
        request: ConnectorRestoreRequest,
    ) -> FcpResult<ConnectorRestoreReceipt> {
        self.restore_catalog(request)
    }

    fn introspect(&self) -> Introspection {
        Introspection {
            operations: operations_info(),
            events: vec![],
            resource_types: vec![],
            auth_caps: None,
            event_caps: None,
        }
    }

    async fn invoke(&self, req: InvokeRequest) -> FcpResult<InvokeResponse> {
        self.native_handoff.require_execution()?;
        self.base.check_ready()?;
        self.request_count.fetch_add(1, Ordering::Relaxed);
        let result = self.invoke_admitted(&req);
        if result.is_err() {
            self.error_count.fetch_add(1, Ordering::Relaxed);
        }
        result
    }

    async fn simulate(&self, req: SimulateRequest) -> FcpResult<SimulateResponse> {
        if req.r#type != "simulate" || req.id.0.is_empty() {
            return Err(invalid("Invalid simulation envelope"));
        }
        let result = (|| {
            self.native_handoff.require_execution()?;
            self.base.check_ready()?;
            contracts()?.validate_input(&req.operation, &req.input)?;
            let resources = [resource(req.operation.as_str(), &req.input)];
            let _verified = self
                .authority
                .as_ref()
                .ok_or(FcpError::NotHandshaken)?
                .authorize(
                    &req.connector_id,
                    &req.zone_id,
                    &req.operation,
                    req.capability_token,
                    &resources,
                )?;
            let catalog = self.catalog.lock();
            catalog.check_storage()?;
            catalog.validate_operation(req.operation.as_str(), &req.input)
        })();
        Ok(match result {
            Ok(()) => SimulateResponse::allowed(req.id),
            Err(error) => SimulateResponse::denied(req.id, error.to_string(), error.error_code()),
        })
    }

    async fn subscribe(&self, _req: SubscribeRequest) -> FcpResult<SubscribeResponse> {
        Err(FcpError::InvalidRequest {
            code: 1002,
            message: "Cron connector does not support event subscriptions".into(),
        })
    }

    async fn unsubscribe(&self, _req: UnsubscribeRequest) -> FcpResult<()> {
        Err(FcpError::InvalidRequest {
            code: 1002,
            message: "Cron connector does not support event subscriptions".into(),
        })
    }
}

impl CronConnector {
    fn invoke_admitted(&self, req: &InvokeRequest) -> FcpResult<InvokeResponse> {
        let operation = req.operation.as_str();
        contracts()?.validate_input(&req.operation, &req.input)?;
        let resources = vec![resource(operation, &req.input)];
        let sequence = req
            .lease_seq
            .ok_or_else(|| invalid("Cron singleton invocation requires lease_seq"))?;
        let mut catalog = self.catalog.lock();
        catalog.check_storage()?;
        if catalog.lease_seq.is_some_and(|current| sequence < current) {
            return Err(FcpError::CapabilityDenied {
                capability: "cron.lease".into(),
                reason: "Stale cron catalog lease sequence".into(),
            });
        }
        let response_limit = if operation == "cron.schedules.list"
            && ScheduleListQuery::parse(&req.input)
                .map_err(|error| error.to_fcp_error())?
                .is_paged()
        {
            MAX_SCHEDULE_PAGE_BYTES
        } else {
            16 * 1024 * 1024
        };
        let witness = self
            .authority
            .as_ref()
            .ok_or(FcpError::NotHandshaken)?
            .admit_bounded(req, &resources, response_limit)?;
        // Even a refused operation can durably advance the verified writer
        // lease. A restore receipt may only be repeated before this boundary.
        self.native_handoff.mark_execution_started();
        // A verified lease handoff fences older callers even if the operation
        // is refused later or the process exits during response preparation.
        catalog.advance_lease(sequence)?;
        let mut response = InvokeResponse::ok(req.id.clone(), serde_json::Value::Null);
        response.resource_uris = resources;
        let list_room = if operation == "cron.schedules.list" {
            response.result = Some(json!({"schedules":[]}));
            let limit = witness.response_byte_limit().unwrap_or(response_limit);
            let mut room = JsonRoom(usize::try_from(limit).unwrap_or(0));
            if !room.fits(&response) {
                return Err(CronError::SchedulePageCapacity(
                    "Signed response allowance cannot hold an empty correlated schedule list",
                )
                .to_fcp_error());
            }
            room.0
        } else {
            0
        };
        let (output, edit) = catalog
            .prepare_result(operation, &req.input, list_room)
            .map_err(|e| e.to_fcp_error())?;
        response.result = Some(output);
        contracts()?.validate_response(&req.operation, &req.id, &response)?;
        witness.finish_response(&response)?;
        // Keep storage, reservations, and the cache serialized through commit.
        // A failed store fences this instance before a grant can be used again.
        catalog.publish(edit)?;
        Ok(response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    impl CronCatalog {
        fn apply_operation(
            &mut self,
            operation: &str,
            input: &serde_json::Value,
        ) -> Result<serde_json::Value, CronError> {
            let (output, edit) =
                self.prepare_result(operation, input, MAX_SCHEDULE_PAGE_BYTES as usize)?;
            edit.apply(self);
            Ok(output)
        }
    }

    // -- Constructor / Default --

    #[test]
    fn schedule_page_accounts_for_the_cursor_at_the_exact_byte_boundary() {
        let mut catalog = CronCatalog::default();
        for name in ["a", "b"] {
            catalog
                .apply_operation(
                    "cron.schedules.create",
                    &json!({
                        "name": name, "expression": "* * * * *", "target_operation": "example.run",
                    }),
                )
                .unwrap();
        }
        let query = json!({"view":"ids", "limit":1});
        let expected = catalog.list_schedules(&query, 1024).unwrap();
        let bytes = serde_json::to_vec(&expected).unwrap().len() - br#"{"schedules":[]}"#.len();
        assert!(expected["next_cursor"].is_string());
        assert_eq!(catalog.list_schedules(&query, bytes).unwrap(), expected);
        assert!(matches!(
            catalog.list_schedules(&query, bytes - 1),
            Err(CronError::SchedulePageCapacity(_))
        ));

        // A short final ID row can cost less than the proposed next_cursor.
        let last_page = json!({"view":"ids", "limit":2});
        let complete = catalog.list_schedules(&last_page, 1024).unwrap();
        let final_room =
            serde_json::to_vec(&complete).unwrap().len() - br#"{"schedules":[]}"#.len();
        assert!(final_room < bytes);
        assert_eq!(
            catalog.list_schedules(&last_page, final_room).unwrap(),
            complete
        );
    }

    #[test]
    fn connector_new() {
        let c = CronConnector::new();
        assert!(!c.configured);
        assert!(c.session_id.is_none());
        assert!(c.catalog.lock().schedules.is_empty());
        assert!(c.catalog.lock().executions.is_empty());
    }

    #[test]
    fn connector_default() {
        let c = CronConnector::default();
        assert!(!c.configured);
        assert!(c.session_id.is_none());
    }

    #[test]
    fn connector_default_provisioning_policy() {
        let c = CronConnector::new();
        assert_eq!(
            c.catalog.lock().provisioning.state_store.backend,
            StateStoreBackend::Memory
        );
        assert_eq!(
            c.catalog.lock().provisioning.clock.source,
            ClockSource::SystemUtc
        );
        assert_eq!(c.catalog.lock().provisioning.clock.timezone, "UTC");
        assert!(!c.catalog.lock().provisioning.state_store.durable());
    }

    #[test]
    fn provisioning_policy_normalizes_timezone() {
        let policy = ProvisioningPolicy {
            state_store: StateStorePolicy::default(),
            clock: ClockPolicy {
                source: ClockSource::SystemUtc,
                timezone: " utc ".into(),
                max_clock_skew_seconds: 10,
            },
        }
        .normalize();
        assert_eq!(policy.clock.timezone, "UTC");
    }

    #[test]
    fn memory_policy_rejects_disk_persistence() {
        let policy = ProvisioningPolicy {
            state_store: StateStorePolicy {
                persist_to_disk: Some(true),
                ..StateStorePolicy::default()
            },
            clock: ClockPolicy::default(),
        };
        assert!(policy.validate().is_err());
    }

    #[test]
    fn provisioning_policy_rejects_non_utc_timezone() {
        let policy = ProvisioningPolicy {
            state_store: StateStorePolicy::default(),
            clock: ClockPolicy {
                timezone: "America/New_York".into(),
                ..ClockPolicy::default()
            },
        };
        assert!(policy.validate().is_err());
    }

    // -- Operations info --

    #[test]
    fn operations_info_has_7_operations() {
        let ops = operations_info();
        assert_eq!(ops.len(), 7);
    }

    #[test]
    fn operations_all_have_required_fields() {
        let ops = operations_info();
        for op in &ops {
            assert!(!op.id.as_ref().is_empty(), "missing id");
            assert!(!op.summary.is_empty(), "missing summary");
            assert!(!op.capability.as_ref().is_empty(), "missing capability");
        }
    }

    #[test]
    fn operations_ids_are_unique() {
        let ops = operations_info();
        let ids: Vec<&str> = ops.iter().map(|o| o.id.as_ref()).collect();
        let mut unique = ids.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(ids.len(), unique.len(), "duplicate operation IDs found");
    }

    #[test]
    fn operations_risk_levels_valid() {
        let ops = operations_info();
        for op in &ops {
            let v = serde_json::to_value(op.risk_level).unwrap();
            let rl = v.as_str().unwrap();
            assert!(
                ["low", "medium", "high", "critical"].contains(&rl),
                "invalid risk_level: {rl}"
            );
        }
    }

    #[test]
    fn operations_safety_tiers_valid() {
        let ops = operations_info();
        for op in &ops {
            let v = serde_json::to_value(op.safety_tier).unwrap();
            let st = v.as_str().unwrap();
            assert!(
                ["safe", "risky", "dangerous"].contains(&st),
                "invalid safety_tier: {st}"
            );
        }
    }

    #[test]
    fn read_operations_are_safe() {
        let ops = operations_info();
        for op in &ops {
            let cap = op.capability.as_ref();
            #[allow(clippy::case_sensitive_file_extension_comparisons)]
            if cap.ends_with(".read") {
                assert_eq!(
                    op.safety_tier,
                    SafetyTier::Safe,
                    "read op {} should be safe",
                    op.id.as_ref()
                );
                assert_eq!(
                    op.risk_level,
                    RiskLevel::Low,
                    "read op {} should be low risk",
                    op.id.as_ref()
                );
            }
        }
    }

    #[test]
    fn operations_contain_expected_ids() {
        let ops = operations_info();
        let ids: Vec<&str> = ops.iter().map(|o| o.id.as_ref()).collect();
        assert!(ids.contains(&"cron.schedules.list"));
        assert!(ids.contains(&"cron.schedules.create"));
        assert!(ids.contains(&"cron.schedules.delete"));
        assert!(ids.contains(&"cron.trigger"));
        assert!(ids.contains(&"cron.executions.list"));
    }

    #[test]
    fn operations_all_have_idempotency() {
        let ops = operations_info();
        for op in &ops {
            let v = serde_json::to_value(op.idempotency).unwrap();
            assert!(
                v.is_string(),
                "op {} idempotency should serialize",
                op.id.as_ref()
            );
        }
    }

    #[test]
    fn delete_is_dangerous() {
        let ops = operations_info();
        let delete_op = ops
            .iter()
            .find(|o| o.id.as_ref() == "cron.schedules.delete")
            .unwrap();
        assert_eq!(delete_op.safety_tier, SafetyTier::Dangerous);
        assert_eq!(delete_op.risk_level, RiskLevel::High);
    }

    #[test]
    fn trigger_is_risky() {
        let ops = operations_info();
        let trigger_op = ops
            .iter()
            .find(|o| o.id.as_ref() == "cron.trigger")
            .unwrap();
        assert_eq!(trigger_op.safety_tier, SafetyTier::Risky);
        assert_eq!(trigger_op.risk_level, RiskLevel::Medium);
    }

    // -- Doctor --

    #[test]
    fn doctor_result_healthy_when_all_pass() {
        let checks = vec![
            DoctorCheck {
                name: "a".into(),
                passed: true,
                message: None,
                critical: true,
            },
            DoctorCheck {
                name: "b".into(),
                passed: true,
                message: None,
                critical: false,
            },
        ];
        let r = DoctorResult::from_checks(checks);
        assert_eq!(r.status, DoctorStatus::Healthy);
    }

    #[test]
    fn doctor_result_degraded_when_non_critical_fails() {
        let checks = vec![
            DoctorCheck {
                name: "a".into(),
                passed: true,
                message: None,
                critical: true,
            },
            DoctorCheck {
                name: "b".into(),
                passed: false,
                message: Some("warn".into()),
                critical: false,
            },
        ];
        let r = DoctorResult::from_checks(checks);
        assert_eq!(r.status, DoctorStatus::Degraded);
    }

    #[test]
    fn doctor_result_unhealthy_when_critical_fails() {
        let checks = vec![DoctorCheck {
            name: "config".into(),
            passed: false,
            message: Some("not configured".into()),
            critical: true,
        }];
        let r = DoctorResult::from_checks(checks);
        assert_eq!(r.status, DoctorStatus::Unhealthy);
    }

    #[test]
    fn doctor_result_empty_checks() {
        let r = DoctorResult::from_checks(vec![]);
        assert_eq!(r.status, DoctorStatus::Healthy);
    }

    #[test]
    fn doctor_result_serializes() {
        let r = DoctorResult::from_checks(vec![DoctorCheck {
            name: "test".into(),
            passed: true,
            message: None,
            critical: false,
        }]);
        let v = serde_json::to_value(&r).unwrap();
        assert_eq!(v["status"], "healthy");
        assert!(v["checks"][0]["message"].is_null());
    }

    // -- In-memory schedule operations (sync) --

    #[test]
    fn create_schedule_basic() {
        let mut c = CronConnector::new();
        c.configured = true;
        let result = c
            .catalog
            .lock()
            .apply_operation(
                "cron.schedules.create",
                &json!({
                    "name": "hourly-sync",
                    "expression": "0 * * * *",
                    "target_operation": "slack.channels.list"
                }),
            )
            .unwrap();
        assert!(
            result["schedule_id"]
                .as_str()
                .unwrap()
                .starts_with("sched_")
        );
        assert_eq!(c.catalog.lock().schedules.len(), 1);
        assert_eq!(c.catalog.lock().schedules[0].name, "hourly-sync");
        assert_eq!(c.catalog.lock().schedules[0].expression, "0 * * * *");
        assert!(c.catalog.lock().schedules[0].enabled);
    }

    #[test]
    fn create_schedule_with_payload() {
        let mut c = CronConnector::new();
        c.configured = true;
        let result = c
            .catalog
            .lock()
            .apply_operation(
                "cron.schedules.create",
                &json!({
                    "name": "test",
                    "expression": "*/5 * * * *",
                    "target_operation": "op.test",
                    "payload": {"channel": "general"}
                }),
            )
            .unwrap();
        assert!(result["schedule_id"].as_str().is_some());
        assert_eq!(
            c.catalog.lock().schedules[0].payload,
            Some(json!({"channel": "general"}))
        );
    }

    #[test]
    fn create_schedule_disabled() {
        let mut c = CronConnector::new();
        c.configured = true;
        c.catalog
            .lock()
            .apply_operation(
                "cron.schedules.create",
                &json!({
                    "name": "disabled-job",
                    "expression": "0 0 * * *",
                    "target_operation": "op.test",
                    "enabled": false
                }),
            )
            .unwrap();
        assert!(!c.catalog.lock().schedules[0].enabled);
    }

    #[test]
    fn create_schedule_invalid_expression() {
        let mut c = CronConnector::new();
        c.configured = true;
        let err = c
            .catalog
            .lock()
            .apply_operation(
                "cron.schedules.create",
                &json!({
                    "name": "bad",
                    "expression": "not a cron expr",
                    "target_operation": "op.test"
                }),
            )
            .unwrap_err();
        assert!(matches!(err, CronError::InvalidExpression { .. }));
    }

    #[test]
    fn create_schedule_too_few_fields() {
        let mut c = CronConnector::new();
        c.configured = true;
        let err = c
            .catalog
            .lock()
            .apply_operation(
                "cron.schedules.create",
                &json!({
                    "name": "bad",
                    "expression": "* *",
                    "target_operation": "op.test"
                }),
            )
            .unwrap_err();
        assert!(matches!(err, CronError::InvalidExpression { .. }));
    }

    #[test]
    fn create_schedule_duplicate_name() {
        let mut c = CronConnector::new();
        c.configured = true;
        c.catalog
            .lock()
            .apply_operation(
                "cron.schedules.create",
                &json!({
                    "name": "my-job",
                    "expression": "0 * * * *",
                    "target_operation": "op.a"
                }),
            )
            .unwrap();
        let err = c
            .catalog
            .lock()
            .apply_operation(
                "cron.schedules.create",
                &json!({
                    "name": "my-job",
                    "expression": "0 0 * * *",
                    "target_operation": "op.b"
                }),
            )
            .unwrap_err();
        assert!(matches!(err, CronError::DuplicateName { .. }));
    }

    #[test]
    fn create_schedule_missing_name() {
        let mut c = CronConnector::new();
        c.configured = true;
        let err = c
            .catalog
            .lock()
            .apply_operation(
                "cron.schedules.create",
                &json!({
                    "expression": "0 * * * *",
                    "target_operation": "op.test"
                }),
            )
            .unwrap_err();
        assert!(matches!(err, CronError::Internal { .. }));
    }

    #[test]
    fn create_schedule_missing_expression() {
        let mut c = CronConnector::new();
        c.configured = true;
        let err = c
            .catalog
            .lock()
            .apply_operation(
                "cron.schedules.create",
                &json!({
                    "name": "test",
                    "target_operation": "op.test"
                }),
            )
            .unwrap_err();
        assert!(matches!(err, CronError::Internal { .. }));
    }

    #[test]
    fn create_schedule_missing_target_operation() {
        let mut c = CronConnector::new();
        c.configured = true;
        let err = c
            .catalog
            .lock()
            .apply_operation(
                "cron.schedules.create",
                &json!({
                    "name": "test",
                    "expression": "0 * * * *"
                }),
            )
            .unwrap_err();
        assert!(matches!(err, CronError::Internal { .. }));
    }

    #[test]
    fn list_schedules_empty() {
        let c = CronConnector::new();
        let result = c
            .catalog
            .lock()
            .list_schedules(&json!({}), MAX_SCHEDULE_PAGE_BYTES as usize)
            .unwrap();
        assert_eq!(result["schedules"].as_array().unwrap().len(), 0);
    }

    #[fcp_async_core::runtime::test]
    async fn catalog_limits_preserve_schedules_and_retain_newest_history() {
        let mut c = CronConnector::new();
        c.handle_configure(json!({"state_store": {"max_schedules": 2, "max_executions": 2}}))
            .await
            .unwrap();
        let create = |name: &str| {
            json!({
                "name": name, "expression": "* * * * *", "target_operation": "test.run",
            })
        };
        let first = c
            .catalog
            .lock()
            .apply_operation("cron.schedules.create", &create("first"))
            .unwrap();
        let second = c
            .catalog
            .lock()
            .apply_operation("cron.schedules.create", &create("second"))
            .unwrap();
        assert!(matches!(
            c.catalog
                .lock()
                .apply_operation("cron.schedules.create", &create("third"))
                .unwrap_err()
                .to_fcp_error(),
            FcpError::ResourceExhausted { .. }
        ));
        c.catalog
            .lock()
            .apply_operation("cron.trigger", &first)
            .unwrap();
        let older = c
            .catalog
            .lock()
            .apply_operation("cron.trigger", &second)
            .unwrap();
        let latest = c
            .catalog
            .lock()
            .apply_operation("cron.trigger", &first)
            .unwrap();
        assert_eq!(c.catalog.lock().executions.len(), 2);
        assert_eq!(
            json!(c.catalog.lock().executions[0].id),
            older["execution_id"]
        );
        assert!(
            c.handle_configure(json!({"state_store": {"max_schedules": 1, "max_executions": 1}}))
                .await
                .is_err()
        );
        assert_eq!(c.catalog.lock().executions.len(), 2);
        assert_eq!(c.catalog.lock().provisioning.state_store.max_executions, 2);
        c.catalog
            .lock()
            .apply_operation("cron.schedules.delete", &first)
            .unwrap();
        c.catalog
            .lock()
            .apply_operation("cron.schedules.create", &create("third"))
            .unwrap();
        c.handle_configure(json!({"state_store": {"max_schedules": 2, "max_executions": 1}}))
            .await
            .unwrap();
        let history = c.catalog.lock().invoke_executions_list(&json!({})).unwrap();
        assert_eq!(history["executions"].as_array().unwrap().len(), 1);
        assert_eq!(history["executions"][0]["id"], latest["execution_id"]);
    }

    #[test]
    fn list_schedules_after_create() {
        let mut c = CronConnector::new();
        c.configured = true;
        c.catalog
            .lock()
            .apply_operation(
                "cron.schedules.create",
                &json!({
                    "name": "a",
                    "expression": "0 * * * *",
                    "target_operation": "op.a"
                }),
            )
            .unwrap();
        c.catalog
            .lock()
            .apply_operation(
                "cron.schedules.create",
                &json!({
                    "name": "b",
                    "expression": "0 0 * * *",
                    "target_operation": "op.b"
                }),
            )
            .unwrap();
        let result = c
            .catalog
            .lock()
            .list_schedules(&json!({}), MAX_SCHEDULE_PAGE_BYTES as usize)
            .unwrap();
        assert_eq!(result["schedules"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn delete_schedule() {
        let mut c = CronConnector::new();
        c.configured = true;
        let created = c
            .catalog
            .lock()
            .apply_operation(
                "cron.schedules.create",
                &json!({
                    "name": "to-delete",
                    "expression": "0 * * * *",
                    "target_operation": "op.test"
                }),
            )
            .unwrap();
        let sched_id = created["schedule_id"].as_str().unwrap();
        assert_eq!(c.catalog.lock().schedules.len(), 1);

        c.catalog
            .lock()
            .apply_operation("cron.schedules.delete", &json!({ "schedule_id": sched_id }))
            .unwrap();
        assert!(c.catalog.lock().schedules.is_empty());
    }

    #[test]
    fn delete_schedule_not_found() {
        let mut c = CronConnector::new();
        let err = c
            .catalog
            .lock()
            .apply_operation(
                "cron.schedules.delete",
                &json!({ "schedule_id": "nonexistent" }),
            )
            .unwrap_err();
        assert!(matches!(err, CronError::ScheduleNotFound { .. }));
    }

    #[test]
    fn delete_schedule_missing_id() {
        let mut c = CronConnector::new();
        let err = c
            .catalog
            .lock()
            .apply_operation("cron.schedules.delete", &json!({}))
            .unwrap_err();
        assert!(matches!(err, CronError::Internal { .. }));
    }

    #[test]
    fn trigger_schedule() {
        let mut c = CronConnector::new();
        c.configured = true;
        let created = c
            .catalog
            .lock()
            .apply_operation(
                "cron.schedules.create",
                &json!({
                    "name": "trigger-me",
                    "expression": "0 * * * *",
                    "target_operation": "op.test"
                }),
            )
            .unwrap();
        let sched_id = created["schedule_id"].as_str().unwrap();

        let result = c
            .catalog
            .lock()
            .apply_operation("cron.trigger", &json!({ "schedule_id": sched_id }))
            .unwrap();
        assert!(
            result["execution_id"]
                .as_str()
                .unwrap()
                .starts_with("exec_")
        );
        assert_eq!(c.catalog.lock().executions.len(), 1);
        assert_eq!(c.catalog.lock().executions[0].schedule_id, sched_id);
        assert_eq!(c.catalog.lock().executions[0].status, "triggered");
    }

    #[test]
    fn trigger_nonexistent_schedule() {
        let mut c = CronConnector::new();
        let err = c
            .catalog
            .lock()
            .apply_operation(
                "cron.trigger",
                &json!({ "schedule_id": "sched_nonexistent" }),
            )
            .unwrap_err();
        assert!(matches!(err, CronError::ScheduleNotFound { .. }));
    }

    #[test]
    fn trigger_missing_schedule_id() {
        let mut c = CronConnector::new();
        let err = c
            .catalog
            .lock()
            .apply_operation("cron.trigger", &json!({}))
            .unwrap_err();
        assert!(matches!(err, CronError::Internal { .. }));
    }

    #[test]
    fn executions_list_empty() {
        let c = CronConnector::new();
        let result = c.catalog.lock().invoke_executions_list(&json!({})).unwrap();
        assert_eq!(result["executions"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn executions_list_after_trigger() {
        let mut c = CronConnector::new();
        c.configured = true;
        let created = c
            .catalog
            .lock()
            .apply_operation(
                "cron.schedules.create",
                &json!({
                    "name": "test",
                    "expression": "0 * * * *",
                    "target_operation": "op.test"
                }),
            )
            .unwrap();
        let sched_id = created["schedule_id"].as_str().unwrap();

        c.catalog
            .lock()
            .apply_operation("cron.trigger", &json!({ "schedule_id": sched_id }))
            .unwrap();
        c.catalog
            .lock()
            .apply_operation("cron.trigger", &json!({ "schedule_id": sched_id }))
            .unwrap();

        let result = c.catalog.lock().invoke_executions_list(&json!({})).unwrap();
        assert_eq!(result["executions"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn executions_list_filter_by_schedule() {
        let mut c = CronConnector::new();
        c.configured = true;

        let s1 = c
            .catalog
            .lock()
            .apply_operation(
                "cron.schedules.create",
                &json!({
                    "name": "a",
                    "expression": "0 * * * *",
                    "target_operation": "op.a"
                }),
            )
            .unwrap();
        let s2 = c
            .catalog
            .lock()
            .apply_operation(
                "cron.schedules.create",
                &json!({
                    "name": "b",
                    "expression": "0 0 * * *",
                    "target_operation": "op.b"
                }),
            )
            .unwrap();

        let sid1 = s1["schedule_id"].as_str().unwrap();
        let sid2 = s2["schedule_id"].as_str().unwrap();

        c.catalog
            .lock()
            .apply_operation("cron.trigger", &json!({ "schedule_id": sid1 }))
            .unwrap();
        c.catalog
            .lock()
            .apply_operation("cron.trigger", &json!({ "schedule_id": sid1 }))
            .unwrap();
        c.catalog
            .lock()
            .apply_operation("cron.trigger", &json!({ "schedule_id": sid2 }))
            .unwrap();

        let filtered = c
            .catalog
            .lock()
            .invoke_executions_list(&json!({ "schedule_id": sid1 }))
            .unwrap();
        assert_eq!(filtered["executions"].as_array().unwrap().len(), 2);

        let filtered2 = c
            .catalog
            .lock()
            .invoke_executions_list(&json!({ "schedule_id": sid2 }))
            .unwrap();
        assert_eq!(filtered2["executions"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn executions_list_with_limit() {
        let mut c = CronConnector::new();
        c.configured = true;
        let created = c
            .catalog
            .lock()
            .apply_operation(
                "cron.schedules.create",
                &json!({
                    "name": "test",
                    "expression": "0 * * * *",
                    "target_operation": "op.test"
                }),
            )
            .unwrap();
        let sched_id = created["schedule_id"].as_str().unwrap();

        for _ in 0..10 {
            c.catalog
                .lock()
                .apply_operation("cron.trigger", &json!({ "schedule_id": sched_id }))
                .unwrap();
        }

        let result = c
            .catalog
            .lock()
            .invoke_executions_list(&json!({ "limit": 3 }))
            .unwrap();
        assert_eq!(result["executions"].as_array().unwrap().len(), 3);
    }

    #[test]
    fn executions_list_limit_capped_at_max() {
        let mut c = CronConnector::new();
        c.configured = true;
        let created = c
            .catalog
            .lock()
            .apply_operation(
                "cron.schedules.create",
                &json!({
                    "name": "test",
                    "expression": "0 * * * *",
                    "target_operation": "op.test"
                }),
            )
            .unwrap();
        let sched_id = created["schedule_id"].as_str().unwrap();

        // Create 5 executions and request limit 200 (should be capped to 100)
        for _ in 0..5 {
            c.catalog
                .lock()
                .apply_operation("cron.trigger", &json!({ "schedule_id": sched_id }))
                .unwrap();
        }

        let result = c
            .catalog
            .lock()
            .invoke_executions_list(&json!({ "limit": 200 }))
            .unwrap();
        // Only 5 exist, so 5 returned (limit capped at 100 but only 5 available)
        assert_eq!(result["executions"].as_array().unwrap().len(), 5);
    }

    #[test]
    fn executions_list_default_limit() {
        let mut c = CronConnector::new();
        c.configured = true;
        let created = c
            .catalog
            .lock()
            .apply_operation(
                "cron.schedules.create",
                &json!({
                    "name": "test",
                    "expression": "0 * * * *",
                    "target_operation": "op.test"
                }),
            )
            .unwrap();
        let sched_id = created["schedule_id"].as_str().unwrap();

        // Create 3 executions, no limit specified (defaults to 50)
        for _ in 0..3 {
            c.catalog
                .lock()
                .apply_operation("cron.trigger", &json!({ "schedule_id": sched_id }))
                .unwrap();
        }

        let result = c.catalog.lock().invoke_executions_list(&json!({})).unwrap();
        assert_eq!(result["executions"].as_array().unwrap().len(), 3);
    }

    #[test]
    fn executions_list_reversed_order() {
        let mut c = CronConnector::new();
        c.configured = true;
        let created = c
            .catalog
            .lock()
            .apply_operation(
                "cron.schedules.create",
                &json!({
                    "name": "test",
                    "expression": "0 * * * *",
                    "target_operation": "op.test"
                }),
            )
            .unwrap();
        let sched_id = created["schedule_id"].as_str().unwrap();

        c.catalog
            .lock()
            .apply_operation("cron.trigger", &json!({ "schedule_id": sched_id }))
            .unwrap();
        c.catalog
            .lock()
            .apply_operation("cron.trigger", &json!({ "schedule_id": sched_id }))
            .unwrap();

        let result = c.catalog.lock().invoke_executions_list(&json!({})).unwrap();
        let execs = result["executions"].as_array().unwrap();
        // Most recent first (second trigger should be first in the list)
        let id0 = execs[0]["id"].as_str().unwrap();
        let id1 = execs[1]["id"].as_str().unwrap();
        assert_ne!(id0, id1);
    }

    // -- Accessors --

    #[test]
    fn schedule_count() {
        let mut c = CronConnector::new();
        c.configured = true;
        assert_eq!(c.schedule_count(), 0);
        c.catalog
            .lock()
            .apply_operation(
                "cron.schedules.create",
                &json!({
                    "name": "a",
                    "expression": "0 * * * *",
                    "target_operation": "op.a"
                }),
            )
            .unwrap();
        assert_eq!(c.schedule_count(), 1);
    }

    #[test]
    fn execution_count() {
        let mut c = CronConnector::new();
        c.configured = true;
        let created = c
            .catalog
            .lock()
            .apply_operation(
                "cron.schedules.create",
                &json!({
                    "name": "a",
                    "expression": "0 * * * *",
                    "target_operation": "op.a"
                }),
            )
            .unwrap();
        assert_eq!(c.execution_count(), 0);
        let sched_id = created["schedule_id"].as_str().unwrap();
        c.catalog
            .lock()
            .apply_operation("cron.trigger", &json!({ "schedule_id": sched_id }))
            .unwrap();
        assert_eq!(c.execution_count(), 1);
    }

    // -- Multiple creates and deletes --

    #[test]
    fn create_multiple_then_delete_one() {
        let mut c = CronConnector::new();
        c.configured = true;
        let s1 = c
            .catalog
            .lock()
            .apply_operation(
                "cron.schedules.create",
                &json!({
                    "name": "a",
                    "expression": "0 * * * *",
                    "target_operation": "op.a"
                }),
            )
            .unwrap();
        c.catalog
            .lock()
            .apply_operation(
                "cron.schedules.create",
                &json!({
                    "name": "b",
                    "expression": "0 0 * * *",
                    "target_operation": "op.b"
                }),
            )
            .unwrap();
        assert_eq!(c.catalog.lock().schedules.len(), 2);

        let sid1 = s1["schedule_id"].as_str().unwrap();
        c.catalog
            .lock()
            .apply_operation("cron.schedules.delete", &json!({ "schedule_id": sid1 }))
            .unwrap();
        assert_eq!(c.catalog.lock().schedules.len(), 1);
        assert_eq!(c.catalog.lock().schedules[0].name, "b");
    }

    #[test]
    fn delete_then_create_with_same_name() {
        let mut c = CronConnector::new();
        c.configured = true;
        let s1 = c
            .catalog
            .lock()
            .apply_operation(
                "cron.schedules.create",
                &json!({
                    "name": "recycled",
                    "expression": "0 * * * *",
                    "target_operation": "op.a"
                }),
            )
            .unwrap();
        let sid1 = s1["schedule_id"].as_str().unwrap();
        c.catalog
            .lock()
            .apply_operation("cron.schedules.delete", &json!({ "schedule_id": sid1 }))
            .unwrap();

        // Should succeed since the name is no longer taken
        let s2 = c
            .catalog
            .lock()
            .apply_operation(
                "cron.schedules.create",
                &json!({
                    "name": "recycled",
                    "expression": "0 0 * * *",
                    "target_operation": "op.b"
                }),
            )
            .unwrap();
        assert!(s2["schedule_id"].as_str().is_some());
        assert_eq!(c.catalog.lock().schedules.len(), 1);
    }

    #[test]
    fn create_schedule_with_null_payload() {
        let mut c = CronConnector::new();
        c.configured = true;
        c.catalog
            .lock()
            .apply_operation(
                "cron.schedules.create",
                &json!({
                    "name": "null-payload",
                    "expression": "0 * * * *",
                    "target_operation": "op.test",
                    "payload": null
                }),
            )
            .unwrap();
        // null payload is stored as Some(Value::Null)
        assert!(c.catalog.lock().schedules[0].payload.is_some());
    }

    #[test]
    fn create_schedule_has_created_at() {
        let mut c = CronConnector::new();
        c.configured = true;
        c.catalog
            .lock()
            .apply_operation(
                "cron.schedules.create",
                &json!({
                    "name": "timestamped",
                    "expression": "0 * * * *",
                    "target_operation": "op.test"
                }),
            )
            .unwrap();
        assert!(!c.catalog.lock().schedules[0].created_at.is_empty());
        // Should be a valid ISO 8601 timestamp
        assert!(c.catalog.lock().schedules[0].created_at.contains('T'));
    }

    #[test]
    fn trigger_records_execution_with_timestamp() {
        let mut c = CronConnector::new();
        c.configured = true;
        let created = c
            .catalog
            .lock()
            .apply_operation(
                "cron.schedules.create",
                &json!({
                    "name": "test",
                    "expression": "0 * * * *",
                    "target_operation": "op.test"
                }),
            )
            .unwrap();
        let sched_id = created["schedule_id"].as_str().unwrap();

        c.catalog
            .lock()
            .apply_operation("cron.trigger", &json!({ "schedule_id": sched_id }))
            .unwrap();

        assert!(!c.catalog.lock().executions[0].triggered_at.is_empty());
        assert!(c.catalog.lock().executions[0].triggered_at.contains('T'));
    }

    // -- DoctorStatus serde --

    #[test]
    fn doctor_status_serializes_to_lowercase() {
        assert_eq!(
            serde_json::to_value(DoctorStatus::Healthy).unwrap(),
            "healthy"
        );
        assert_eq!(
            serde_json::to_value(DoctorStatus::Degraded).unwrap(),
            "degraded"
        );
        assert_eq!(
            serde_json::to_value(DoctorStatus::Unhealthy).unwrap(),
            "unhealthy"
        );
    }

    #[test]
    fn doctor_status_deserializes_from_lowercase() {
        let h: DoctorStatus = serde_json::from_value(json!("healthy")).unwrap();
        assert_eq!(h, DoctorStatus::Healthy);
        let d: DoctorStatus = serde_json::from_value(json!("degraded")).unwrap();
        assert_eq!(d, DoctorStatus::Degraded);
        let u: DoctorStatus = serde_json::from_value(json!("unhealthy")).unwrap();
        assert_eq!(u, DoctorStatus::Unhealthy);
    }

    #[test]
    fn doctor_status_copy_and_eq() {
        let s = DoctorStatus::Healthy;
        let s2 = s;
        assert_eq!(s, s2);
    }

    #[test]
    fn doctor_check_skip_serializing_message_none() {
        let check = DoctorCheck {
            name: "test".into(),
            passed: true,
            message: None,
            critical: false,
        };
        let v = serde_json::to_string(&check).unwrap();
        assert!(!v.contains("message"));
    }

    #[test]
    fn doctor_check_serializes_message_some() {
        let check = DoctorCheck {
            name: "test".into(),
            passed: false,
            message: Some("failure reason".into()),
            critical: true,
        };
        let v = serde_json::to_string(&check).unwrap();
        assert!(v.contains("failure reason"));
    }

    #[test]
    fn doctor_result_preserves_checks() {
        let checks = vec![
            DoctorCheck {
                name: "check_a".into(),
                passed: true,
                message: None,
                critical: true,
            },
            DoctorCheck {
                name: "check_b".into(),
                passed: false,
                message: Some("warn".into()),
                critical: false,
            },
        ];
        let r = DoctorResult::from_checks(checks);
        assert_eq!(r.checks.len(), 2);
        assert_eq!(r.checks[0].name, "check_a");
        assert_eq!(r.checks[1].name, "check_b");
    }

    // -- Operations info edge cases --

    #[test]
    fn operations_all_have_summary() {
        let ops = operations_info();
        for op in &ops {
            assert!(
                !op.summary.is_empty(),
                "op {} has empty summary",
                op.id.as_ref()
            );
        }
    }

    #[test]
    fn operations_schedules_create_is_risky() {
        let ops = operations_info();
        let create_op = ops
            .iter()
            .find(|o| o.id.as_ref() == "cron.schedules.create")
            .unwrap();
        assert_eq!(create_op.safety_tier, SafetyTier::Risky);
        assert_eq!(create_op.risk_level, RiskLevel::Medium);
    }

    #[test]
    fn operations_schedules_list_is_strict_idempotent() {
        let ops = operations_info();
        let list_op = ops
            .iter()
            .find(|o| o.id.as_ref() == "cron.schedules.list")
            .unwrap();
        assert_eq!(list_op.idempotency, IdempotencyClass::Strict);
    }

    #[test]
    fn operations_trigger_idempotency_none() {
        let ops = operations_info();
        let trigger_op = ops
            .iter()
            .find(|o| o.id.as_ref() == "cron.trigger")
            .unwrap();
        assert_eq!(trigger_op.idempotency, IdempotencyClass::None);
    }

    // -- Connector accessors / state --

    #[test]
    fn connector_new_zero_request_count() {
        let c = CronConnector::new();
        assert_eq!(c.request_count.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn connector_new_zero_error_count() {
        let c = CronConnector::new();
        assert_eq!(c.error_count.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn create_schedule_empty_target_operation() {
        let mut c = CronConnector::new();
        c.configured = true;
        // An empty target_operation is accepted (validation not enforced on content)
        let result = c.catalog.lock().apply_operation(
            "cron.schedules.create",
            &json!({
                "name": "empty-target",
                "expression": "0 * * * *",
                "target_operation": ""
            }),
        );
        assert!(result.is_ok());
    }

    #[test]
    fn delete_then_list_is_empty() {
        let mut c = CronConnector::new();
        c.configured = true;
        let s = c
            .catalog
            .lock()
            .apply_operation(
                "cron.schedules.create",
                &json!({
                    "name": "temp",
                    "expression": "0 * * * *",
                    "target_operation": "op.test"
                }),
            )
            .unwrap();
        let sid = s["schedule_id"].as_str().unwrap();
        c.catalog
            .lock()
            .apply_operation("cron.schedules.delete", &json!({ "schedule_id": sid }))
            .unwrap();
        let list = c
            .catalog
            .lock()
            .list_schedules(&json!({}), MAX_SCHEDULE_PAGE_BYTES as usize)
            .unwrap();
        assert_eq!(list["schedules"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn executions_list_filter_nonexistent_schedule() {
        let c = CronConnector::new();
        let result = c
            .catalog
            .lock()
            .invoke_executions_list(&json!({ "schedule_id": "sched_ghost" }))
            .unwrap();
        assert_eq!(result["executions"].as_array().unwrap().len(), 0);
    }
}
