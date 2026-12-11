//! Floo connector implementation.
//!
//! Each operation maps to one documented tool on Floo's hosted MCP server
//! (https://api.getfloo.com/mcp); see https://getfloo.com/docs/guides/mcp.
//! The invoke input object is passed through as the tool's arguments.

use std::sync::OnceLock;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use fcp_manifest::{ConnectorManifest, ManifestApprovalMode, OperationSection};
use fcp_prelude::{
    ApprovalMode, BaseConnector, CapabilityGrant, CapabilityId, CapabilityVerifier, ConnectorId,
    ConnectorMetrics, EventCaps, FcpConnector, FcpError, FcpResult, HandshakeRequest,
    HandshakeResponse, HealthSnapshot, InstanceId, Introspection, InvokeRequest, InvokeResponse,
    OperationId, OperationInfo, SelfCheckReport, SessionId, ShutdownRequest, SimulateRequest,
    SimulateResponse, SubscribeRequest, SubscribeResponse, UnsubscribeRequest,
};
use fcp_sdk::migration::HttpRetryConfig;
use fcp_sdk::{ConnectorRuntime, ConnectorRuntimeConfig};
use reqwest::Url;
use serde::Serialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use tracing::info;

use crate::client::FlooClient;
use crate::types::FlooAuth;

const MANIFEST_TOML: &str = include_str!("../manifest.toml");
const FLOO_ALLOWED_HOSTS: &[&str] = &["api.getfloo.com"];

const OP_ORGS_LIST: &str = "floo.orgs.list";
const OP_APPS_LIST: &str = "floo.apps.list";
const OP_APPS_CREATE: &str = "floo.apps.create";
const OP_APPS_STATUS: &str = "floo.apps.status";
const OP_DEPLOYS_LIST: &str = "floo.deploys.list";
const OP_DEPLOYS_CREATE: &str = "floo.deploys.create";
const OP_DEPLOYS_GET: &str = "floo.deploys.get";
const OP_LOGS_GET: &str = "floo.logs.get";
const OP_ENV_SET: &str = "floo.env.set";
const OP_HEALTH: &str = "floo.health";

const OPERATION_ORDER: &[&str] = &[
    OP_ORGS_LIST,
    OP_APPS_LIST,
    OP_APPS_CREATE,
    OP_APPS_STATUS,
    OP_DEPLOYS_LIST,
    OP_DEPLOYS_CREATE,
    OP_DEPLOYS_GET,
    OP_LOGS_GET,
    OP_ENV_SET,
    OP_HEALTH,
];

const CAP_APPS_READ: &str = "floo.apps.read";
const CAP_APPS_WRITE: &str = "floo.apps.write";
const CAP_DEPLOYS_READ: &str = "floo.deploys.read";
const CAP_DEPLOYS_WRITE: &str = "floo.deploys.write";
const CAP_LOGS_READ: &str = "floo.logs.read";
const CAP_ENV_WRITE: &str = "floo.env.write";

/// Operation -> (capability, MCP tool, replay_safe). `floo.health` has no
/// tool: it probes `tools/list` instead.
fn operation_route(operation: &str) -> Option<(&'static str, Option<&'static str>, bool)> {
    match operation {
        OP_ORGS_LIST => Some((CAP_APPS_READ, Some("list_orgs"), true)),
        OP_APPS_LIST => Some((CAP_APPS_READ, Some("list_apps"), true)),
        OP_APPS_CREATE => Some((CAP_APPS_WRITE, Some("create_app"), false)),
        OP_APPS_STATUS => Some((CAP_APPS_READ, Some("get_app_status"), true)),
        OP_DEPLOYS_LIST => Some((CAP_DEPLOYS_READ, Some("list_deploys"), true)),
        OP_DEPLOYS_CREATE => Some((CAP_DEPLOYS_WRITE, Some("create_deploy"), false)),
        OP_DEPLOYS_GET => Some((CAP_DEPLOYS_READ, Some("get_deploy"), true)),
        OP_LOGS_GET => Some((CAP_LOGS_READ, Some("get_logs"), true)),
        // Setting an env var to a value converges, so a replay is safe.
        OP_ENV_SET => Some((CAP_ENV_WRITE, Some("set_env_var"), true)),
        OP_HEALTH => Some((CAP_APPS_READ, None, true)),
        _ => None,
    }
}

#[derive(Clone, serde::Deserialize)]
pub struct FlooConfig {
    #[serde(default = "default_base_url")]
    pub base_url: String,
    #[serde(flatten)]
    pub auth: FlooAuth,
    #[serde(default)]
    pub retry: HttpRetryConfig,
    #[serde(default = "default_timeout_ms")]
    pub request_timeout_ms: u64,
}
fn default_base_url() -> String {
    "https://api.getfloo.com".into()
}
const fn default_timeout_ms() -> u64 {
    30_000
}

impl std::fmt::Debug for FlooConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FlooConfig")
            .field("base_url", &self.base_url)
            .field("auth", &self.auth)
            .field("retry", &self.retry)
            .field("request_timeout_ms", &self.request_timeout_ms)
            .finish()
    }
}

impl FlooConfig {
    fn validate(&self) -> Result<(), String> {
        if self.base_url.is_empty() {
            return Err("base_url cannot be empty".into());
        }
        Ok(())
    }

    fn from_value(val: serde_json::Value) -> FcpResult<Self> {
        let config: Self = serde_json::from_value(val).map_err(|e| FcpError::InvalidRequest {
            code: 1001,
            message: format!("Invalid configuration: {e}"),
        })?;
        config.validate().map_err(|e| FcpError::InvalidRequest {
            code: 1001,
            message: e,
        })?;
        Ok(config)
    }

    fn provisioning_readiness(&self) -> ProvisioningReadiness {
        let (network_ok, network_message) = base_url_policy(&self.base_url);

        ProvisioningReadiness {
            secret_material_configured: !self.auth.is_secretless(),
            requires_credential_injection: self.auth.is_secretless(),
            network_ok,
            network_message,
            base_url: self.base_url.clone(),
            allowed_hosts: FLOO_ALLOWED_HOSTS.to_vec(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
struct ProvisioningReadiness {
    secret_material_configured: bool,
    requires_credential_injection: bool,
    network_ok: bool,
    network_message: String,
    base_url: String,
    allowed_hosts: Vec<&'static str>,
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum DoctorStatus {
    Healthy,
    Degraded,
    Unhealthy,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorResult {
    pub ready: bool,
    pub status: DoctorStatus,
    pub checks: Vec<DoctorCheck>,
    #[serde(skip_serializing_if = "Option::is_none")]
    provisioning: Option<ProvisioningReadiness>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorCheck {
    name: String,
    passed: bool,
    message: Option<String>,
    critical: bool,
}

impl DoctorResult {
    fn from_checks(checks: Vec<DoctorCheck>, provisioning: Option<ProvisioningReadiness>) -> Self {
        let ready = checks
            .iter()
            .filter(|check| check.critical)
            .all(|check| check.passed);
        let status = if checks.iter().any(|check| check.critical && !check.passed) {
            DoctorStatus::Unhealthy
        } else if checks.iter().any(|check| !check.passed) {
            DoctorStatus::Degraded
        } else {
            DoctorStatus::Healthy
        };
        Self {
            ready,
            status,
            checks,
            provisioning,
        }
    }
}

fn is_local_test_host(host: &str) -> bool {
    host == "localhost" || host == "127.0.0.1" || host.ends_with(".localhost")
}

fn base_url_policy(base_url: &str) -> (bool, String) {
    let parsed = match Url::parse(base_url) {
        Ok(url) => url,
        Err(error) => return (false, format!("base_url must be an absolute URL: {error}")),
    };

    let Some(host) = parsed.host_str() else {
        return (false, "base_url must include a host".into());
    };

    if is_local_test_host(host) {
        return (
            true,
            format!("localhost test endpoint accepted: {base_url}"),
        );
    }

    let mut problems = Vec::new();
    if parsed.scheme() != "https" {
        problems.push(format!("scheme must be https, got {}", parsed.scheme()));
    }
    if !FLOO_ALLOWED_HOSTS.contains(&host) {
        problems.push(format!(
            "host must be one of {FLOO_ALLOWED_HOSTS:?}, got {host}"
        ));
    }

    if problems.is_empty() {
        (true, "Floo production API endpoint accepted".into())
    } else {
        (false, problems.join("; "))
    }
}

#[derive(Debug)]
pub struct FlooConnector {
    base: BaseConnector,
    config: Option<FlooConfig>,
    client: Option<FlooClient>,
    runtime: Option<ConnectorRuntime>,
    started_at: Instant,
    verifier: Option<CapabilityVerifier>,
}

impl FlooConnector {
    #[must_use]
    pub fn new() -> Self {
        Self {
            base: BaseConnector::new(ConnectorId::from_static("fcp.floo")),
            config: None,
            client: None,
            runtime: None,
            started_at: Instant::now(),
            verifier: None,
        }
    }

    #[must_use]
    pub fn instance_id(&self) -> &InstanceId {
        &self.base.instance_id
    }

    fn manifest_hash() -> String {
        let mut h = Sha256::new();
        h.update(MANIFEST_TOML.as_bytes());
        format!("sha256:{}", hex::encode(h.finalize()))
    }

    pub fn doctor(&self) -> DoctorResult {
        let provisioning = self
            .config
            .as_ref()
            .map(FlooConfig::provisioning_readiness);
        let mut checks = Vec::new();
        checks.push(DoctorCheck {
            name: "configuration".into(),
            passed: self.config.is_some(),
            message: if self.config.is_some() {
                None
            } else {
                Some("Not configured; run configure first".into())
            },
            critical: true,
        });
        checks.push(DoctorCheck {
            name: "client_initialized".into(),
            passed: self.client.is_some(),
            message: if self.client.is_some() {
                None
            } else {
                Some("HTTP client not initialized; re-run configure".into())
            },
            critical: true,
        });
        checks.push(DoctorCheck {
            name: "runtime_initialized".into(),
            passed: self.runtime.is_some(),
            message: if self.runtime.is_some() {
                None
            } else {
                Some("ConnectorRuntime not initialized; re-run configure".into())
            },
            critical: true,
        });
        if let Some(readiness) = &provisioning {
            checks.push(DoctorCheck {
                name: "network_constraints".into(),
                passed: readiness.network_ok,
                message: Some(readiness.network_message.clone()),
                critical: true,
            });
            checks.push(DoctorCheck {
                name: "secret_material".into(),
                passed: readiness.secret_material_configured,
                message: Some(if readiness.secret_material_configured {
                    "API key configured".into()
                } else {
                    "API key omitted; inject at runtime".into()
                }),
                critical: false,
            });
        }
        DoctorResult::from_checks(checks, provisioning)
    }
}

impl Default for FlooConnector {
    fn default() -> Self {
        Self::new()
    }
}

fn operations_info() -> Vec<OperationInfo> {
    static OPERATIONS: OnceLock<Vec<OperationInfo>> = OnceLock::new();
    OPERATIONS
        .get_or_init(|| {
            ordered_manifest_operations()
                .into_iter()
                .map(|(id, operation)| operation_info_from_manifest(id, &operation))
                .collect()
        })
        .clone()
}

fn ordered_manifest_operations() -> Vec<(String, OperationSection)> {
    let manifest =
        ConnectorManifest::parse_str(MANIFEST_TOML).expect("embedded Floo manifest should parse");
    let mut operations: Vec<_> = manifest.provides.operations.into_iter().collect();
    operations.sort_by(|(left, _), (right, _)| {
        let left_index = operation_order(left);
        let right_index = operation_order(right);
        left_index.cmp(&right_index).then_with(|| left.cmp(right))
    });
    operations
}

fn operation_order(operation_id: &str) -> usize {
    OPERATION_ORDER
        .iter()
        .position(|known_id| *known_id == operation_id)
        .unwrap_or(OPERATION_ORDER.len())
}

fn approval_mode_from_manifest(mode: ManifestApprovalMode) -> Option<ApprovalMode> {
    match mode {
        ManifestApprovalMode::None => None,
        other => Some(ApprovalMode::from(other)),
    }
}

fn operation_info_from_manifest(id: String, operation: &OperationSection) -> OperationInfo {
    let description = operation.description.clone();
    OperationInfo {
        id: OperationId::new(id).expect("manifest operation id should be canonical"),
        summary: description.clone(),
        description: Some(description),
        input_schema: operation.input_schema.clone(),
        output_schema: operation.output_schema.clone(),
        capability: operation.capability.clone(),
        risk_level: operation.risk_level,
        safety_tier: operation.safety_tier,
        idempotency: operation.idempotency,
        ai_hints: operation.ai_hints.clone(),
        rate_limit: operation
            .rate_limit
            .as_ref()
            .map(|rate_limit| rate_limit.0.clone()),
        requires_approval: approval_mode_from_manifest(operation.requires_approval),
    }
}

fcp_core::impl_fcp_sealed!(FlooConnector);

#[async_trait]
impl FcpConnector for FlooConnector {
    fn id(&self) -> &ConnectorId {
        &self.base.id
    }

    async fn configure(&mut self, config: serde_json::Value) -> FcpResult<()> {
        let cfg = FlooConfig::from_value(config)?;
        self.runtime = Some(ConnectorRuntime::new(
            ConnectorRuntimeConfig::default()
                .with_request_timeout(Duration::from_millis(cfg.request_timeout_ms)),
        ));
        let client = FlooClient::new(&cfg.base_url, cfg.auth.clone(), cfg.retry.clone())
            .map_err(|e| FcpError::Internal {
                message: format!("Client init: {e}"),
            })?;
        self.client = Some(client);
        self.config = Some(cfg);
        self.verifier = None;
        self.base.set_configured(true);
        self.base.set_handshaken(false);
        info!(event = "floo.configure", "Configured Floo connector");
        Ok(())
    }

    async fn handshake(&mut self, req: HandshakeRequest) -> FcpResult<HandshakeResponse> {
        self.base.set_handshaken(true);
        self.verifier = Some(CapabilityVerifier::new(
            req.host_public_key,
            req.zone.clone(),
            self.base.instance_id.clone(),
        ));
        let caps = req
            .capabilities_requested
            .into_iter()
            .map(|c| CapabilityGrant {
                capability: c,
                operation: None,
            })
            .collect();
        Ok(HandshakeResponse {
            status: "accepted".into(),
            capabilities_granted: caps,
            session_id: SessionId::new(),
            manifest_hash: Self::manifest_hash(),
            nonce: req.nonce,
            event_caps: Some(EventCaps {
                streaming: false,
                replay: false,
                min_buffer_events: 0,
                requires_ack: false,
            }),
            auth_caps: None,
            op_catalog_hash: None,
        })
    }

    async fn health(&self) -> HealthSnapshot {
        let provisioning = self
            .config
            .as_ref()
            .map(FlooConfig::provisioning_readiness);
        let mut snap = match &provisioning {
            Some(readiness) if !readiness.network_ok => {
                HealthSnapshot::error("network constraints invalid")
            }
            Some(readiness) if readiness.requires_credential_injection => {
                HealthSnapshot::degraded("credential injection required")
            }
            Some(_) => HealthSnapshot::ready(),
            None => HealthSnapshot::degraded("not configured"),
        };
        snap.uptime_ms = u64::try_from(self.started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
        snap.details = Some(json!({
            "configured": self.config.is_some(),
            "handshaken": self.base.handshaken.load(Ordering::Acquire),
            "manifest_hash": Self::manifest_hash(),
        }));
        snap
    }

    async fn self_check(&self) -> FcpResult<SelfCheckReport> {
        let Some(config) = &self.config else {
            return Ok(SelfCheckReport::degraded(
                "not_configured",
                "Connector is not configured",
            ));
        };
        let provisioning = config.provisioning_readiness();

        if !provisioning.network_ok {
            return Ok(SelfCheckReport::failed(
                "network_constraints_invalid",
                provisioning.network_message.clone(),
            ));
        }

        let Some(client) = &self.client else {
            return Ok(SelfCheckReport::failed(
                "client_missing",
                "HTTP client not initialized",
            ));
        };
        let Some(runtime) = &self.runtime else {
            return Ok(SelfCheckReport::failed(
                "runtime_missing",
                "ConnectorRuntime not initialized",
            ));
        };

        if provisioning.requires_credential_injection {
            return Ok(SelfCheckReport::degraded(
                "credential_injection_required",
                "API key omitted; inject at runtime",
            ));
        }

        let report = match client.list_tools(runtime).await {
            Ok(_tools) => SelfCheckReport::ok(),
            Err(error) if error.is_retryable() => {
                SelfCheckReport::degraded("self_check_retryable", error.to_string())
            }
            Err(error) => SelfCheckReport::failed("self_check_failed", error.to_string()),
        };
        Ok(report)
    }

    async fn simulate(&self, req: SimulateRequest) -> FcpResult<SimulateResponse> {
        Ok(SimulateResponse::allowed(req.id))
    }

    fn metrics(&self) -> ConnectorMetrics {
        self.base.metrics()
    }

    async fn shutdown(&mut self, _req: ShutdownRequest) -> FcpResult<()> {
        if let Some(runtime) = &self.runtime {
            runtime.shutdown();
        }
        self.runtime = None;
        self.client = None;
        self.config = None;
        self.verifier = None;
        self.base.set_configured(false);
        self.base.set_handshaken(false);
        Ok(())
    }

    fn introspect(&self) -> Introspection {
        Introspection {
            operations: operations_info(),
            events: Vec::new(),
            resource_types: Vec::new(),
            auth_caps: None,
            event_caps: Some(EventCaps {
                streaming: false,
                replay: false,
                min_buffer_events: 0,
                requires_ack: false,
            }),
        }
    }

    async fn invoke(&self, req: InvokeRequest) -> FcpResult<InvokeResponse> {
        let result = self.invoke_inner(req).await;
        self.base.record_request(result.is_ok());
        result
    }

    async fn subscribe(&self, _req: SubscribeRequest) -> FcpResult<SubscribeResponse> {
        Err(FcpError::StreamingNotSupported)
    }
    async fn unsubscribe(&self, _req: UnsubscribeRequest) -> FcpResult<()> {
        Err(FcpError::StreamingNotSupported)
    }
}

impl FlooConnector {
    async fn invoke_inner(&self, req: InvokeRequest) -> FcpResult<InvokeResponse> {
        self.base.check_ready()?;
        let operation = req.operation.as_str();
        let Some((capability, tool, replay_safe)) = operation_route(operation) else {
            return Err(FcpError::InvalidRequest {
                code: 1004,
                message: format!("Unknown operation: {operation}"),
            });
        };
        if let Some(verifier) = &self.verifier {
            let cap = CapabilityId::from_static(capability);
            let _bound = verifier.verify_bound(req.capability_token, &cap, &req.operation, &[])?;
        } else {
            return Err(FcpError::Internal {
                message: "connector ready state missing capability verifier".into(),
            });
        }

        let runtime = self.runtime.as_ref().ok_or_else(|| FcpError::Internal {
            message: "connector ready state missing runtime".into(),
        })?;
        let client = self.client.as_ref().ok_or_else(|| FcpError::Internal {
            message: "connector ready state missing Floo client".into(),
        })?;

        let output = match tool {
            Some(tool) => {
                let arguments = if req.input.is_object() {
                    req.input.clone()
                } else if req.input.is_null() {
                    json!({})
                } else {
                    return Err(FcpError::InvalidRequest {
                        code: 1005,
                        message: "input must be an object of tool arguments".into(),
                    });
                };
                client
                    .call_tool(runtime, tool, &arguments, replay_safe)
                    .await
                    .map_err(|e| e.to_fcp_error())?
            }
            None => {
                let tools = client
                    .list_tools(runtime)
                    .await
                    .map_err(|e| e.to_fcp_error())?;
                let tool_count = tools
                    .get("tools")
                    .and_then(serde_json::Value::as_array)
                    .map_or(0, Vec::len);
                json!({"healthy": true, "tool_count": tool_count})
            }
        };

        Ok(InvokeResponse::ok(req.id, output))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fcp_prelude::{RiskLevel, SafetyTier};

    #[test]
    fn connector_id() {
        let c = FlooConnector::new();
        assert_eq!(c.id().as_str(), "fcp.floo");
    }

    #[test]
    fn default_matches_new() {
        let c1 = FlooConnector::new();
        let c2 = FlooConnector::default();
        assert_eq!(c1.id(), c2.id());
    }

    #[test]
    fn operations_info_count() {
        let ops = operations_info();
        assert_eq!(ops.len(), OPERATION_ORDER.len());
    }

    #[test]
    fn operations_contain_expected_ids() {
        let ops = operations_info();
        let ids: Vec<&str> = ops.iter().map(|o| o.id.as_ref()).collect();
        assert_eq!(ids, OPERATION_ORDER);
    }

    #[test]
    fn every_operation_has_a_route() {
        for operation in OPERATION_ORDER {
            assert!(operation_route(operation).is_some(), "{operation}");
        }
        assert!(operation_route("floo.nope").is_none());
    }

    #[test]
    fn writes_are_not_replay_safe() {
        assert!(!operation_route(OP_APPS_CREATE).unwrap().2);
        assert!(!operation_route(OP_DEPLOYS_CREATE).unwrap().2);
        assert!(operation_route(OP_APPS_LIST).unwrap().2);
    }

    #[test]
    fn apps_list_is_safe() {
        let ops = operations_info();
        let op = ops.iter().find(|o| o.id.as_str() == OP_APPS_LIST).unwrap();
        assert_eq!(op.safety_tier, SafetyTier::Safe);
        assert_eq!(op.risk_level, RiskLevel::Low);
    }

    #[test]
    fn base_url_policy_accepts_production_and_localhost() {
        assert!(base_url_policy("https://api.getfloo.com").0);
        assert!(base_url_policy("http://127.0.0.1:8080").0);
        assert!(!base_url_policy("https://example.com").0);
        assert!(!base_url_policy("http://api.getfloo.com").0);
    }
}
