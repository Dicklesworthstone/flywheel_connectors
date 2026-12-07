//! `Apple Notes` connector implementation.

use std::time::Instant;

use async_trait::async_trait;
use fcp_prelude::{
    AgentHint, ApprovalMode, BaseConnector, CapabilityGrant, CapabilityId, CapabilityVerifier,
    ConnectorId, ConnectorMetrics, EventCaps, FcpError, FcpResult, HandshakeRequest,
    HandshakeResponse, HealthSnapshot, IdempotencyClass, Introspection, InvokeRequest,
    InvokeResponse, OperationId, OperationInfo, RiskLevel, SafetyTier, SelfCheckReport, SessionId,
    ShutdownRequest, SimulateRequest, SimulateResponse, SubscribeRequest, SubscribeResponse,
    UnsubscribeRequest,
};
use fcp_sdk::prelude::*;
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::client::AppleNotesClient;
use crate::types::AppleNotesConfig;

const MANIFEST_TOML: &str = include_str!("../manifest.toml");
const CAP_READ: &str = "apple_notes.read";
const CAP_WRITE: &str = "apple_notes.write";
const OP_HEALTH: &str = "apple_notes.health";
const OP_LIST_NOTES: &str = "apple_notes.list_notes";
const OP_SEARCH_NOTES: &str = "apple_notes.search_notes";
const OP_GET_NOTE: &str = "apple_notes.get_note";
const OP_CREATE_NOTE: &str = "apple_notes.create_note";

#[derive(Debug, Clone, serde::Serialize)]
pub struct DoctorCheck {
    name: String,
    passed: bool,
    message: String,
    critical: bool,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct DoctorResult {
    passed: bool,
    checks: Vec<DoctorCheck>,
}

impl DoctorResult {
    fn new(checks: Vec<DoctorCheck>) -> Self {
        let passed = checks.iter().all(|check| !check.critical || check.passed);
        Self { passed, checks }
    }
}

#[derive(Debug)]
pub struct AppleNotesConnector {
    base: BaseConnector,
    config: Option<AppleNotesConfig>,
    client: Option<AppleNotesClient>,
    started_at: Instant,
    verifier: Option<CapabilityVerifier>,
}

impl AppleNotesConnector {
    #[must_use]
    pub fn new() -> Self {
        Self {
            base: BaseConnector::new(ConnectorId::from_static("fcp.apple-notes")),
            config: None,
            client: None,
            started_at: Instant::now(),
            verifier: None,
        }
    }

    fn manifest_hash() -> String {
        let mut hasher = Sha256::new();
        hasher.update(MANIFEST_TOML.as_bytes());
        format!("sha256:{}", hex::encode(hasher.finalize()))
    }

    pub fn doctor(&self) -> DoctorResult {
        DoctorResult::new(vec![
            DoctorCheck {
                name: "platform".into(),
                passed: std::env::consts::OS == "macos",
                message: format!("Detected OS: {}", std::env::consts::OS),
                critical: true,
            },
            DoctorCheck {
                name: "configured".into(),
                passed: self.client.is_some(),
                message: if self.client.is_some() {
                    "Configuration loaded".into()
                } else {
                    "Connector is not configured".into()
                },
                critical: true,
            },
        ])
    }

    #[must_use]
    pub fn operations_info() -> Vec<OperationInfo> {
        vec![
            OperationInfo {
                id: OperationId::from_static(OP_HEALTH),
                summary: "Report Apple Notes health".into(),
                description: Some("Report platform support and connector configuration.".into()),
                input_schema: json!({ "type": "object", "properties": {} }),
                output_schema: json!({
                    "type": "object",
                    "properties": {
                        "status": { "type": "string" },
                        "automation_access": { "type": "string" },
                        "platform": { "type": "string" },
                        "manifest_hash": { "type": "string" }
                    }
                }),
                capability: CapabilityId::from_static(CAP_READ),
                risk_level: RiskLevel::Low,
                safety_tier: SafetyTier::Safe,
                idempotency: IdempotencyClass::Strict,
                ai_hints: AgentHint {
                    when_to_use:
                        "Use this before Apple Notes operations on a new macOS host or when diagnosing a failed Notes automation request."
                            .into(),
                    common_mistakes: vec![
                        "Treating connector health as proof that Notes.app Automation permission has already been granted."
                            .into(),
                        "Running this on a non-macOS host and treating the platform failure as a note-data problem."
                            .into(),
                    ],
                    examples: vec!["{\"check\":\"platform-and-configuration\"}".into()],
                    related: vec![CapabilityId::from_static(OP_LIST_NOTES)],
                },
                rate_limit: None,
                requires_approval: Some(ApprovalMode::None),
            },
            OperationInfo {
                id: OperationId::from_static(OP_LIST_NOTES),
                summary: "List note summaries".into(),
                description: Some("List note summaries, optionally scoped to a folder.".into()),
                input_schema: json!({
                    "type": "object",
                    "not": { "required": ["folder", "folder_id"] },
                    "properties": {
                        "folder": { "type": "string", "minLength": 1 },
                        "folder_id": { "type": "string", "minLength": 1 }
                    }
                }),
                output_schema: json!({
                    "type": "object",
                    "properties": {
                        "folders": {
                            "type": "array",
                            "items": {
                                "type": "object",
                                "properties": {
                                    "id": { "type": "string" },
                                    "resource_uri": { "type": "string" },
                                    "name": { "type": "string" },
                                    "account_id": { "type": "string" },
                                    "account": { "type": "string" }
                                }
                            }
                        },
                        "notes": {
                            "type": "array",
                            "items": {
                                "type": "object",
                                "properties": {
                                    "id": { "type": "string" },
                                    "resource_uri": { "type": "string" },
                                    "title": { "type": "string" },
                                    "folder": { "type": "string" },
                                    "folder_id": { "type": "string" },
                                    "folder_resource_uri": { "type": "string" }
                                }
                            }
                        }
                    }
                }),
                capability: CapabilityId::from_static(CAP_READ),
                risk_level: RiskLevel::Low,
                safety_tier: SafetyTier::Safe,
                idempotency: IdempotencyClass::Strict,
                ai_hints: AgentHint {
                    when_to_use:
                        "List notes and folders, including empty folders. Select a folder by its account and stable id before creating a note."
                            .into(),
                    common_mistakes: vec![
                        "Assuming summaries include full note bodies; use apple_notes.get_note after selecting a note identifier."
                            .into(),
                        "Using a display folder name that does not exist in the local Notes app and treating the empty result as global absence."
                            .into(),
                    ],
                    examples: vec!["{\"folder\":\"Project Plans\"}".into()],
                    related: vec![CapabilityId::from_static(OP_GET_NOTE)],
                },
                rate_limit: None,
                requires_approval: Some(ApprovalMode::None),
            },
            OperationInfo {
                id: OperationId::from_static(OP_SEARCH_NOTES),
                summary: "Search note summaries".into(),
                description: Some("Search notes by substring match over title/body.".into()),
                input_schema: json!({
                    "type": "object",
                    "required": ["query"],
                    "properties": {
                        "query": { "type": "string" }
                    }
                }),
                output_schema: json!({
                    "type": "object",
                    "properties": {
                        "notes": {
                            "type": "array",
                            "items": {
                                "type": "object",
                                "properties": {
                                    "id": { "type": "string" },
                                    "resource_uri": { "type": "string" },
                                    "title": { "type": "string" },
                                    "folder": { "type": "string" },
                                    "folder_id": { "type": "string" },
                                    "folder_resource_uri": { "type": "string" }
                                }
                            }
                        }
                    }
                }),
                capability: CapabilityId::from_static(CAP_READ),
                risk_level: RiskLevel::Low,
                safety_tier: SafetyTier::Safe,
                idempotency: IdempotencyClass::Strict,
                ai_hints: AgentHint {
                    when_to_use:
                        "Use this when the user gives a keyword, topic, or phrase and the agent needs candidate Apple Notes before reading one."
                            .into(),
                    common_mistakes: vec![
                        "Sending an empty or whitespace query; the connector rejects empty search text."
                            .into(),
                        "Assuming substring search has semantic ranking; inspect candidate titles and folders before acting on a result."
                            .into(),
                    ],
                    examples: vec!["{\"query\":\"release checklist\"}".into()],
                    related: vec![CapabilityId::from_static(OP_GET_NOTE)],
                },
                rate_limit: None,
                requires_approval: Some(ApprovalMode::None),
            },
            OperationInfo {
                id: OperationId::from_static(OP_GET_NOTE),
                summary: "Get one note".into(),
                description: Some("Fetch one note by note identifier.".into()),
                input_schema: json!({
                    "type": "object",
                    "required": ["note_id"],
                    "properties": {
                        "note_id": { "type": "string", "minLength": 1 }
                    }
                }),
                output_schema: json!({
                    "type": "object",
                    "properties": {
                        "id": { "type": "string" },
                        "resource_uri": { "type": "string" },
                        "title": { "type": "string" },
                        "folder": { "type": "string" },
                        "folder_id": { "type": "string" },
                        "folder_resource_uri": { "type": "string" },
                        "body": { "type": "string" }
                    }
                }),
                capability: CapabilityId::from_static(CAP_READ),
                risk_level: RiskLevel::Low,
                safety_tier: SafetyTier::Safe,
                idempotency: IdempotencyClass::Strict,
                ai_hints: AgentHint {
                    when_to_use:
                        "Use this after list_notes or search_notes returns a note identifier and the agent needs the full note body."
                            .into(),
                    common_mistakes: vec![
                        "Passing a note title instead of the stable note identifier returned by list_notes or search_notes."
                            .into(),
                        "Logging or forwarding the returned body without considering that Apple Notes content may be private user data."
                            .into(),
                    ],
                    examples: vec!["{\"note_id\":\"x-coredata://...\"}".into()],
                    related: vec![CapabilityId::from_static(OP_LIST_NOTES)],
                },
                rate_limit: None,
                requires_approval: Some(ApprovalMode::None),
            },
            OperationInfo {
                id: OperationId::from_static(OP_CREATE_NOTE),
                summary: "Create a note".into(),
                description: Some("Create a new note in the default or requested folder.".into()),
                input_schema: json!({
                    "type": "object",
                    "not": { "required": ["folder", "folder_id"] },
                    "required": ["title", "body"],
                    "properties": {
                        "title": { "type": "string" },
                        "body": { "type": "string" },
                        "folder": { "type": "string", "minLength": 1 },
                        "folder_id": { "type": "string", "minLength": 1 }
                    }
                }),
                output_schema: json!({
                    "type": "object",
                    "properties": {
                        "id": { "type": "string" },
                        "resource_uri": { "type": "string" },
                        "title": { "type": "string" },
                        "folder": { "type": "string" },
                        "folder_id": { "type": "string" },
                        "folder_resource_uri": { "type": "string" }
                    }
                }),
                capability: CapabilityId::from_static(CAP_WRITE),
                risk_level: RiskLevel::Medium,
                safety_tier: SafetyTier::Risky,
                idempotency: IdempotencyClass::None,
                ai_hints: AgentHint {
                    when_to_use:
                        "Use this when the user explicitly wants a new Apple Notes note created from agent-generated or user-provided content."
                            .into(),
                    common_mistakes: vec![
                        "Creating notes without policy approval or clear user intent; this is a write operation in the owner/private zone."
                            .into(),
                        "Using an empty title; the connector rejects blank note titles.".into(),
                        "Embedding secrets or access tokens in example or audit payloads.".into(),
                    ],
                    examples: vec![
                        "{\"title\":\"Release checklist\",\"body\":\"- Review conformance logs\\n- Confirm rollback plan\",\"folder\":\"Project Plans\"}"
                            .into(),
                    ],
                    related: vec![CapabilityId::from_static(OP_LIST_NOTES)],
                },
                rate_limit: None,
                requires_approval: Some(ApprovalMode::Policy),
            },
        ]
    }

    fn invoke_inner(&self, req: InvokeRequest) -> FcpResult<InvokeResponse> {
        let started = Instant::now();
        self.base.check_ready()?;
        let verifier = self.verifier.as_ref().ok_or(FcpError::NotHandshaken)?;
        let required_cap = required_capability(req.operation.as_str())?;
        let resources = operation_resources(req.operation.as_str(), &req.input)?;
        verifier.verify_bound(req.capability_token, &required_cap, &req.operation, &resources)?;
        let client = self
            .client
            .as_ref()
            .ok_or(FcpError::NotConfigured)?
            .for_invocation(started, req.deadline_ms)
            .map_err(|error| error.to_fcp_error())?;
        let output = match req.operation.as_str() {
            OP_HEALTH => json!({
                "status": if cfg!(target_os = "macos") { "ok" } else { "unsupported_platform" },
                "platform": std::env::consts::OS,
                "automation_access": "unchecked",
                "manifest_hash": Self::manifest_hash(),
            }),
            OP_LIST_NOTES => {
                let (folder, folder_id) = folder_selector(&req.input)?;
                client
                    .list_notes_in(folder, folder_id)
                    .map_err(|error| error.to_fcp_error())?
            }
            OP_SEARCH_NOTES => {
                let query = req
                    .input
                    .get("query")
                    .and_then(|value| value.as_str())
                    .ok_or_else(|| FcpError::InvalidRequest {
                        code: 1005,
                        message: "Missing query".into(),
                    })?;
                client
                    .search_notes(query)
                    .map_err(|error| error.to_fcp_error())?
            }
            OP_GET_NOTE => {
                let note_id = note_id(&req.input)?;
                client
                    .get_note(note_id)
                    .map_err(|error| error.to_fcp_error())?
            }
            OP_CREATE_NOTE => {
                let title = req
                    .input
                    .get("title")
                    .and_then(|value| value.as_str())
                    .ok_or_else(|| FcpError::InvalidRequest {
                        code: 1005,
                        message: "Missing title".into(),
                    })?;
                let body = req
                    .input
                    .get("body")
                    .and_then(|value| value.as_str())
                    .ok_or_else(|| FcpError::InvalidRequest {
                        code: 1005,
                        message: "Missing body".into(),
                    })?;
                let (folder, folder_id) = folder_selector(&req.input)?;
                client
                    .create_note_in(title, body, folder, folder_id)
                    .map_err(|error| error.to_fcp_error())?
            }
            operation => {
                return Err(FcpError::InvalidRequest {
                    code: 1004,
                    message: format!("Unknown operation: {operation}"),
                });
            }
        };
        client
            .check_deadline(req.operation.as_str() != OP_HEALTH)
            .map_err(|error| error.to_fcp_error())?;
        Ok(InvokeResponse::ok(req.id, output))
    }
}

impl Default for AppleNotesConnector {
    fn default() -> Self {
        Self::new()
    }
}

fcp_core::impl_fcp_sealed!(AppleNotesConnector);

#[async_trait]
impl FcpConnector for AppleNotesConnector {
    fn id(&self) -> &ConnectorId {
        &self.base.id
    }

    async fn configure(&mut self, config: serde_json::Value) -> FcpResult<()> {
        let config = AppleNotesConfig::from_value(config)?;
        let client =
            AppleNotesClient::from_config(&config).map_err(|error| error.to_fcp_error())?;
        self.config = Some(config);
        self.client = Some(client);
        self.base.set_configured(true);
        self.base.set_handshaken(false);
        self.verifier = None;
        Ok(())
    }

    async fn handshake(&mut self, req: HandshakeRequest) -> FcpResult<HandshakeResponse> {
        let HandshakeRequest {
            host_public_key,
            zone,
            capabilities_requested,
            nonce,
            requested_instance_id,
            ..
        } = req;
        if let Some(requested_instance_id) = requested_instance_id {
            self.base.instance_id = requested_instance_id;
        }
        self.base.set_handshaken(true);
        self.verifier = Some(CapabilityVerifier::new(
            host_public_key,
            zone,
            self.base.instance_id.clone(),
        ));
        Ok(HandshakeResponse {
            status: "accepted".into(),
            capabilities_granted: granted_capabilities(capabilities_requested),
            session_id: SessionId::new(),
            manifest_hash: Self::manifest_hash(),
            nonce,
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
        let mut snapshot = if self.client.is_none() {
            HealthSnapshot::degraded("not configured")
        } else if cfg!(target_os = "macos") {
            HealthSnapshot::ready()
        } else {
            HealthSnapshot::degraded("requires macOS")
        };
        snapshot.uptime_ms =
            u64::try_from(self.started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
        snapshot.details = Some(json!({
            "configured": self.client.is_some(),
            "platform": std::env::consts::OS,
            "manifest_hash": Self::manifest_hash(),
        }));
        snapshot
    }

    async fn self_check(&self) -> FcpResult<SelfCheckReport> {
        let Some(client) = &self.client else {
            return Ok(SelfCheckReport::degraded(
                "not_configured",
                "Connector is not configured",
            ));
        };
        if std::env::consts::OS != "macos" {
            return Ok(SelfCheckReport::failed(
                "unsupported_platform",
                "Apple Notes connector requires macOS",
            ));
        }
        if client.check_automation_access().is_err() {
            return Ok(SelfCheckReport::failed(
                "automation_unavailable",
                "Could not read Notes using osascript. Check app availability and Automation permission for the connector process.",
            ));
        }
        Ok(SelfCheckReport {
            details: Some(json!({
                "platform": std::env::consts::OS,
                "automation_access": "verified",
                "automation_permission_hint": "Grant Automation access to Notes.app if prompted",
            })),
            ..SelfCheckReport::ok()
        })
    }

    fn metrics(&self) -> ConnectorMetrics {
        self.base.metrics()
    }

    async fn shutdown(&mut self, _req: ShutdownRequest) -> FcpResult<()> {
        self.config = None;
        self.client = None;
        self.verifier = None;
        self.base.set_handshaken(false);
        self.base.set_configured(false);
        Ok(())
    }

    fn introspect(&self) -> Introspection {
        Introspection {
            operations: Self::operations_info(),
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
        let result = self.invoke_inner(req);
        self.base.record_request(result.is_ok());
        result
    }

    async fn simulate(&self, req: SimulateRequest) -> FcpResult<SimulateResponse> {
        let capability = match required_capability(req.operation.as_str()) {
            Ok(capability) => capability,
            Err(error) => {
                return Ok(SimulateResponse::denied(
                    req.id,
                    error.to_string(),
                    error.error_code(),
                ));
            }
        };
        if self.client.is_none() {
            return Ok(SimulateResponse::denied(
                req.id,
                "Connector is not configured",
                FcpError::NotConfigured.error_code(),
            ));
        }
        let Some(verifier) = self.verifier.as_ref() else {
            return Ok(SimulateResponse::denied(
                req.id,
                "Connector handshake not completed",
                FcpError::NotHandshaken.error_code(),
            ));
        };
        let resources = match operation_resources(req.operation.as_str(), &req.input) {
            Ok(resources) => resources,
            Err(error) => return Ok(SimulateResponse::denied(req.id, error.to_string(), error.error_code())),
        };
        if let Err(error) =
            verifier.verify_bound(req.capability_token, &capability, &req.operation, &resources)
        {
            let mut response =
                SimulateResponse::denied(req.id, error.to_string(), error.error_code());
            if error.error_code() == "FCP-3001" {
                response =
                    response.with_missing_capabilities(vec![capability.as_str().to_string()]);
            }
            return Ok(response);
        }
        if req.check_availability
            && req.operation.as_str() != OP_HEALTH
            && !cfg!(target_os = "macos")
        {
            let error = FcpError::ConnectorUnavailable {
                code: 5001,
                message: "Apple Notes connector requires macOS".into(),
            };
            return Ok(SimulateResponse::denied(req.id, error.to_string(), error.error_code()));
        }
        Ok(SimulateResponse::allowed(req.id))
    }

    async fn subscribe(&self, _req: SubscribeRequest) -> FcpResult<SubscribeResponse> {
        Err(FcpError::StreamingNotSupported)
    }

    async fn unsubscribe(&self, _req: UnsubscribeRequest) -> FcpResult<()> {
        Err(FcpError::StreamingNotSupported)
    }
}

fn note_id(input: &serde_json::Value) -> FcpResult<&str> {
    input.get("note_id").and_then(serde_json::Value::as_str)
        .filter(|id| !id.trim().is_empty())
        .ok_or_else(|| FcpError::InvalidRequest {
            code: 1005,
            message: "A nonempty note_id is required".into(),
        })
}

fn operation_resources(operation: &str, input: &serde_json::Value) -> FcpResult<Vec<String>> {
    match operation {
        OP_GET_NOTE => Ok(vec![crate::client::note_resource_uri(note_id(input)?)]),
        OP_CREATE_NOTE => {
            let (_, id) = folder_selector(input)?;
            Ok(id.map(crate::client::folder_resource_uri).into_iter().collect())
        }
        OP_LIST_NOTES => {
            // A folder inventory can contain notes subject to a separate deny rule.
            folder_selector(input)?;
            Ok(Vec::new())
        }
        _ => Ok(Vec::new()),
    }
}

fn folder_selector(input: &serde_json::Value) -> FcpResult<(Option<&str>, Option<&str>)> {
    let invalid = || FcpError::InvalidRequest {
        code: 1005,
        message: "Select a folder using one nonempty folder or folder_id".into(),
    };
    match (input.get("folder"), input.get("folder_id")) {
        (None, None) => Ok((None, None)),
        (Some(value), None) => value.as_str().filter(|s| !s.trim().is_empty())
            .map(|name| (Some(name), None)).ok_or_else(invalid),
        (None, Some(value)) => value.as_str().filter(|s| !s.trim().is_empty())
            .map(|id| (None, Some(id))).ok_or_else(invalid),
        (Some(_), Some(_)) => Err(invalid()),
    }
}

fn required_capability(operation: &str) -> FcpResult<CapabilityId> {
    match operation {
        OP_HEALTH | OP_LIST_NOTES | OP_SEARCH_NOTES | OP_GET_NOTE => {
            Ok(CapabilityId::from_static(CAP_READ))
        }
        OP_CREATE_NOTE => Ok(CapabilityId::from_static(CAP_WRITE)),
        _ => Err(FcpError::InvalidRequest {
            code: 1004,
            message: format!("Unknown operation: {operation}"),
        }),
    }
}

fn granted_capabilities(requested: Vec<CapabilityId>) -> Vec<CapabilityGrant> {
    requested
        .into_iter()
        .filter(|capability| matches!(capability.as_str(), CAP_READ | CAP_WRITE))
        .map(|capability| CapabilityGrant {
            capability,
            operation: None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use chrono::{Duration as ChronoDuration, Utc};
    use fcp_crypto::{cose::CapabilityTokenBuilder, ed25519::Ed25519SigningKey};
    use fcp_prelude::{CapabilityConstraints, CapabilityToken, RequestId, ZoneId};

    use super::*;

    fn handshake_request(host_public_key: [u8; 32]) -> HandshakeRequest {
        HandshakeRequest {
            protocol_version: "2.0.0".into(),
            zone: ZoneId::private(),
            zone_dir: None,
            host_public_key,
            nonce: [32u8; 32],
            capabilities_requested: vec![
                CapabilityId::from_static(CAP_READ),
                CapabilityId::from_static(CAP_WRITE),
            ],
            host: None,
            transport_caps: None,
            requested_instance_id: None,
        }
    }

    fn test_constraints_cbor() -> Vec<u8> {
        let constraints = CapabilityConstraints {
            resource_allow: vec!["*".into()],
            ..Default::default()
        };
        let mut cbor = Vec::new();
        ciborium::into_writer(&constraints, &mut cbor).expect("serialize constraints");
        cbor
    }

    fn capability_token(
        signing_key: &Ed25519SigningKey,
        instance_id: &str,
        capability: &'static str,
        operation: &'static str,
    ) -> CapabilityToken {
        let now = Utc::now();
        let raw = CapabilityTokenBuilder::new()
            .capability_id(capability)
            .zone_id("z:private")
            .target_instance(instance_id)
            .principal("user:test")
            .operations(&[operation])
            .issuer("node:test")
            .validity(now, now + ChronoDuration::hours(1))
            .try_constraints_cbor(&test_constraints_cbor())
            .expect("constraints CBOR should validate")
            .sign(signing_key)
            .expect("token should sign");
        CapabilityToken::from_raw(raw)
    }

    #[test]
    fn folder_ids_are_discoverable_and_cannot_fall_back_to_a_name() {
        let operations = AppleNotesConnector::operations_info();
        for id in [OP_LIST_NOTES, OP_CREATE_NOTE] {
            let operation = operations.iter().find(|op| op.id.as_str() == id).unwrap();
            assert_eq!(operation.input_schema["properties"]["folder_id"]["type"], "string");
        }
        assert_eq!(folder_selector(&json!({"folder_id":"F2"})).unwrap(), (None, Some("F2")));
        assert!(folder_selector(&json!({"folder_id":"F2", "folder":"Notes"})).is_err());
        assert!(folder_selector(&json!({"folder_id":null})).is_err());
    }

    #[test]
    fn operations_catalog_contains_expected_entries() {
        let operations = AppleNotesConnector::operations_info();
        assert_eq!(operations.len(), 5);
        assert!(
            operations
                .iter()
                .any(|operation| operation.id.as_str() == OP_CREATE_NOTE)
        );
    }

    #[fcp_async_core::runtime::test]
    async fn invoke_health_returns_status() {
        let mut connector = AppleNotesConnector::new();
        connector
            .configure(json!({}))
            .await
            .expect("configure should succeed");
        let signing_key = Ed25519SigningKey::generate();
        connector
            .handshake(handshake_request(signing_key.verifying_key().to_bytes()))
            .await
            .expect("handshake should succeed");
        let instance_id = connector.base.instance_id.clone();
        let request = InvokeRequest {
            r#type: "invoke".into(),
            id: RequestId::new("notes-health"),
            connector_id: ConnectorId::from_static("fcp.apple-notes"),
            operation: OperationId::from_static(OP_HEALTH),
            zone_id: ZoneId::private(),
            input: json!({}),
            capability_token: capability_token(
                &signing_key,
                instance_id.as_str(),
                CAP_READ,
                OP_HEALTH,
            ),
            holder_proof: None,
            context: None,
            idempotency_key: None,
            lease_seq: None,
            deadline_ms: None,
            correlation_id: None,
            provenance: None,
            approval_tokens: Vec::new(),
        };
        let mut expired = request.clone();
        expired.deadline_ms = Some(0);
        let error = connector.invoke(expired).await.expect_err("expired request");
        assert!(matches!(
            error,
            FcpError::External { ref message, retryable: false, .. }
                if message.contains("before osascript was launched")
        ));
        let response = connector
            .invoke(request)
            .await
            .expect("health should succeed");
        let result = response.result.expect("result");
        assert_eq!(result["automation_access"], "unchecked");
        assert_eq!(result["status"], if cfg!(target_os = "macos") { "ok" } else { "unsupported_platform" });
    }
}
