//! FCP Webhook Receiver Connector implementation.

mod handoff;

use handoff::NativeHandoff;

use std::sync::atomic::{AtomicU64, Ordering};
use std::{
    collections::{BTreeMap, HashMap},
    net::IpAddr,
    sync::Arc,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use chrono::{DateTime, Utc};
use fcp_crypto::{
    canonicalize::to_deterministic_cbor,
    ed25519::{Ed25519Signature, Ed25519VerifyingKey},
};
use fcp_prelude::{
    AgentHint, ApprovalMode, ApprovalScope, BaseConnector, CapabilityId, ConnectorId, EventCaps,
    FcpError, FcpResult, HandshakeRequest, HealthSnapshot, HealthState, IdempotencyClass,
    InvokeRequest, InvokeResponse, ObjectId, OperationId, OperationInfo, RiskLevel, SafetyTier,
    SelfCheckReport, SimulateRequest, SimulateResponse, ZoneId,
};
use fcp_sdk::prelude::{StandaloneInvocation, StandaloneSession};
use hmac::{Hmac, Mac};
use rand::RngCore;
use reqwest::{Url, header::HeaderName};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha1::Sha1;
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq;
use tracing::{info, instrument};

use crate::{
    client::{
        AuthenticatedAdmission, DEFAULT_EVENTS_LIMIT, DEFAULT_PUBLIC_BASE_URL,
        MAX_EVENT_CURSOR_BYTES, MAX_EVENTS_LIMIT, MAX_RETAINED_EVENT_BYTES_PER_ENDPOINT,
        WebhookStore,
    },
    error::WebhookReceiverError,
    persistence::DurableStoreConfig,
    types::{SourceIpRange, WebhookEndpoint, WebhookEvent, WebhookProvider},
};

const INGRESS_LISTENER_STATUS: &str = "deferred";
const INGRESS_LISTENER_MESSAGE: &str = "Native HTTP ingress listener is not implemented in this connector build; endpoint URLs are provisioning metadata until a host or gateway ingress adapter binds them.";
const HOST_FORWARDED_INGRESS_STATUS: &str = "available";
const HOST_FORWARDED_INGRESS_MESSAGE: &str = "Host-forwarded webhook.events.ingest is available for gateway adapters; this connector still opens no socket itself.";
const GATEWAY_BINDING_STATUS: &str = "unbound";
const GATEWAY_BINDING_MESSAGE: &str =
    "No host or gateway HTTP adapter binding is reported by this connector instance.";
const WEBHOOK_EVENTS_INGEST_OPERATION: &str = "webhook.events.ingest";
const WEBHOOK_EVENTS_POLL_OPERATION: &str = "webhook.events.poll";
const DEFAULT_EVENT_PAGE_BYTES: usize = 1024 * 1024;
const DEFAULT_MAX_BODY_BYTES: usize = 1024 * 1024;
const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;
const DEFAULT_BODY_TIMEOUT_MS: u64 = 15_000;
const MAX_BODY_TIMEOUT_MS: u64 = 120_000;
const DEFAULT_RATE_LIMIT_WINDOW_MS: u64 = 60_000;
const DEFAULT_RATE_LIMIT_MAX: u64 = 120;
const MAX_RATE_LIMIT_MAX: u64 = 10_000;
const DEFAULT_IN_FLIGHT_MAX: u64 = 8;
const MAX_IN_FLIGHT_MAX: u64 = 1024;
const DEFAULT_SIGNATURE_TOLERANCE_SECONDS: i64 = 300;
const MAX_SIGNATURE_TOLERANCE_SECONDS: i64 = 24 * 60 * 60;
const MAX_RATE_LIMIT_CLIENTS: usize = 4096;
const MAX_INGRESS_HEADERS: usize = 100;
const MAX_INGRESS_HEADER_NAME_BYTES: usize = 256;
const MAX_INGRESS_HEADER_BYTES: usize = 32 * 1024;
const MAX_CLIENT_ID_BYTES: usize = 1024;
const MAX_FORM_FIELDS: usize = 1024;
const MAX_SLACK_CHALLENGE_BYTES: usize = 4096;
const MANIFEST: &str = include_str!("../manifest.toml");
const MAX_INVOKE_RESPONSE_BYTES: u64 = 32 * 1024 * 1024;

type HmacSha256 = Hmac<Sha256>;
type HmacSha1 = Hmac<Sha1>;

/// Parsed and validated webhook receiver configuration.
#[derive(Debug, Clone)]
struct WebhookReceiverConfig {
    approval_public_key: Option<Ed25519VerifyingKey>,
    public_base_url: String,
    storage: Option<DurableStoreConfig>,
    allow_ephemeral_ingest: bool,
    max_body_bytes: usize,
    body_timeout_ms: u64,
    rate_limit_window_ms: u64,
    rate_limit_max: u64,
    in_flight_max: u64,
    signature_tolerance_seconds: i64,
}

impl WebhookReceiverConfig {
    fn from_params(params: &serde_json::Value) -> FcpResult<Self> {
        let approval_public_key = params
            .get("approval_public_key")
            .map(|value| {
                let bytes: [u8; 32] = serde_json::from_value(value.clone()).map_err(|_| {
                    invalid_request("approval_public_key must be a 32-byte Ed25519 public key")
                })?;
                Ed25519VerifyingKey::from_bytes(&bytes)
                    .map_err(|_| invalid_request("approval_public_key is not a valid Ed25519 key"))
            })
            .transpose()?;
        let public_base_url = params
            .get("public_base_url")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .unwrap_or(DEFAULT_PUBLIC_BASE_URL)
            .to_string();
        let storage = params
            .get("storage")
            .map(|value| {
                serde_json::from_value(value.clone()).map_err(|_| {
                    invalid_request("storage must contain directory, key_file, zone, and an optional boolean initialize flag")
                })
            })
            .transpose()?;
        let allow_ephemeral_ingest = match params.get("allow_ephemeral_ingest") {
            None => false,
            Some(Value::Bool(allow)) => *allow,
            Some(_) => {
                return Err(invalid_request("allow_ephemeral_ingest must be a boolean"));
            }
        };

        Ok(Self {
            approval_public_key,
            public_base_url,
            storage,
            allow_ephemeral_ingest,
            max_body_bytes: optional_usize_param(
                params,
                "max_body_bytes",
                DEFAULT_MAX_BODY_BYTES,
                MAX_BODY_BYTES,
            ),
            body_timeout_ms: optional_u64_param(
                params,
                "body_timeout_ms",
                DEFAULT_BODY_TIMEOUT_MS,
                MAX_BODY_TIMEOUT_MS,
            ),
            rate_limit_window_ms: optional_u64_param(
                params,
                "rate_limit_window_ms",
                DEFAULT_RATE_LIMIT_WINDOW_MS,
                u64::MAX,
            )
            .max(1),
            rate_limit_max: optional_u64_param(
                params,
                "rate_limit_max",
                DEFAULT_RATE_LIMIT_MAX,
                MAX_RATE_LIMIT_MAX,
            )
            .max(1),
            in_flight_max: optional_u64_param(
                params,
                "in_flight_max",
                DEFAULT_IN_FLIGHT_MAX,
                MAX_IN_FLIGHT_MAX,
            )
            .max(1),
            signature_tolerance_seconds: optional_i64_param(
                params,
                "signature_tolerance_seconds",
                DEFAULT_SIGNATURE_TOLERANCE_SECONDS,
                MAX_SIGNATURE_TOLERANCE_SECONDS,
            )
            .max(1),
        })
    }

    fn provisioning_readiness(&self, store: &WebhookStore) -> ProvisioningReadiness {
        let (public_base_url_accepted, publicly_routable, public_base_url_message) =
            public_base_url_policy(&self.public_base_url);
        let endpoints_with_issues = store
            .endpoint_snapshots()
            .into_iter()
            .filter_map(|endpoint| {
                let issues = endpoint.validation_issues();
                if issues.is_empty() {
                    None
                } else {
                    Some(EndpointProvisioningIssue {
                        endpoint_id: endpoint.endpoint_id,
                        provider: endpoint.provider.label().to_string(),
                        issues,
                    })
                }
            })
            .collect::<Vec<_>>();

        ProvisioningReadiness {
            public_base_url: self.public_base_url.clone(),
            public_base_url_accepted,
            publicly_routable,
            public_base_url_message,
            ingress_listener_status: INGRESS_LISTENER_STATUS.to_string(),
            ingress_listener_message: INGRESS_LISTENER_MESSAGE.to_string(),
            host_forwarded_ingress_status: HOST_FORWARDED_INGRESS_STATUS.to_string(),
            host_forwarded_ingress_message: HOST_FORWARDED_INGRESS_MESSAGE.to_string(),
            gateway_binding_status: GATEWAY_BINDING_STATUS.to_string(),
            gateway_binding_message: GATEWAY_BINDING_MESSAGE.to_string(),
            endpoint_count: store.endpoint_count(),
            active_endpoint_count: store.active_endpoint_count(),
            invalid_endpoint_count: endpoints_with_issues.len(),
            endpoints_with_issues,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
struct EndpointProvisioningIssue {
    endpoint_id: String,
    provider: String,
    issues: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
struct ProvisioningReadiness {
    public_base_url: String,
    public_base_url_accepted: bool,
    publicly_routable: bool,
    public_base_url_message: String,
    ingress_listener_status: String,
    ingress_listener_message: String,
    host_forwarded_ingress_status: String,
    host_forwarded_ingress_message: String,
    gateway_binding_status: String,
    gateway_binding_message: String,
    endpoint_count: usize,
    active_endpoint_count: usize,
    invalid_endpoint_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    endpoints_with_issues: Vec<EndpointProvisioningIssue>,
}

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

#[derive(Debug, Clone)]
struct RateWindow {
    count: u64,
    window_start_ms: u64,
}

#[derive(Debug, Default)]
struct IngressState {
    authenticated_rate: RateWindows,
    unauthenticated_rate: RateWindows,
    in_flight: HashMap<[u8; 32], u64>,
}

#[derive(Debug)]
struct RateWindows {
    clients: HashMap<[u8; 32], RateWindow>,
    next_expiry_ms: u64,
}

impl Default for RateWindows {
    fn default() -> Self {
        Self {
            clients: HashMap::new(),
            next_expiry_ms: u64::MAX,
        }
    }
}

#[derive(Debug, Clone)]
struct IngestBody {
    payload: Value,
    raw_body: String,
    body_bytes: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyFormat {
    Json,
    TwilioForm,
    SlackForm,
}

#[derive(Debug, Clone, Serialize)]
struct SignatureProof {
    provider: String,
    algorithm: String,
    header: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    timestamp: Option<i64>,
    /// Replay authority comes only from successfully authenticated bytes.
    #[serde(skip)]
    replay_digest: [u8; 32],
}

impl IngressState {
    fn enforce_rate_limit(
        &mut self,
        stage: &'static str,
        key: &str,
        config: &WebhookReceiverConfig,
        now_ms: u64,
    ) -> Result<Value, WebhookReceiverError> {
        let windows = if stage == "authenticated" {
            &mut self.authenticated_rate
        } else {
            &mut self.unauthenticated_rate
        };
        let key = *blake3::hash(key.as_bytes()).as_bytes();
        if !windows.clients.contains_key(&key) && windows.clients.len() >= MAX_RATE_LIMIT_CLIENTS {
            // Never evict a live window: rotating client IDs must not reset a
            // sender's allowance. Once full, sweep only when expiry can free
            // space so rejected traffic cannot force repeated full scans.
            if now_ms >= windows.next_expiry_ms {
                windows.clients.retain(|_, window| {
                    now_ms.saturating_sub(window.window_start_ms) < config.rate_limit_window_ms
                });
                windows.next_expiry_ms = windows
                    .clients
                    .values()
                    .map(|window| {
                        window
                            .window_start_ms
                            .saturating_add(config.rate_limit_window_ms)
                    })
                    .min()
                    .unwrap_or(u64::MAX);
            }
            if windows.clients.len() >= MAX_RATE_LIMIT_CLIENTS {
                return Err(WebhookReceiverError::CapacityExceeded {
                    message: format!("{stage} webhook rate-limit client capacity exhausted"),
                });
            }
        }
        let window = windows.clients.entry(key).or_insert(RateWindow {
            count: 0,
            window_start_ms: now_ms,
        });
        if now_ms.saturating_sub(window.window_start_ms) >= config.rate_limit_window_ms {
            window.count = 0;
            window.window_start_ms = now_ms;
        }
        windows.next_expiry_ms = windows.next_expiry_ms.min(
            window
                .window_start_ms
                .saturating_add(config.rate_limit_window_ms),
        );
        window.count = window.count.saturating_add(1);
        let limited = window.count > config.rate_limit_max;
        let snapshot = json!({
            "stage": stage,
            "key_hash": hex::encode(key),
            "count": window.count,
            "max": config.rate_limit_max,
            "window_ms": config.rate_limit_window_ms,
            "limited": limited,
        });
        if limited {
            return Err(WebhookReceiverError::CapacityExceeded {
                message: format!("{stage} webhook ingest rate limit exceeded"),
            });
        }
        Ok(snapshot)
    }

    fn try_acquire(
        &mut self,
        key: &str,
        config: &WebhookReceiverConfig,
    ) -> Result<u64, WebhookReceiverError> {
        let key = *blake3::hash(key.as_bytes()).as_bytes();
        let current = self.in_flight.get(&key).copied().unwrap_or(0);
        if current == 0 && self.in_flight.len() >= MAX_RATE_LIMIT_CLIENTS {
            return Err(WebhookReceiverError::CapacityExceeded {
                message: "webhook ingest in-flight client capacity exhausted".into(),
            });
        }
        if current >= config.in_flight_max {
            return Err(WebhookReceiverError::CapacityExceeded {
                message: "webhook ingest in-flight limit exceeded".into(),
            });
        }
        let next = current + 1;
        self.in_flight.insert(key, next);
        Ok(next)
    }

    fn release(&mut self, key: &str) {
        let key = *blake3::hash(key.as_bytes()).as_bytes();
        let Some(current) = self.in_flight.get_mut(&key) else {
            return;
        };
        if *current <= 1 {
            self.in_flight.remove(&key);
        } else {
            *current -= 1;
        }
    }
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

/// FCP Webhook Receiver Connector.
pub struct WebhookReceiverConnector {
    base: Arc<BaseConnector>,
    config: Option<WebhookReceiverConfig>,
    store: WebhookStore,
    ingress_state: IngressState,
    session_id: Option<String>,
    authority: Option<StandaloneSession>,
    bound_zone: Option<ZoneId>,
    native_handoff: NativeHandoff,
    started_at: Instant,
    request_count: AtomicU64,
    error_count: AtomicU64,
}

impl WebhookReceiverConnector {
    /// Create a new Webhook Receiver connector.
    pub fn new() -> Self {
        Self {
            base: Arc::new(BaseConnector::new(ConnectorId::from_static(
                "webhook-receiver",
            ))),
            config: None,
            store: WebhookStore::new(),
            ingress_state: IngressState::default(),
            session_id: None,
            authority: None,
            bound_zone: None,
            native_handoff: NativeHandoff::from_environment(),
            started_at: Instant::now(),
            request_count: AtomicU64::new(0),
            error_count: AtomicU64::new(0),
        }
    }
}

impl Default for WebhookReceiverConnector {
    fn default() -> Self {
        Self::new()
    }
}

impl WebhookReceiverConnector {
    /// Handle the `configure` method.
    ///
    /// Open the explicitly configured local durable store before publishing
    /// readiness. Replacement configuration always revokes previous authority.
    pub async fn handle_configure(
        &mut self,
        params: serde_json::Value,
    ) -> FcpResult<serde_json::Value> {
        self.native_handoff
            .require_configure(self.config.is_some())?;
        self.invalidate_authority();
        self.config = None;
        self.base.set_configured(false);
        // Detach the old store and its writer lock before opening a replacement.
        // This clears only process memory; it never resets committed state.
        self.store.clear();
        self.ingress_state = IngressState::default();
        self.bound_zone = None;
        let config = WebhookReceiverConfig::from_params(&params)?;
        self.native_handoff.require_configuration(&config)?;
        let store = if let Some(storage) = &config.storage {
            WebhookStore::open_durable(storage, &config.public_base_url)
                .map_err(|error| error.to_fcp_error())?
        } else {
            let mut store = WebhookStore::new();
            store
                .set_public_base_url(&config.public_base_url)
                .map_err(|error| error.to_fcp_error())?;
            store
        };
        self.bound_zone = store.durable_zone().cloned();
        self.store = store;
        info!(
            durable = self.store.is_durable(),
            "Configured Webhook Receiver connector"
        );
        self.config = Some(config);
        self.base.set_configured(true);
        Ok(json!({
            "public_base_url": self.store.public_base_url(),
            "ingress_listener_status": INGRESS_LISTENER_STATUS,
            "ingress_listener_message": INGRESS_LISTENER_MESSAGE,
            "host_forwarded_ingress_status": HOST_FORWARDED_INGRESS_STATUS,
            "host_forwarded_ingress_message": HOST_FORWARDED_INGRESS_MESSAGE,
            "gateway_binding_status": GATEWAY_BINDING_STATUS,
            "gateway_binding_message": GATEWAY_BINDING_MESSAGE,
            "storage": self.storage_health(),
        }))
    }

    /// Handle the `handshake` method.
    pub async fn handle_handshake(
        &mut self,
        params: serde_json::Value,
    ) -> FcpResult<serde_json::Value> {
        self.native_handoff.require_handshake()?;
        self.invalidate_authority();
        if self.config.is_none() {
            return Err(FcpError::NotConfigured);
        }
        self.require_storage_ready()?;
        let request: HandshakeRequest = serde_json::from_value(params)
            .map_err(|_| invalid_request("Invalid FCP handshake request"))?;
        if self
            .bound_zone
            .as_ref()
            .is_some_and(|zone| zone != &request.zone)
        {
            return Err(FcpError::CapabilityDenied {
                capability: "webhook.handshake".into(),
                reason: "Handshake zone does not match the receiver's bound state zone".into(),
            });
        }
        let zone = request.zone.clone();
        let mut authority = StandaloneSession::new(MANIFEST)?;
        let mut response = authority.handshake(request)?;
        response.event_caps = Some(EventCaps {
            streaming: false,
            replay: true,
            // Byte-budget eviction can remove all history for an endpoint.
            min_buffer_events: 0,
            requires_ack: false,
        });
        let mut result = serde_json::to_value(&response).map_err(|_| FcpError::Internal {
            message: "Failed to encode handshake response".into(),
        })?;
        result["instance_id"] = json!(authority.instance_id());
        result["protocol_version"] = json!("2.0");
        result["connector_id"] = json!("fcp.webhook-receiver");
        result["ingress_binding"] = ingress_binding_info();
        self.session_id = Some(response.session_id.to_string());
        self.authority = Some(authority);
        self.bound_zone = Some(zone);
        self.base.set_handshaken(true);
        Ok(result)
    }

    fn invalidate_authority(&mut self) {
        if let Some(authority) = self.authority.as_mut() {
            authority.invalidate();
        }
        self.session_id = None;
        self.base.set_handshaken(false);
    }

    fn require_storage_ready(&self) -> FcpResult<()> {
        if self.store.is_fenced() {
            return Err(FcpError::Internal {
                message: "Webhook durable storage is fenced after an uncertain write; reopen the configured store before accessing receiver data".into(),
            });
        }
        Ok(())
    }

    fn event_ingest_enabled(&self) -> bool {
        !self.store.is_fenced()
            && self
                .config
                .as_ref()
                .is_some_and(|config| self.store.is_durable() || config.allow_ephemeral_ingest)
    }

    /// Handle the `health` method.
    pub async fn handle_health(&self) -> FcpResult<serde_json::Value> {
        let configured = self.config.is_some();
        let handshaken = self
            .authority
            .as_ref()
            .is_some_and(StandaloneSession::is_established);
        let instance_id = self.authority.as_ref().map(StandaloneSession::instance_id);
        let status = if self.store.is_fenced() {
            HealthState::Degraded {
                reason: "Webhook durable storage is fenced; reopen before accessing receiver data"
                    .into(),
            }
        } else if configured && handshaken && !self.event_ingest_enabled() {
            HealthState::Degraded {
                reason: "Durable storage is required before accepting webhook event deliveries"
                    .into(),
            }
        } else if configured && handshaken && self.store.replay_capacity_remaining() == 0 {
            HealthState::Degraded {
                reason: "Webhook replay protection is full; new deliveries are refused".into(),
            }
        } else if configured && handshaken {
            HealthState::Ready
        } else if configured {
            HealthState::Degraded {
                reason: "No negotiated capability authority".into(),
            }
        } else {
            HealthState::Starting
        };
        let snapshot = HealthSnapshot {
            status,
            uptime_ms: u64::try_from(self.started_at.elapsed().as_millis()).unwrap_or(u64::MAX),
            load: None,
            details: Some(json!({
                "configured": configured,
                "handshaken": handshaken,
                "instance_id": instance_id,
                "native_checkpoint": self.native_handoff.phase(),
                "storage": self.storage_health(),
            })),
            rate_limit: None,
        };
        let mut result = serde_json::to_value(snapshot).map_err(|_| FcpError::Internal {
            message: "Failed to encode health snapshot".into(),
        })?;
        let diagnostics = json!({
            "configured": configured,
            "handshaken": handshaken,
            "instance_id": instance_id,
            "requests": self.request_count.load(Ordering::Relaxed),
            "errors": self.error_count.load(Ordering::Relaxed),
            "endpoints": self.store.endpoint_count(),
            "events": self.store.total_event_count(),
            "storage": self.storage_health(),
            "ingress_clients": {
                "authenticated": self.ingress_state.authenticated_rate.clients.len(),
                "unauthenticated": self.ingress_state.unauthenticated_rate.clients.len(),
                "max_per_stage": MAX_RATE_LIMIT_CLIENTS,
            },
            "public_base_url": self.config.as_ref().map(|config| config.public_base_url.clone()),
            "ingress_listener_status": INGRESS_LISTENER_STATUS,
            "ingress_listener_message": INGRESS_LISTENER_MESSAGE,
            "host_forwarded_ingress_status": HOST_FORWARDED_INGRESS_STATUS,
            "host_forwarded_ingress_message": HOST_FORWARDED_INGRESS_MESSAGE,
            "gateway_binding_status": GATEWAY_BINDING_STATUS,
            "gateway_binding_message": GATEWAY_BINDING_MESSAGE,
        });
        if let (Some(result), Some(diagnostics)) = (result.as_object_mut(), diagnostics.as_object())
        {
            result.extend(diagnostics.clone());
        }
        Ok(result)
    }

    /// Handle the `doctor` method.
    pub async fn handle_doctor(&self) -> FcpResult<serde_json::Value> {
        let mut checks = Vec::new();

        checks.push(DoctorCheck {
            name: "configuration".into(),
            passed: self.config.is_some(),
            message: if self.config.is_some() {
                None
            } else {
                Some("Not configured - call configure first".into())
            },
            critical: true,
        });

        checks.push(DoctorCheck {
            name: "store_initialized".into(),
            passed: !self.store.is_fenced(),
            message: self.store.is_fenced().then(|| {
                "Durable storage is fenced after an uncertain write; reopen before accessing receiver data".into()
            }),
            critical: true,
        });
        checks.push(DoctorCheck {
            name: "durable_event_storage".into(),
            passed: self.store.is_durable() && !self.store.is_fenced(),
            message: Some(if self.store.is_fenced() {
                "Encrypted local storage is fenced; recover the configured store before accepting events".into()
            } else if self.store.is_durable() {
                "Encrypted local storage commits before event acceptance; canonical mesh state handoff is not provided".into()
            } else if self.event_ingest_enabled() {
                "Ephemeral ingest is explicitly enabled for development; accepted events and replay protection are lost on restart".into()
            } else {
                "Configure durable storage before accepting event deliveries".into()
            }),
            critical: !self.event_ingest_enabled(),
        });
        checks.push(DoctorCheck {
            name: "replay_capacity".into(),
            passed: self.store.replay_capacity_remaining() > 0,
            message: Some(format!(
                "{} replay identities retained; {} remaining. Exhaustion refuses new deliveries without forgetting accepted identities.",
                self.store.replay_event_count(),
                self.store.replay_capacity_remaining(),
            )),
            critical: true,
        });

        if let Some(config) = &self.config {
            let readiness = config.provisioning_readiness(&self.store);
            checks.push(DoctorCheck {
                name: "public_base_url".into(),
                passed: readiness.public_base_url_accepted,
                message: Some(readiness.public_base_url_message.clone()),
                critical: true,
            });
            checks.push(DoctorCheck {
                name: "public_reachability".into(),
                passed: readiness.publicly_routable,
                message: Some(readiness.public_base_url_message.clone()),
                critical: false,
            });
            checks.push(DoctorCheck {
                name: "endpoint_profiles".into(),
                passed: readiness.invalid_endpoint_count == 0,
                message: if readiness.invalid_endpoint_count == 0 {
                    Some(format!(
                        "{} endpoint profile(s) validated",
                        readiness.endpoint_count
                    ))
                } else {
                    Some(format!(
                        "{} endpoint profile(s) failed validation",
                        readiness.invalid_endpoint_count
                    ))
                },
                critical: true,
            });
            checks.push(DoctorCheck {
                name: "ingress_listener".into(),
                passed: false,
                message: Some(readiness.ingress_listener_message),
                critical: false,
            });
            checks.push(DoctorCheck {
                name: "host_forwarded_ingress".into(),
                passed: true,
                message: Some(readiness.host_forwarded_ingress_message),
                critical: true,
            });
            checks.push(DoctorCheck {
                name: "gateway_binding".into(),
                passed: false,
                message: Some(readiness.gateway_binding_message),
                critical: false,
            });
        }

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

        let result = DoctorResult::from_checks(checks);
        Ok(serde_json::to_value(result).unwrap_or_else(|_| json!({"status": "error"})))
    }

    /// Handle the `self_check` method.
    pub async fn handle_self_check(&self) -> FcpResult<serde_json::Value> {
        let Some(config) = &self.config else {
            let report = SelfCheckReport::degraded("not_configured", "Connector is not configured");
            return Self::serialize_self_check_report(report);
        };

        if self.store.is_fenced() {
            let mut report = SelfCheckReport::failed(
                "durable_storage_fenced",
                "Reopen the configured durable store before accessing receiver data",
            );
            report.details = Some(json!({ "storage": self.storage_health() }));
            return Self::serialize_self_check_report(report);
        }
        if !self.event_ingest_enabled() {
            let mut report = SelfCheckReport::degraded(
                "durable_storage_required",
                "Configure durable storage before accepting event deliveries",
            );
            report.details = Some(json!({ "storage": self.storage_health() }));
            return Self::serialize_self_check_report(report);
        }

        let readiness = config.provisioning_readiness(&self.store);
        if self.store.replay_capacity_remaining() == 0 {
            let mut report = SelfCheckReport::failed(
                "replay_capacity_exhausted",
                "New deliveries are refused because replay protection is full",
            );
            report.details = Some(json!({ "storage": self.storage_health() }));
            return Self::serialize_self_check_report(report);
        }
        if !readiness.public_base_url_accepted {
            let mut report = SelfCheckReport::failed(
                "public_base_url_invalid",
                readiness.public_base_url_message.clone(),
            );
            report.details = Some(json!({ "provisioning": readiness }));
            return Self::serialize_self_check_report(report);
        }

        if readiness.invalid_endpoint_count > 0 {
            let mut report = SelfCheckReport::failed(
                "endpoint_profiles_invalid",
                format!(
                    "{} endpoint profile(s) failed validation",
                    readiness.invalid_endpoint_count
                ),
            );
            report.details = Some(json!({ "provisioning": readiness }));
            return Self::serialize_self_check_report(report);
        }

        if !readiness.publicly_routable {
            let mut report = SelfCheckReport::degraded(
                "public_base_url_not_public",
                readiness.public_base_url_message.clone(),
            );
            report.details = Some(json!({ "provisioning": readiness }));
            return Self::serialize_self_check_report(report);
        }

        let mut report = SelfCheckReport::degraded(
            "gateway_ingress_unbound",
            readiness.gateway_binding_message.clone(),
        );
        report.details = Some(json!({ "provisioning": readiness }));
        Self::serialize_self_check_report(report)
    }

    fn storage_health(&self) -> Value {
        json!({
            "durable": self.store.is_durable(),
            "mode": if self.store.is_durable() { "encrypted_local_journal" } else { "ephemeral" },
            "fenced": self.store.is_fenced(),
            "zone": self.store.durable_zone().map(ZoneId::as_str),
            "event_ingest_enabled": self.event_ingest_enabled(),
            "allow_ephemeral_ingest": self.config.as_ref().is_some_and(|config| config.allow_ephemeral_ingest),
            "canonical_mesh_state": false,
            "retained_event_bytes": self.store.retained_event_bytes(),
            "max_retained_event_bytes": crate::client::MAX_RETAINED_EVENT_BYTES_TOTAL,
            "max_retained_event_bytes_per_endpoint": crate::client::MAX_RETAINED_EVENT_BYTES_PER_ENDPOINT,
            "replay_identities": self.store.replay_event_count(),
            "replay_capacity_remaining": self.store.replay_capacity_remaining(),
            "max_replay_identities": crate::client::MAX_REPLAY_IDS_TOTAL,
            "replay_exhausted_endpoints": self.store.replay_exhausted_endpoint_count(),
        })
    }

    /// Handle the `introspect` method.
    pub async fn handle_introspect(&self) -> FcpResult<serde_json::Value> {
        let ops = operations_info();
        Ok(json!({
            "connector_id": "fcp.webhook-receiver",
            "version": "0.1.0",
            "operations": serde_json::to_value(&ops).unwrap_or_default(),
            "ingress_listener": {
                "status": INGRESS_LISTENER_STATUS,
                "message": INGRESS_LISTENER_MESSAGE,
            },
            "host_forwarded_ingress": {
                "status": HOST_FORWARDED_INGRESS_STATUS,
                "operation": WEBHOOK_EVENTS_INGEST_OPERATION,
                "message": HOST_FORWARDED_INGRESS_MESSAGE,
            },
            "gateway_binding": {
                "status": GATEWAY_BINDING_STATUS,
                "message": GATEWAY_BINDING_MESSAGE,
            },
            "event_caps": webhook_event_caps(),
            "ingress_binding": ingress_binding_info(),
        }))
    }

    /// Handle the `invoke` method.
    #[instrument(skip(self, params))]
    pub async fn handle_invoke(
        &mut self,
        params: serde_json::Value,
    ) -> FcpResult<serde_json::Value> {
        self.native_handoff.require_execution()?;
        self.base.check_ready()?;
        let request: InvokeRequest = serde_json::from_value(params)
            .map_err(|_| invalid_request("Invalid FCP invoke request"))?;
        if request.operation.as_str() != "webhook.health" {
            self.require_storage_ready()?;
        }
        if !request.input.is_object() || request.deadline_ms == Some(0) {
            return Err(invalid_request(
                "Invocation requires object input and an unexpired deadline",
            ));
        }
        self.require_execution_approval(&request)?;
        let authority = self.authority.as_ref().ok_or(FcpError::NotHandshaken)?;
        let resources = self.resource_uris(request.operation.as_str(), &request.input);
        // StandaloneSession performs verify_bound, enforces negotiated scope,
        // and charges signed usage before any endpoint mutation or event read.
        let witness = authority.admit_bounded(&request, &resources, MAX_INVOKE_RESPONSE_BYTES)?;
        self.native_handoff.mark_execution_started();
        self.invoke_authorized(request, witness).await
    }

    async fn invoke_authorized(
        &mut self,
        request: InvokeRequest,
        witness: StandaloneInvocation,
    ) -> FcpResult<Value> {
        let operation = request.operation.as_str();
        let input = &request.input;
        self.request_count.fetch_add(1, Ordering::Relaxed);
        let result = match operation {
            "webhook.endpoints.create" => self
                .invoke_endpoints_create(input)
                .map_err(|e| e.to_fcp_error()),
            "webhook.endpoints.rotate_secret" => self
                .invoke_endpoints_rotate_secret(input)
                .map_err(|e| e.to_fcp_error()),
            "webhook.endpoints.delete" => self
                .invoke_endpoints_delete(input)
                .map_err(|e| e.to_fcp_error()),
            "webhook.endpoints.list" => self.invoke_endpoints_list().map_err(|e| e.to_fcp_error()),
            "webhook.events.recent" => self
                .invoke_events_recent(input)
                .map_err(|e| e.to_fcp_error()),
            WEBHOOK_EVENTS_POLL_OPERATION => {
                self.invoke_events_poll(input).map_err(|e| e.to_fcp_error())
            }
            WEBHOOK_EVENTS_INGEST_OPERATION => self
                .invoke_events_ingest(input)
                .map_err(|e| e.to_fcp_error()),
            "webhook.health" => self.handle_health().await,
            _ => Err(invalid_request("Unknown webhook operation")),
        };
        if result.is_err() {
            self.error_count.fetch_add(1, Ordering::Relaxed);
        }
        // Settle the complete canonical response, including an error, before
        // releasing provider data. Failed/oversized outcomes keep their charge.
        let response = match &result {
            Ok(value) => InvokeResponse::ok(request.id, value.clone()),
            Err(error) => InvokeResponse::error(request.id, error.clone()),
        };
        witness.finish_response(&response)?;
        result
    }

    /// Handle the `simulate` method.
    pub async fn handle_simulate(&self, params: serde_json::Value) -> FcpResult<serde_json::Value> {
        self.native_handoff.require_execution()?;
        self.base.check_ready()?;
        self.require_storage_ready()?;
        let request: SimulateRequest = serde_json::from_value(params)
            .map_err(|_| invalid_request("Invalid FCP simulate request"))?;
        if request.r#type != "simulate" || request.id.0.is_empty() || !request.input.is_object() {
            return Err(invalid_request("Invalid simulation type, ID or input"));
        }
        let authority = self.authority.as_ref().ok_or(FcpError::NotHandshaken)?;
        let resources = self.resource_uris(request.operation.as_str(), &request.input);
        let checked = authority.authorize(
            &request.connector_id, &request.zone_id, &request.operation,
            request.capability_token, &resources,
        ).and_then(|_| {
            if requires_execution_approval(request.operation.as_str()) {
                Err(FcpError::CapabilityDenied {
                    capability: request.operation.to_string(),
                    reason: "Execution requires a signed approval; simulate carries no approval evidence".into(),
                })
            } else {
                Ok(())
            }
        });
        let response = match checked {
            Ok(()) => SimulateResponse::allowed(request.id),
            Err(error) => {
                SimulateResponse::denied(request.id, error.to_string(), error.error_code())
            }
        };
        serde_json::to_value(response).map_err(|_| FcpError::Internal {
            message: "Failed to encode simulation response".into(),
        })
    }

    /// Bind resource constraints to the actual endpoints being touched. A list
    /// checks every endpoint it can disclose, so a denied endpoint cannot leak
    /// through a collection read. Empty collections and health use the intake
    /// namespace URL; an empty URI list must never bypass a signed deny rule.
    fn resource_uris(&self, operation: &str, input: &Value) -> Vec<String> {
        let namespace = self.store.public_base_url().trim_end_matches('/');
        if matches!(
            operation,
            "webhook.endpoints.create" | WEBHOOK_EVENTS_INGEST_OPERATION
        ) && let Some(path) = input.get("path").and_then(Value::as_str)
        {
            return vec![format!("{namespace}{}", path.trim())];
        }
        if matches!(
            operation,
            "webhook.endpoints.delete"
                | "webhook.endpoints.rotate_secret"
                | "webhook.events.recent"
                | WEBHOOK_EVENTS_POLL_OPERATION
        ) && let Some(id) = input.get("endpoint_id").and_then(Value::as_str)
        {
            return vec![
                self.store
                    .get_endpoint(id)
                    .map_or_else(|_| namespace.to_owned(), |endpoint| endpoint.url.clone()),
            ];
        }
        if matches!(
            operation,
            "webhook.endpoints.list" | "webhook.events.recent"
        ) {
            let mut resources = self
                .store
                .list_endpoints()
                .into_iter()
                .map(|endpoint| endpoint.url)
                .collect::<Vec<_>>();
            if !resources.is_empty() {
                resources.sort();
                resources.dedup();
                return resources;
            }
        }
        vec![namespace.to_owned()]
    }

    /// Handle the `shutdown` method.
    pub async fn handle_shutdown(
        &mut self,
        _params: serde_json::Value,
    ) -> FcpResult<serde_json::Value> {
        info!("Webhook Receiver connector shutting down");
        self.native_handoff.shutdown();
        self.invalidate_authority();
        self.store.clear();
        self.ingress_state = IngressState::default();
        self.config = None;
        self.base.set_configured(false);
        self.base.set_handshaken(false);
        self.session_id = None;
        self.bound_zone = None;
        Ok(json!({}))
    }

    /// Verify independent approval authority before changing endpoint secrets
    /// or deleting retained events. The capability signer is never trusted as
    /// an approval signer implicitly; the host configures the public key.
    fn require_execution_approval(&self, request: &InvokeRequest) -> FcpResult<()> {
        if !requires_execution_approval(request.operation.as_str()) {
            return Ok(());
        }
        let denied = || FcpError::CapabilityDenied {
            capability: request.operation.to_string(),
            reason: "Endpoint mutation requires a valid signed execution approval for this request"
                .into(),
        };
        let key = self
            .config
            .as_ref()
            .and_then(|config| config.approval_public_key.as_ref())
            .ok_or_else(denied)?;
        let now_ms = u64::try_from(Utc::now().timestamp_millis()).map_err(|_| denied())?;
        let input_bytes = to_deterministic_cbor(&request.input).map_err(|_| denied())?;
        let input_hash = *blake3::hash(&input_bytes).as_bytes();
        let request_object_id = ObjectId::from_unscoped_bytes(request.id.0.as_bytes());
        for approval in &request.approval_tokens {
            if !approval.is_valid(now_ms) || approval.zone_id != request.zone_id {
                continue;
            }
            let ApprovalScope::Execution(scope) = &approval.scope else {
                continue;
            };
            if scope.connector_id != request.connector_id.as_str()
                || !approval_operation_matches(&scope.method_pattern, request.operation.as_str())
                || scope
                    .request_object_id
                    .is_some_and(|id| id != request_object_id)
                || scope.input_hash.is_some_and(|hash| hash != input_hash)
                || !scope.input_constraints.iter().all(|constraint| {
                    request.input.pointer(&constraint.pointer) == Some(&constraint.expected)
                })
            {
                continue;
            }
            let Some(signature) = approval.signature.as_deref() else {
                continue;
            };
            let Ok(signature) = Ed25519Signature::try_from_slice(signature) else {
                continue;
            };
            let mut unsigned = approval.clone();
            unsigned.signature = None;
            let bytes = fcp_cbor::to_canonical_cbor(&unsigned).map_err(|_| denied())?;
            if key.verify(&bytes, &signature).is_ok() {
                return Ok(());
            }
        }
        Err(denied())
    }

    // -- Operation implementations --

    fn invoke_endpoints_create(
        &mut self,
        input: &serde_json::Value,
    ) -> Result<serde_json::Value, WebhookReceiverError> {
        let path = require_str(input, "path")?.trim();
        if path.is_empty() {
            return Err(WebhookReceiverError::InvalidInput {
                message: "path must not be empty".into(),
            });
        }

        let provider = parse_provider(input)?;
        let provided_credential = optional_str(input, "signing_secret")?
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string);
        let credential_generated = provided_credential.is_none();
        let endpoint_credential =
            provided_credential.unwrap_or_else(|| generate_signing_secret(provider));
        let signature_header = optional_str(input, "signature_header")?
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map_or_else(
                || provider.default_signature_header().to_string(),
                str::to_string,
            );

        let signature_algorithm = optional_str(input, "signature_algorithm")?
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map_or_else(
                || provider.default_signature_algorithm().to_string(),
                str::to_string,
            );
        let allowed_sources = parse_string_array(input, "allowed_sources")?;

        let endpoint = self.store.create_endpoint_profile(
            path.to_string(),
            endpoint_credential,
            allowed_sources,
            provider,
            signature_header,
            signature_algorithm,
        )?;

        Ok(json!({
            "endpoint_id": endpoint.endpoint_id,
            "url": endpoint.url,
            "provider": endpoint.provider,
            "signature_header": endpoint.signature_header,
            "signature_algorithm": endpoint.signature_algorithm,
            "recommended_events": endpoint.provider.recommended_events(),
            "signing_secret": endpoint.signing_secret,
            "signing_secret_generated": credential_generated,
            "secret_last_rotated_at": endpoint.secret_last_rotated_at.to_rfc3339(),
        }))
    }

    fn invoke_endpoints_rotate_secret(
        &mut self,
        input: &serde_json::Value,
    ) -> Result<serde_json::Value, WebhookReceiverError> {
        let endpoint_id = require_str(input, "endpoint_id")?;
        let provider = self.store.get_endpoint(endpoint_id)?.provider;
        let provided_credential = optional_str(input, "signing_secret")?
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string);
        let credential_generated = provided_credential.is_none();
        let endpoint_credential =
            provided_credential.unwrap_or_else(|| generate_signing_secret(provider));
        let endpoint = self
            .store
            .rotate_endpoint_secret(endpoint_id, endpoint_credential)?;

        Ok(json!({
            "endpoint_id": endpoint.endpoint_id,
            "url": endpoint.url,
            "provider": endpoint.provider,
            "signature_header": endpoint.signature_header,
            "signature_algorithm": endpoint.signature_algorithm,
            "recommended_events": endpoint.provider.recommended_events(),
            "signing_secret": endpoint.signing_secret,
            "signing_secret_generated": credential_generated,
            "secret_last_rotated_at": endpoint.secret_last_rotated_at.to_rfc3339(),
        }))
    }

    fn invoke_endpoints_delete(
        &mut self,
        input: &serde_json::Value,
    ) -> Result<serde_json::Value, WebhookReceiverError> {
        let endpoint_id = require_str(input, "endpoint_id")?;
        self.store.delete_endpoint(endpoint_id)?;
        Ok(json!({}))
    }

    #[allow(clippy::unnecessary_wraps)]
    fn invoke_endpoints_list(&self) -> Result<serde_json::Value, WebhookReceiverError> {
        let endpoints = self.store.list_endpoints();
        let endpoints_json: Vec<serde_json::Value> = endpoints
            .iter()
            .map(|ep| {
                json!({
                    "endpoint_id": ep.endpoint_id,
                    "path": ep.path,
                    "url": ep.url,
                    "provider": ep.provider,
                    "signature_header": ep.signature_header,
                    "signature_algorithm": ep.signature_algorithm,
                    "allowed_sources": ep.allowed_sources,
                    "signing_secret_configured": ep.signing_secret_configured,
                    "secret_last_rotated_at": ep.secret_last_rotated_at.to_rfc3339(),
                    "active": ep.active,
                    "created_at": ep.created_at.to_rfc3339(),
                    "event_count": ep.event_count,
                })
            })
            .collect();

        Ok(json!({ "endpoints": endpoints_json }))
    }

    fn invoke_events_recent(
        &self,
        input: &serde_json::Value,
    ) -> Result<serde_json::Value, WebhookReceiverError> {
        let endpoint_id = input.get("endpoint_id").and_then(serde_json::Value::as_str);

        let limit = input
            .get("limit")
            .and_then(serde_json::Value::as_u64)
            .map(|v| v as usize);

        let since_ts = input
            .get("since_ts")
            .and_then(serde_json::Value::as_str)
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .map(|dt| dt.with_timezone(&chrono::Utc));

        let events = self.store.get_recent_events(endpoint_id, limit, since_ts)?;

        let events_json: Vec<serde_json::Value> = events
            .iter()
            .map(|evt| {
                json!({
                    "event_id": evt.event_id,
                    "endpoint_id": evt.endpoint_id,
                    "received_at": evt.received_at.to_rfc3339(),
                    "headers": evt.headers,
                    "payload": evt.payload,
                    "signature_valid": evt.signature_valid,
                    "source_ip_hash": evt.source_ip.as_deref().map(redacted_hash),
                })
            })
            .collect();

        Ok(json!({ "events": events_json }))
    }

    fn invoke_events_poll(&self, input: &Value) -> Result<Value, WebhookReceiverError> {
        let fields = input
            .as_object()
            .ok_or_else(|| WebhookReceiverError::InvalidInput {
                message: "webhook.events.poll input must be an object".into(),
            })?;
        if fields.keys().any(|field| {
            !matches!(
                field.as_str(),
                "endpoint_id" | "cursor" | "start" | "limit" | "max_bytes"
            )
        }) {
            return Err(WebhookReceiverError::InvalidInput {
                message: "webhook.events.poll input contains an unknown field".into(),
            });
        }
        let endpoint_id = require_str(input, "endpoint_id")?;
        if endpoint_id.is_empty() {
            return Err(WebhookReceiverError::InvalidInput {
                message: "endpoint_id must not be empty".into(),
            });
        }
        let cursor = optional_str(input, "cursor")?;
        let start = optional_str(input, "start")?;
        if cursor.is_some() && start.is_some() {
            return Err(WebhookReceiverError::InvalidInput {
                message: "start is only valid without a cursor".into(),
            });
        }
        let start_at_latest = match start {
            None | Some("earliest") => false,
            Some("latest") => true,
            Some(_) => {
                return Err(WebhookReceiverError::InvalidInput {
                    message: "start must be earliest or latest".into(),
                });
            }
        };
        let limit = optional_usize_field(input, "limit")?.unwrap_or(DEFAULT_EVENTS_LIMIT);
        let max_bytes =
            optional_usize_field(input, "max_bytes")?.unwrap_or(DEFAULT_EVENT_PAGE_BYTES);
        let page =
            self.store
                .poll_events(endpoint_id, cursor, limit, max_bytes, start_at_latest)?;
        let events = page
            .events
            .iter()
            .map(|(sequence, event)| {
                json!({
                    "sequence": sequence,
                    "event_id": event.event_id,
                    "endpoint_id": event.endpoint_id,
                    "received_at": event.received_at.to_rfc3339(),
                    "headers": event.headers,
                    "payload": event.payload,
                    "signature_valid": event.signature_valid,
                    "source_ip_hash": event.source_ip.as_deref().map(redacted_hash),
                })
            })
            .collect::<Vec<_>>();
        Ok(json!({
            "endpoint_id": endpoint_id,
            "events": events,
            "start_cursor": page.start_cursor,
            "next_cursor": page.next_cursor,
            "has_more": page.has_more,
            "serialized_event_bytes": page.serialized_event_bytes,
            "retention": {
                "oldest_available_sequence": page.oldest_available_sequence,
                "next_sequence": page.next_sequence,
                "history_truncated": page.history_truncated,
            },
        }))
    }

    fn invoke_events_ingest(
        &mut self,
        input: &serde_json::Value,
    ) -> Result<serde_json::Value, WebhookReceiverError> {
        let config = self
            .config
            .clone()
            .ok_or_else(|| WebhookReceiverError::InvalidInput {
                message: "connector must be configured before webhook ingest".into(),
            })?;

        if request_region_bool(input, "deadline_exceeded")
            || request_region_bool(input, "cancelled")
            || request_region_bool(input, "body_timeout")
        {
            return Err(WebhookReceiverError::RequestTimeout {
                message: "webhook request-region deadline was exceeded".into(),
            });
        }

        let method = optional_str(input, "method")?.unwrap_or("POST").trim();
        if !method.eq_ignore_ascii_case("POST") {
            return Err(WebhookReceiverError::MethodNotAllowed {
                method: method.to_string(),
            });
        }

        let path = require_str(input, "path")?.trim();
        if path.is_empty() {
            return Err(WebhookReceiverError::InvalidInput {
                message: "path must not be empty".into(),
            });
        }

        let endpoint = self.store.get_endpoint_by_path(path)?.clone();
        let headers = parse_headers(input)?;
        validate_ingest_content_type(&headers, endpoint.provider)?;
        enforce_source_allowlist(&endpoint, optional_ingest_source_ip(input)?)?;

        let client_key = optional_str(input, "client_id")?
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string)
            .or_else(|| optional_ingest_source_ip(input).ok().flatten())
            .unwrap_or_else(|| "unknown-client".into());
        if client_key.len() > MAX_CLIENT_ID_BYTES {
            return Err(WebhookReceiverError::InvalidInput {
                message: format!("client identity exceeds {MAX_CLIENT_ID_BYTES} bytes"),
            });
        }
        let rate_key = format!("{path}:{client_key}");
        // Fixed-window accounting must not stall after a wall-clock correction.
        let now_ms = u64::try_from(self.started_at.elapsed().as_millis()).unwrap_or(u64::MAX);

        let unauthenticated_rate =
            self.ingress_state
                .enforce_rate_limit("unauthenticated", &rate_key, &config, now_ms)?;
        let in_flight_count = self.ingress_state.try_acquire(&rate_key, &config)?;
        let result = self.finish_events_ingest(
            input,
            &config,
            &endpoint,
            &headers,
            &client_key,
            &rate_key,
            &unauthenticated_rate,
            in_flight_count,
            now_ms,
        );
        self.ingress_state.release(&rate_key);
        result
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_events_ingest(
        &mut self,
        input: &serde_json::Value,
        config: &WebhookReceiverConfig,
        endpoint: &WebhookEndpoint,
        headers: &BTreeMap<String, String>,
        client_key: &str,
        rate_key: &str,
        unauthenticated_rate: &Value,
        in_flight_count: u64,
        now_ms: u64,
    ) -> Result<serde_json::Value, WebhookReceiverError> {
        let body_format = match (endpoint.provider, is_form_content_type(headers)) {
            (WebhookProvider::Twilio, true) => BodyFormat::TwilioForm,
            (WebhookProvider::Slack, true) => BodyFormat::SlackForm,
            _ => BodyFormat::Json,
        };
        let body = ingest_body(input, config.max_body_bytes, body_format)?;
        let signature = verify_endpoint_signature(
            endpoint,
            headers,
            &body,
            input,
            config.signature_tolerance_seconds,
        )?;
        let authenticated_rate =
            self.ingress_state
                .enforce_rate_limit("authenticated", rate_key, config, now_ms)?;

        // URL verification is a signed control exchange, not an event delivery.
        // Only the configured Slack verifier can authorize this response. Keep
        // it after ordinary FCP, source, signature, freshness and rate admission,
        // but before deriving or retaining either replay identity. Slack can
        // repeat a fresh authenticated challenge without creating an event.
        if endpoint.provider == WebhookProvider::Slack
            && endpoint.signature_algorithm == "slack-signature-v0"
            && body_format == BodyFormat::Json
            && body.payload.get("type").and_then(Value::as_str) == Some("url_verification")
        {
            let challenge = body
                .payload
                .get("challenge")
                .and_then(Value::as_str)
                .filter(|challenge| {
                    !challenge.is_empty()
                        && challenge.len() <= MAX_SLACK_CHALLENGE_BYTES
                        && !challenge.chars().any(char::is_control)
                })
                .ok_or_else(|| WebhookReceiverError::InvalidInput {
                    message: format!(
                        "Slack URL-verification challenge must be a non-empty string of at most {MAX_SLACK_CHALLENGE_BYTES} UTF-8 bytes without control characters"
                    ),
                })?;
            return Ok(json!({
                "accepted": true,
                "status_code": 200,
                "verification": {
                    "provider": "slack",
                    "kind": "url_verification",
                    "challenge": challenge,
                },
            }));
        }

        let event_id =
            event_id_for_ingest(input, headers, &body.payload, endpoint, &body.raw_body)?;
        if !self.store.is_durable() && !config.allow_ephemeral_ingest {
            return Err(WebhookReceiverError::Internal {
                message: "Durable storage is required before accepting webhook event deliveries; allow_ephemeral_ingest is for explicit development use only".into(),
            });
        }
        let received_at = Utc::now();
        let source_ip = optional_ingest_source_ip(input)?;
        let event = WebhookEvent {
            event_id: event_id.clone(),
            endpoint_id: endpoint.endpoint_id.clone(),
            received_at,
            headers: redacted_event_headers(headers, endpoint),
            payload: body.payload,
            signature_valid: true,
            source_ip: source_ip.clone(),
        };
        let admission = self
            .store
            .admit_authenticated_event(event, signature.replay_digest)?;
        if body_format == BodyFormat::SlackForm {
            // The host may emit Slack's empty HTTP acknowledgement only after
            // durable admission or proof that these authenticated bytes were
            // accepted before. Provider data never chooses the response body.
            return Ok(json!({
                "accepted": true,
                "status_code": 200,
                "acknowledgement": { "provider": "slack", "kind": "empty" },
                "duplicate": admission == AuthenticatedAdmission::AlreadyAccepted,
            }));
        }
        if admission == AuthenticatedAdmission::AlreadyAccepted {
            // The retained digest proves prior acceptance even when its event
            // body has been evicted. Do not invent the original ID or time from
            // this retry's unsigned metadata or publish another event.
            return Ok(json!({
                "accepted": true,
                "status_code": 200,
                "duplicate": true,
            }));
        }

        Ok(json!({
            "accepted": true,
            "status_code": 202,
            "event": {
                "event_id": event_id,
                "endpoint_id": endpoint.endpoint_id,
                "path": endpoint.path,
                "provider": endpoint.provider,
                "received_at": received_at.to_rfc3339(),
                "source_ip_hash": source_ip.as_deref().map(redacted_hash),
            },
            "ingest_log": {
                "decision": "accepted",
                "path": endpoint.path,
                "provider": endpoint.provider.label(),
                "client_hash": redacted_hash(client_key),
                "body_bytes": body.body_bytes,
                "signature": signature,
                "rate_limits": [unauthenticated_rate, authenticated_rate],
                "in_flight": {
                    "key_hash": redacted_hash(rate_key),
                    "count": in_flight_count,
                    "max": config.in_flight_max,
                },
                "body_timeout_ms": config.body_timeout_ms,
                "max_body_bytes": config.max_body_bytes,
            },
            "event_caps": webhook_event_caps(),
            "ingress_binding": ingress_binding_info(),
        }))
    }
}

/// Extract a required string field from input.
fn require_str<'a>(
    input: &'a serde_json::Value,
    field: &str,
) -> Result<&'a str, WebhookReceiverError> {
    input
        .get(field)
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| WebhookReceiverError::InvalidInput {
            message: format!("Missing required field: {field}"),
        })
}

/// Extract an optional string field from input, rejecting non-string values.
fn optional_str<'a>(
    input: &'a serde_json::Value,
    field: &str,
) -> Result<Option<&'a str>, WebhookReceiverError> {
    match input.get(field) {
        Some(value) => value
            .as_str()
            .map(Some)
            .ok_or_else(|| WebhookReceiverError::InvalidInput {
                message: format!("{field} must be a string"),
            }),
        None => Ok(None),
    }
}

/// Parse a string array field, rejecting non-string or blank entries.
fn parse_string_array(
    input: &serde_json::Value,
    field: &str,
) -> Result<Vec<String>, WebhookReceiverError> {
    let Some(value) = input.get(field) else {
        return Ok(Vec::new());
    };
    let values = value
        .as_array()
        .ok_or_else(|| WebhookReceiverError::InvalidInput {
            message: format!("{field} must be an array of strings"),
        })?;

    values
        .iter()
        .enumerate()
        .map(|(index, value)| {
            let entry = value
                .as_str()
                .map(str::trim)
                .filter(|entry| !entry.is_empty())
                .ok_or_else(|| WebhookReceiverError::InvalidInput {
                    message: format!("{field}[{index}] must be a non-empty string"),
                })?;
            Ok(entry.to_string())
        })
        .collect()
}

/// Parse a provider preset from create input.
fn parse_provider(input: &serde_json::Value) -> Result<WebhookProvider, WebhookReceiverError> {
    let Some(provider) = optional_str(input, "provider")? else {
        return Ok(WebhookProvider::default());
    };

    WebhookProvider::from_label(provider).ok_or_else(|| WebhookReceiverError::InvalidInput {
        message: format!("Unsupported provider preset: {provider}"),
    })
}

fn optional_usize_param(
    input: &serde_json::Value,
    field: &str,
    default: usize,
    max: usize,
) -> usize {
    input
        .get(field)
        .and_then(serde_json::Value::as_u64)
        .and_then(|value| usize::try_from(value).ok())
        .filter(|value| *value > 0)
        .map_or(default, |value| value.min(max))
}

fn optional_u64_param(input: &serde_json::Value, field: &str, default: u64, max: u64) -> u64 {
    input
        .get(field)
        .and_then(serde_json::Value::as_u64)
        .filter(|value| *value > 0)
        .map_or(default, |value| value.min(max))
}

fn optional_i64_param(input: &serde_json::Value, field: &str, default: i64, max: i64) -> i64 {
    input
        .get(field)
        .and_then(serde_json::Value::as_i64)
        .filter(|value| *value > 0)
        .map_or(default, |value| value.min(max))
}

fn optional_usize_field(
    input: &serde_json::Value,
    field: &str,
) -> Result<Option<usize>, WebhookReceiverError> {
    let Some(value) = input.get(field) else {
        return Ok(None);
    };
    let raw = value
        .as_u64()
        .ok_or_else(|| WebhookReceiverError::InvalidInput {
            message: format!("{field} must be an unsigned integer"),
        })?;
    let converted = usize::try_from(raw).map_err(|_| WebhookReceiverError::InvalidInput {
        message: format!("{field} is too large"),
    })?;
    Ok(Some(converted))
}

fn parse_headers(
    input: &serde_json::Value,
) -> Result<BTreeMap<String, String>, WebhookReceiverError> {
    let headers = input
        .get("headers")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| WebhookReceiverError::InvalidInput {
            message: "headers must be an object of HTTP header strings".into(),
        })?;
    let mut parsed = BTreeMap::new();
    if headers.len() > MAX_INGRESS_HEADERS {
        return Err(WebhookReceiverError::PayloadTooLarge {
            message: format!("webhook headers exceed {MAX_INGRESS_HEADERS} entries"),
        });
    }
    let mut total_bytes = 0_usize;
    for (key, value) in headers {
        let value = value
            .as_str()
            .ok_or_else(|| WebhookReceiverError::InvalidInput {
                message: format!("header `{key}` must be a string"),
            })?;
        total_bytes = total_bytes
            .saturating_add(key.len())
            .saturating_add(value.len());
        if total_bytes > MAX_INGRESS_HEADER_BYTES {
            return Err(WebhookReceiverError::PayloadTooLarge {
                message: format!("webhook headers exceed {MAX_INGRESS_HEADER_BYTES} bytes"),
            });
        }
        if key.len() > MAX_INGRESS_HEADER_NAME_BYTES {
            return Err(WebhookReceiverError::PayloadTooLarge {
                message: format!("HTTP header names exceed {MAX_INGRESS_HEADER_NAME_BYTES} bytes"),
            });
        }
        if HeaderName::from_bytes(key.as_bytes()).is_err() {
            return Err(WebhookReceiverError::InvalidInput {
                message: "HTTP header names must be valid non-empty tokens".into(),
            });
        }
        // Validate before trimming: otherwise leading or trailing CR/LF can be
        // erased here, and malformed metadata can poison a retained poll page.
        if value
            .chars()
            .any(|character| character != '\t' && character.is_control())
        {
            return Err(WebhookReceiverError::InvalidInput {
                message: "HTTP header values must not contain control characters except tabs"
                    .into(),
            });
        }
        if parsed
            .insert(key.to_ascii_lowercase(), value.trim().to_string())
            .is_some()
        {
            return Err(WebhookReceiverError::InvalidInput {
                message: "HTTP header names must be unique ignoring case".into(),
            });
        }
    }
    Ok(parsed)
}

fn header_value<'a>(headers: &'a BTreeMap<String, String>, header_name: &str) -> Option<&'a str> {
    headers
        .get(&header_name.to_ascii_lowercase())
        .map(String::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

fn validate_ingest_content_type(
    headers: &BTreeMap<String, String>,
    provider: WebhookProvider,
) -> Result<(), WebhookReceiverError> {
    let content_type = header_value(headers, "content-type").ok_or_else(|| {
        WebhookReceiverError::InvalidInput {
            message: "Missing required Content-Type header".into(),
        }
    })?;
    let media_type = content_type
        .split(';')
        .next()
        .unwrap_or(content_type)
        .trim()
        .to_ascii_lowercase();
    let json_like = media_type == "application/json" || media_type.ends_with("+json");
    let provider_form = matches!(provider, WebhookProvider::Twilio | WebhookProvider::Slack)
        && media_type == "application/x-www-form-urlencoded";
    if json_like || provider_form {
        Ok(())
    } else {
        Err(WebhookReceiverError::UnsupportedMediaType {
            content_type: content_type.to_string(),
        })
    }
}

fn ingest_body(
    input: &serde_json::Value,
    max_bytes: usize,
    format: BodyFormat,
) -> Result<IngestBody, WebhookReceiverError> {
    if optional_usize_field(input, "body_size_bytes")?.is_some_and(|size| size > max_bytes) {
        return Err(WebhookReceiverError::PayloadTooLarge {
            message: format!("webhook body exceeds maximum size of {max_bytes} bytes"),
        });
    }

    if format == BodyFormat::SlackForm
        && (input.get("body").is_none()
            || input.get("payload").is_some()
            || input.get("params").is_some())
    {
        return Err(WebhookReceiverError::InvalidInput {
            message: "Slack forms require the raw body without payload or params aliases".into(),
        });
    }

    if let Some(value) = input.get("body") {
        let raw_body = value
            .as_str()
            .ok_or_else(|| WebhookReceiverError::InvalidInput {
                message: "body must be a string containing the raw webhook body".into(),
            })?;
        let body_bytes = raw_body.len();
        if body_bytes > max_bytes {
            return Err(WebhookReceiverError::PayloadTooLarge {
                message: format!("webhook body exceeds maximum size of {max_bytes} bytes"),
            });
        }
        let payload = match format {
            BodyFormat::TwilioForm => parse_twilio_form_body(raw_body)?,
            BodyFormat::SlackForm => parse_slack_form_body(raw_body)?,
            BodyFormat::Json => serde_json::from_str(raw_body).map_err(|error| {
                WebhookReceiverError::InvalidInput {
                    message: format!("webhook body is not valid JSON: {error}"),
                }
            })?,
        };
        return Ok(IngestBody {
            payload,
            raw_body: raw_body.to_string(),
            body_bytes,
        });
    }

    let payload = input
        .get("payload")
        .ok_or_else(|| WebhookReceiverError::InvalidInput {
            message: "Missing required body or payload field".into(),
        })?;
    let payload = if format == BodyFormat::TwilioForm {
        twilio_form_payload(sorted_twilio_params(payload)?)
    } else {
        payload.clone()
    };
    let raw_body =
        serde_json::to_string(&payload).map_err(|error| WebhookReceiverError::Internal {
            message: format!("Failed to serialize webhook payload: {error}"),
        })?;
    let body_bytes = raw_body.len();
    if body_bytes > max_bytes {
        return Err(WebhookReceiverError::PayloadTooLarge {
            message: format!("webhook payload exceeds maximum size of {max_bytes} bytes"),
        });
    }
    Ok(IngestBody {
        payload,
        raw_body,
        body_bytes,
    })
}

fn is_form_content_type(headers: &BTreeMap<String, String>) -> bool {
    header_value(headers, "content-type")
        .and_then(|value| value.split(';').next())
        .is_some_and(|value| {
            value
                .trim()
                .eq_ignore_ascii_case("application/x-www-form-urlencoded")
        })
}

fn parse_twilio_form_body(raw_body: &str) -> Result<Value, WebhookReceiverError> {
    let mut fields = Vec::new();
    for field in raw_body.split('&').filter(|field| !field.is_empty()) {
        if fields.len() >= MAX_FORM_FIELDS {
            return Err(WebhookReceiverError::PayloadTooLarge {
                message: format!("Twilio form exceeds {MAX_FORM_FIELDS} fields"),
            });
        }
        let (name, value) = field.split_once('=').unwrap_or((field, ""));
        fields.push((decode_form_component(name)?, decode_form_component(value)?));
    }
    Ok(twilio_form_payload(fields))
}

/// Slack signs the original form bytes, not a reconstructed field map. Decode
/// once for storage while leaving those bytes unchanged for HMAC and replay.
/// Keep forms disjoint from JSON: Content-Type is not covered by Slack's HMAC.
fn parse_slack_form_body(raw_body: &str) -> Result<Value, WebhookReceiverError> {
    let invalid = || {
        WebhookReceiverError::InvalidInput {
        message: "Slack body must contain one typed interaction payload or unambiguous slash-command fields".into(),
    }
    };
    let mut fields = serde_json::Map::new();
    for (index, field) in raw_body.split('&').enumerate() {
        if index >= MAX_FORM_FIELDS {
            return Err(WebhookReceiverError::PayloadTooLarge {
                message: format!("Slack form exceeds {MAX_FORM_FIELDS} fields"),
            });
        }
        let (name, value) = field.split_once('=').ok_or_else(invalid)?;
        let name = decode_form_component(name)?;
        // JSON punctuation cannot become a form field, even in a polyglot
        // body containing '&command=...'. Reject decoded duplicate aliases.
        if name.is_empty()
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
            || fields.contains_key(&name)
        {
            return Err(invalid());
        }
        fields.insert(name, Value::String(decode_form_component(value)?));
    }
    if let Some(payload) = fields.get("payload") {
        if fields.len() != 1 {
            return Err(invalid());
        }
        let payload: Value =
            serde_json::from_str(payload.as_str().ok_or_else(invalid)?).map_err(|_| invalid())?;
        let kind = payload
            .as_object()
            .and_then(|object| object.get("type"))
            .and_then(Value::as_str)
            .ok_or_else(invalid)?;
        // These interactions support an empty acknowledgement. Suggestions
        // and other synchronous-response protocols require a separate handler;
        // accepting them here would falsely promise a useful provider reply.
        if !matches!(
            kind,
            "block_actions"
                | "interactive_message"
                | "shortcut"
                | "message_action"
                | "view_submission"
                | "view_closed"
        ) {
            return Err(invalid());
        }
        return Ok(payload);
    }
    let command = fields
        .get("command")
        .and_then(Value::as_str)
        .ok_or_else(invalid)?;
    if !command.starts_with('/')
        || command.len() == 1
        || command
            .chars()
            .any(|character| character.is_whitespace() || character.is_control())
    {
        return Err(invalid());
    }
    Ok(Value::Object(fields))
}

fn decode_form_component(value: &str) -> Result<String, WebhookReceiverError> {
    let bytes = value.as_bytes();
    let mut offset = 0;
    while offset < bytes.len() {
        if bytes[offset] == b'%' {
            if bytes
                .get(offset + 1)
                .is_none_or(|byte| !byte.is_ascii_hexdigit())
                || bytes
                    .get(offset + 2)
                    .is_none_or(|byte| !byte.is_ascii_hexdigit())
            {
                return Err(WebhookReceiverError::InvalidInput {
                    message: "Webhook form contains an invalid percent escape".into(),
                });
            }
            offset += 3;
        } else {
            offset += 1;
        }
    }
    let plus_decoded = value.replace('+', " ");
    percent_encoding::percent_decode_str(&plus_decoded)
        .decode_utf8()
        .map(std::borrow::Cow::into_owned)
        .map_err(|_| WebhookReceiverError::InvalidInput {
            message: "Webhook form contains invalid UTF-8".into(),
        })
}

/// Store exactly the canonical name/value set covered by Twilio's signature.
/// Repeated values are sorted and deduplicated, as in Twilio's SDK validator.
fn twilio_form_payload(mut fields: Vec<(String, String)>) -> Value {
    fields.sort();
    fields.dedup();
    let mut payload = serde_json::Map::new();
    for (name, value) in fields {
        match payload.entry(name) {
            serde_json::map::Entry::Vacant(entry) => {
                entry.insert(Value::String(value));
            }
            serde_json::map::Entry::Occupied(mut entry) => {
                let existing = entry.get_mut();
                if let Value::Array(values) = existing {
                    values.push(Value::String(value));
                } else {
                    let first = std::mem::take(existing);
                    *existing = Value::Array(vec![first, Value::String(value)]);
                }
            }
        }
    }
    Value::Object(payload)
}

fn optional_ingest_source_ip(
    input: &serde_json::Value,
) -> Result<Option<String>, WebhookReceiverError> {
    for field in ["source_ip", "remote_addr", "client_ip"] {
        if let Some(value) = optional_str(input, field)?
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            return Ok(Some(value.to_string()));
        }
    }
    Ok(None)
}

fn enforce_source_allowlist(
    endpoint: &WebhookEndpoint,
    source_ip: Option<String>,
) -> Result<(), WebhookReceiverError> {
    if endpoint.allowed_sources.is_empty() {
        return Ok(());
    }
    let source_ip = source_ip.ok_or_else(|| WebhookReceiverError::Forbidden {
        message: "source_ip is required when allowed_sources is configured".into(),
    })?;
    let ip = source_ip
        .parse::<IpAddr>()
        .map_err(|_| WebhookReceiverError::Forbidden {
            message: "source_ip is not a valid IP address".into(),
        })?;
    let mut allowed = false;
    // Creation validates the complete policy. Check every entry here as well:
    // imported or directly constructed endpoint state must not allow a match
    // to hide a malformed trailing range.
    for (index, source) in endpoint.allowed_sources.iter().enumerate() {
        let range = source.parse::<SourceIpRange>().map_err(|reason| {
            WebhookReceiverError::InvalidInput {
                message: format!("allowed_sources[{index}] {reason}"),
            }
        })?;
        allowed |= range.contains(ip);
    }
    if allowed {
        Ok(())
    } else {
        Err(WebhookReceiverError::Forbidden {
            message: "source_ip is not in endpoint allowed_sources".into(),
        })
    }
}

fn verify_endpoint_signature(
    endpoint: &WebhookEndpoint,
    headers: &BTreeMap<String, String>,
    body: &IngestBody,
    input: &serde_json::Value,
    tolerance_seconds: i64,
) -> Result<SignatureProof, WebhookReceiverError> {
    match endpoint.signature_algorithm.to_ascii_lowercase().as_str() {
        "hmac-sha256" => verify_hmac_sha256_signature(endpoint, headers, body),
        "stripe-signature-v1" => {
            verify_stripe_signature(endpoint, headers, body, tolerance_seconds)
        }
        "slack-signature-v0" => verify_slack_signature(endpoint, headers, body, tolerance_seconds),
        "twilio-hmac-sha1" => verify_twilio_signature(endpoint, headers, body, input),
        other => Err(WebhookReceiverError::InvalidInput {
            message: format!("unsupported signature algorithm: {other}"),
        }),
    }
}

fn verify_hmac_sha256_signature(
    endpoint: &WebhookEndpoint,
    headers: &BTreeMap<String, String>,
    body: &IngestBody,
) -> Result<SignatureProof, WebhookReceiverError> {
    let signature = header_value(headers, &endpoint.signature_header).ok_or_else(|| {
        WebhookReceiverError::Unauthorized {
            message: format!("missing signature header {}", endpoint.signature_header),
        }
    })?;
    verify_hmac_sha256_hex(
        &endpoint.signing_secret,
        body.raw_body.as_bytes(),
        signature,
    )?;
    Ok(SignatureProof {
        provider: endpoint.provider.label().to_string(),
        algorithm: endpoint.signature_algorithm.clone(),
        header: endpoint.signature_header.clone(),
        timestamp: None,
        replay_digest: blake3::derive_key(
            "fcp.webhook-receiver.authenticated-body.v1",
            body.raw_body.as_bytes(),
        ),
    })
}

fn verify_stripe_signature(
    endpoint: &WebhookEndpoint,
    headers: &BTreeMap<String, String>,
    body: &IngestBody,
    tolerance_seconds: i64,
) -> Result<SignatureProof, WebhookReceiverError> {
    let signature = header_value(headers, &endpoint.signature_header).ok_or_else(|| {
        WebhookReceiverError::Unauthorized {
            message: format!("missing signature header {}", endpoint.signature_header),
        }
    })?;
    let parsed = parse_stripe_signature_header(signature)?;
    enforce_signature_timestamp(parsed.timestamp, tolerance_seconds, "Stripe")?;
    let signed_payload = format!("{}.{}", parsed.timestamp, body.raw_body);
    let expected = hmac_sha256(&endpoint.signing_secret, signed_payload.as_bytes())?;
    let verified = parsed.v1_signatures.iter().any(|candidate| {
        hex::decode(candidate)
            .is_ok_and(|decoded| decoded.len() == expected.len() && ct_eq(&decoded, &expected))
    });
    if !verified {
        return Err(WebhookReceiverError::Unauthorized {
            message: "Stripe webhook signature verification failed".into(),
        });
    }
    Ok(SignatureProof {
        provider: endpoint.provider.label().to_string(),
        algorithm: endpoint.signature_algorithm.clone(),
        header: endpoint.signature_header.clone(),
        timestamp: Some(parsed.timestamp),
        // Providers can re-sign a retry at a new timestamp. Its authenticated
        // body remains the same delivery even when transport metadata changes.
        replay_digest: blake3::derive_key(
            "fcp.webhook-receiver.authenticated-body.v1",
            body.raw_body.as_bytes(),
        ),
    })
}

fn verify_slack_signature(
    endpoint: &WebhookEndpoint,
    headers: &BTreeMap<String, String>,
    body: &IngestBody,
    tolerance_seconds: i64,
) -> Result<SignatureProof, WebhookReceiverError> {
    let signature = header_value(headers, &endpoint.signature_header).ok_or_else(|| {
        WebhookReceiverError::Unauthorized {
            message: format!("missing signature header {}", endpoint.signature_header),
        }
    })?;
    let timestamp = header_value(headers, "X-Slack-Request-Timestamp")
        .ok_or_else(|| WebhookReceiverError::Unauthorized {
            message: "missing X-Slack-Request-Timestamp header".into(),
        })?
        .parse::<i64>()
        .map_err(|_| WebhookReceiverError::Unauthorized {
            message: "invalid X-Slack-Request-Timestamp header".into(),
        })?;
    enforce_signature_timestamp(timestamp, tolerance_seconds, "Slack")?;
    let signed_payload = format!("v0:{timestamp}:{}", body.raw_body);
    let expected = hmac_sha256(&endpoint.signing_secret, signed_payload.as_bytes())?;
    let candidate =
        signature
            .strip_prefix("v0=")
            .ok_or_else(|| WebhookReceiverError::Unauthorized {
                message: "Slack signature must use v0= prefix".into(),
            })?;
    let decoded = hex::decode(candidate).map_err(|_| WebhookReceiverError::Unauthorized {
        message: "Slack signature is not valid hex".into(),
    })?;
    if decoded.len() != expected.len() || !ct_eq(&decoded, &expected) {
        return Err(WebhookReceiverError::Unauthorized {
            message: "Slack webhook signature verification failed".into(),
        });
    }
    Ok(SignatureProof {
        provider: endpoint.provider.label().to_string(),
        algorithm: endpoint.signature_algorithm.clone(),
        header: endpoint.signature_header.clone(),
        timestamp: Some(timestamp),
        replay_digest: blake3::derive_key(
            "fcp.webhook-receiver.authenticated-body.v1",
            body.raw_body.as_bytes(),
        ),
    })
}

fn verify_twilio_signature(
    endpoint: &WebhookEndpoint,
    headers: &BTreeMap<String, String>,
    body: &IngestBody,
    input: &serde_json::Value,
) -> Result<SignatureProof, WebhookReceiverError> {
    let signature = header_value(headers, &endpoint.signature_header).ok_or_else(|| {
        WebhookReceiverError::Unauthorized {
            message: format!("missing signature header {}", endpoint.signature_header),
        }
    })?;
    let provided = STANDARD
        .decode(signature)
        .map_err(|_| WebhookReceiverError::Unauthorized {
            message: "Twilio signature is not valid base64".into(),
        })?;
    let url = optional_str(input, "url")?
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or(endpoint.url.as_str());
    let parsed_url = validate_twilio_url(url)?;
    let endpoint_url = validate_twilio_url(&endpoint.url)?;
    if parsed_url.scheme() != endpoint_url.scheme()
        || parsed_url.host_str() != endpoint_url.host_str()
        || parsed_url.port_or_known_default() != endpoint_url.port_or_known_default()
        || parsed_url.path() != endpoint_url.path()
    {
        return Err(WebhookReceiverError::Unauthorized {
            message: "Twilio request URL does not match the configured endpoint".into(),
        });
    }
    let mut data_to_sign = url.to_string();
    if is_form_content_type(headers) {
        // Content-Type is not signed. A JSON request signs only its URL, so
        // accepting that URL as an empty form would bypass its body hash.
        if parsed_url
            .query_pairs()
            .any(|(name, _)| name == "bodySHA256")
        {
            return Err(WebhookReceiverError::Unauthorized {
                message: "Twilio form request must not contain a JSON bodySHA256".into(),
            });
        }
        let sorted = sorted_twilio_params(&body.payload)?;
        if let Some(params) = input.get("params")
            && sorted_twilio_params(params)? != sorted
        {
            return Err(WebhookReceiverError::Unauthorized {
                message: "Twilio params do not match the webhook payload".into(),
            });
        }
        for (key, value) in sorted {
            data_to_sign.push_str(&key);
            data_to_sign.push_str(&value);
        }
    } else {
        // Twilio JSON signatures authenticate the full URL, whose bodySHA256
        // query value binds the exact raw bytes. JSON fields are not POST form
        // parameters and must never substitute for that body hash.
        if input.get("body").and_then(Value::as_str).is_none() {
            return Err(WebhookReceiverError::InvalidInput {
                message: "Twilio JSON verification requires the raw body".into(),
            });
        }
        if input
            .get("params")
            .is_some_and(|params| params.as_object().is_none_or(|params| !params.is_empty()))
        {
            return Err(WebhookReceiverError::InvalidInput {
                message: "Twilio JSON verification does not accept form params".into(),
            });
        }
        let mut hashes = parsed_url
            .query_pairs()
            .filter(|(name, _)| name == "bodySHA256");
        let (_, encoded_hash) =
            hashes
                .next()
                .ok_or_else(|| WebhookReceiverError::Unauthorized {
                    message: "Twilio JSON request is missing bodySHA256".into(),
                })?;
        if hashes.next().is_some() {
            return Err(WebhookReceiverError::Unauthorized {
                message: "Twilio JSON request has ambiguous bodySHA256 values".into(),
            });
        }
        if encoded_hash.len() != 64 {
            return Err(WebhookReceiverError::Unauthorized {
                message: "Twilio bodySHA256 must contain exactly 64 hexadecimal characters".into(),
            });
        }
        let provided_hash =
            hex::decode(encoded_hash.as_ref()).map_err(|_| WebhookReceiverError::Unauthorized {
                message: "Twilio bodySHA256 is not valid hexadecimal".into(),
            })?;
        let actual_hash = Sha256::digest(body.raw_body.as_bytes());
        if provided_hash.len() != actual_hash.len() || !ct_eq(&provided_hash, &actual_hash) {
            return Err(WebhookReceiverError::Unauthorized {
                message: "Twilio JSON body hash verification failed".into(),
            });
        }
    }
    let expected = hmac_sha1(&endpoint.signing_secret, data_to_sign.as_bytes())?;
    if provided.len() != expected.len() || !ct_eq(&provided, &expected) {
        return Err(WebhookReceiverError::Unauthorized {
            message: "Twilio webhook signature verification failed".into(),
        });
    }
    Ok(SignatureProof {
        provider: endpoint.provider.label().to_string(),
        algorithm: endpoint.signature_algorithm.clone(),
        header: endpoint.signature_header.clone(),
        timestamp: None,
        // Hash the exact verified string, including the signed URL/query.
        // Twilio concatenates form names and values without separators; JSON
        // serialization would incorrectly distinguish ambiguous field splits.
        // For JSON, the verified URL's bodySHA256 binds the exact raw body.
        replay_digest: blake3::derive_key(
            "fcp.webhook-receiver.twilio-signed-data.v1",
            data_to_sign.as_bytes(),
        ),
    })
}

#[derive(Debug)]
struct StripeSignatureParts {
    timestamp: i64,
    v1_signatures: Vec<String>,
}

fn parse_stripe_signature_header(
    header: &str,
) -> Result<StripeSignatureParts, WebhookReceiverError> {
    let mut timestamp = None;
    let mut v1_signatures = Vec::new();
    for part in header.split(',') {
        let part = part.trim();
        if let Some(raw) = part.strip_prefix("t=") {
            timestamp =
                Some(
                    raw.parse::<i64>()
                        .map_err(|_| WebhookReceiverError::Unauthorized {
                            message: "Stripe signature timestamp is invalid".into(),
                        })?,
                );
        } else if let Some(signature) = part.strip_prefix("v1=") {
            let signature = signature.trim();
            if !signature.is_empty() {
                v1_signatures.push(signature.to_string());
            }
        }
    }
    let timestamp = timestamp.ok_or_else(|| WebhookReceiverError::Unauthorized {
        message: "Stripe signature is missing t= timestamp".into(),
    })?;
    if v1_signatures.is_empty() {
        return Err(WebhookReceiverError::Unauthorized {
            message: "Stripe signature is missing v1= signature".into(),
        });
    }
    Ok(StripeSignatureParts {
        timestamp,
        v1_signatures,
    })
}

fn enforce_signature_timestamp(
    timestamp: i64,
    tolerance_seconds: i64,
    provider: &str,
) -> Result<(), WebhookReceiverError> {
    let now = now_unix_seconds();
    if now.abs_diff(timestamp) > tolerance_seconds as u64 {
        return Err(WebhookReceiverError::Unauthorized {
            message: format!("{provider} webhook signature timestamp is outside allowed tolerance"),
        });
    }
    Ok(())
}

fn verify_hmac_sha256_hex(
    secret: &str,
    data: &[u8],
    signature: &str,
) -> Result<(), WebhookReceiverError> {
    let expected = hmac_sha256(secret, data)?;
    let candidate = signature
        .trim()
        .strip_prefix("sha256=")
        .unwrap_or_else(|| signature.trim());
    let decoded = hex::decode(candidate).map_err(|_| WebhookReceiverError::Unauthorized {
        message: "HMAC-SHA256 signature is not valid hex".into(),
    })?;
    if decoded.len() != expected.len() || !ct_eq(&decoded, &expected) {
        return Err(WebhookReceiverError::Unauthorized {
            message: "HMAC-SHA256 webhook signature verification failed".into(),
        });
    }
    Ok(())
}

fn hmac_sha256(secret: &str, data: &[u8]) -> Result<Vec<u8>, WebhookReceiverError> {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).map_err(|error| {
        WebhookReceiverError::Internal {
            message: format!("failed to initialize HMAC-SHA256 verifier: {error}"),
        }
    })?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

fn hmac_sha1(secret: &str, data: &[u8]) -> Result<Vec<u8>, WebhookReceiverError> {
    let mut mac = HmacSha1::new_from_slice(secret.as_bytes()).map_err(|error| {
        WebhookReceiverError::Internal {
            message: format!("failed to initialize HMAC-SHA1 verifier: {error}"),
        }
    })?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

fn ct_eq(left: &[u8], right: &[u8]) -> bool {
    left.ct_eq(right).into()
}

fn sorted_twilio_params(
    params: &serde_json::Value,
) -> Result<Vec<(String, String)>, WebhookReceiverError> {
    let params = params
        .as_object()
        .ok_or_else(|| WebhookReceiverError::InvalidInput {
            message: "Twilio payload must be an object of form fields".into(),
        })?;
    if params.len() > MAX_FORM_FIELDS {
        return Err(WebhookReceiverError::PayloadTooLarge {
            message: format!("Twilio form exceeds {MAX_FORM_FIELDS} fields"),
        });
    }
    let mut sorted = Vec::with_capacity(params.len());
    let mut remaining_bytes = MAX_BODY_BYTES;
    for (field, value) in params {
        let values = if let Value::Array(values) = value {
            if values.is_empty() {
                return Err(WebhookReceiverError::InvalidInput {
                    message: "Twilio repeated form fields must not be empty arrays".into(),
                });
            }
            values.as_slice()
        } else {
            std::slice::from_ref(value)
        };
        if values.len() > MAX_FORM_FIELDS.saturating_sub(sorted.len()) {
            return Err(WebhookReceiverError::PayloadTooLarge {
                message: format!("Twilio form exceeds {MAX_FORM_FIELDS} fields"),
            });
        }
        for value in values {
            // Repeated values duplicate the field name in the signed input.
            // Bound that expansion before cloning names or string values,
            // including for the optional, otherwise unbounded params alias.
            remaining_bytes = remaining_bytes.checked_sub(field.len()).ok_or_else(|| {
                WebhookReceiverError::PayloadTooLarge {
                    message: format!("Twilio canonical form exceeds {MAX_BODY_BYTES} bytes"),
                }
            })?;
            let value = twilio_param_value_to_string(field, value, remaining_bytes)?;
            remaining_bytes -= value.len();
            sorted.push((field.clone(), value));
        }
    }
    sorted.sort();
    sorted.dedup();
    Ok(sorted)
}

fn twilio_param_value_to_string(
    field: &str,
    value: &serde_json::Value,
    max_bytes: usize,
) -> Result<String, WebhookReceiverError> {
    if value.as_str().is_some_and(|value| value.len() > max_bytes) {
        return Err(WebhookReceiverError::PayloadTooLarge {
            message: format!("Twilio canonical form exceeds {MAX_BODY_BYTES} bytes"),
        });
    }
    let value = match value {
        serde_json::Value::String(value) => value.clone(),
        serde_json::Value::Number(value) => value.to_string(),
        serde_json::Value::Bool(value) => value.to_string(),
        serde_json::Value::Null => String::new(),
        serde_json::Value::Array(_) | serde_json::Value::Object(_) => {
            return Err(WebhookReceiverError::InvalidInput {
                message: format!(
                    "Twilio webhook params field `{field}` must be a scalar string, number, boolean, or null"
                ),
            });
        }
    };
    if value.len() > max_bytes {
        return Err(WebhookReceiverError::PayloadTooLarge {
            message: format!("Twilio canonical form exceeds {MAX_BODY_BYTES} bytes"),
        });
    }
    Ok(value)
}

fn validate_twilio_url(url: &str) -> Result<Url, WebhookReceiverError> {
    let parsed = Url::parse(url).map_err(|error| WebhookReceiverError::InvalidInput {
        message: format!("invalid Twilio webhook url: {error}"),
    })?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(WebhookReceiverError::InvalidInput {
            message: "Twilio webhook url must use http or https".into(),
        });
    }
    if parsed.host_str().is_none() {
        return Err(WebhookReceiverError::InvalidInput {
            message: "Twilio webhook url must include a host".into(),
        });
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(WebhookReceiverError::InvalidInput {
            message: "Twilio webhook url must not include userinfo".into(),
        });
    }
    if parsed.fragment().is_some() {
        return Err(WebhookReceiverError::InvalidInput {
            message: "Twilio webhook url must not include a fragment".into(),
        });
    }
    Ok(parsed)
}

fn event_id_for_ingest(
    input: &serde_json::Value,
    headers: &BTreeMap<String, String>,
    payload: &serde_json::Value,
    endpoint: &WebhookEndpoint,
    raw_body: &str,
) -> Result<String, WebhookReceiverError> {
    for field in ["delivery_id", "event_id", "request_id"] {
        if let Some(value) = optional_str(input, field)?
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            return Ok(value.to_string());
        }
    }
    for header in [
        "X-GitHub-Delivery",
        "X-Request-ID",
        "Stripe-Request-Id",
        "X-Slack-Request-Id",
    ] {
        if let Some(value) = header_value(headers, header) {
            return Ok(value.to_string());
        }
    }
    for field in [
        "id",
        "event_id",
        "eventId",
        "delivery_id",
        "MessageSid",
        "SmsSid",
        "CallSid",
    ] {
        // A Twilio resource can emit multiple status callbacks. Its SID is
        // not a delivery identity, so it must not suppress later statuses.
        if endpoint.provider == WebhookProvider::Twilio
            && matches!(field, "MessageSid" | "SmsSid" | "CallSid")
        {
            continue;
        }
        if let Some(value) = payload
            .get(field)
            .and_then(value_to_event_id_component)
            .filter(|value| !value.is_empty())
        {
            return Ok(value);
        }
    }
    // Form signatures cover a canonical parameter set, not its wire order
    // or percent-escape spelling. Use that same set to deduplicate retries.
    let canonical_form =
        if endpoint.provider == WebhookProvider::Twilio && is_form_content_type(headers) {
            Some(serde_json::to_string(payload).map_err(|error| {
                WebhookReceiverError::Internal {
                    message: format!("Failed to serialize Twilio delivery identity: {error}"),
                }
            })?)
        } else {
            None
        };
    let fingerprint_body = canonical_form.as_deref().unwrap_or(raw_body);
    Ok(format!(
        "evt_{}",
        redacted_hash(&format!("{}:{fingerprint_body}", endpoint.endpoint_id))
    ))
}

fn value_to_event_id_component(value: &serde_json::Value) -> Option<String> {
    match value {
        serde_json::Value::String(value) => {
            let value = value.trim();
            (!value.is_empty()).then(|| value.to_string())
        }
        serde_json::Value::Number(value) => Some(value.to_string()),
        _ => None,
    }
}

fn redacted_event_headers(
    headers: &BTreeMap<String, String>,
    endpoint: &WebhookEndpoint,
) -> HashMap<String, String> {
    headers
        .iter()
        .filter(|(key, _)| !is_sensitive_header(key, endpoint))
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect()
}

fn is_sensitive_header(key: &str, endpoint: &WebhookEndpoint) -> bool {
    let lower = key.to_ascii_lowercase();
    lower == endpoint.signature_header.to_ascii_lowercase()
        || lower.contains("authorization")
        || lower.contains("cookie")
        || lower.contains("signature")
        || lower.contains("secret")
        || lower.contains("token")
        || lower.contains("api-key")
        || lower.contains("api_key")
}

fn request_region_bool(input: &serde_json::Value, field: &str) -> bool {
    input
        .get(field)
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
        })
}

fn now_unix_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            i64::try_from(duration.as_secs()).unwrap_or(i64::MAX)
        })
}

fn redacted_hash(value: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(value.as_bytes());
    let digest = hasher.finalize();
    hex::encode(&digest[..16])
}

fn invalid_request(message: &str) -> FcpError {
    FcpError::InvalidRequest {
        code: 1003,
        message: message.into(),
    }
}

fn requires_execution_approval(operation: &str) -> bool {
    matches!(
        operation,
        "webhook.endpoints.create" | "webhook.endpoints.delete" | "webhook.endpoints.rotate_secret"
    )
}

fn approval_operation_matches(pattern: &str, operation: &str) -> bool {
    pattern == "*"
        || pattern == operation
        || pattern.strip_suffix(".*").is_some_and(|prefix| {
            operation
                .strip_prefix(prefix)
                .is_some_and(|suffix| suffix.starts_with('.'))
        })
}

fn webhook_event_caps() -> serde_json::Value {
    json!({
        "streaming": false,
        "replay": true,
        "min_buffer_events": 0,
        "max_buffer_events_per_endpoint": crate::client::MAX_EVENTS_PER_ENDPOINT,
        "max_retained_event_bytes": crate::client::MAX_RETAINED_EVENT_BYTES_TOTAL,
        "max_retained_event_bytes_per_endpoint": crate::client::MAX_RETAINED_EVENT_BYTES_PER_ENDPOINT,
        "host_forwarded_ingress_operation": WEBHOOK_EVENTS_INGEST_OPERATION,
        "native_listener": false,
    })
}

fn ingress_binding_info() -> serde_json::Value {
    json!({
        "native_listener": {
            "status": INGRESS_LISTENER_STATUS,
            "message": INGRESS_LISTENER_MESSAGE,
        },
        "host_forwarded_operation": {
            "status": HOST_FORWARDED_INGRESS_STATUS,
            "operation": WEBHOOK_EVENTS_INGEST_OPERATION,
            "message": HOST_FORWARDED_INGRESS_MESSAGE,
        },
        "gateway_adapter": {
            "status": GATEWAY_BINDING_STATUS,
            "message": GATEWAY_BINDING_MESSAGE,
        },
    })
}

/// Generate a high-entropy signing secret with a provider-specific prefix.
fn generate_signing_secret(provider: WebhookProvider) -> String {
    let mut bytes = [0_u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    format!(
        "{}{}",
        provider.secret_prefix(),
        URL_SAFE_NO_PAD.encode(bytes)
    )
}

fn public_base_url_policy(public_base_url: &str) -> (bool, bool, String) {
    let parsed = match Url::parse(public_base_url) {
        Ok(parsed) => parsed,
        Err(error) => {
            return (
                false,
                false,
                format!("public_base_url could not be parsed: {error}"),
            );
        }
    };

    let Some(host) = parsed.host_str() else {
        return (false, false, "public_base_url must include a host".into());
    };

    let scheme = parsed.scheme();
    if scheme != "http" && scheme != "https" {
        return (
            false,
            false,
            format!("public_base_url must use http or https, got: {scheme}"),
        );
    }

    if parsed.query().is_some() || parsed.fragment().is_some() {
        return (
            false,
            false,
            "public_base_url must not include query parameters or fragments".into(),
        );
    }

    let local = is_local_test_host(host);
    if scheme != "https" && !local {
        return (
            false,
            false,
            "public_base_url must use https unless it points to a local test host".into(),
        );
    }

    if local {
        (
            true,
            false,
            format!("Local test base URL accepted but not publicly routable: {public_base_url}"),
        )
    } else {
        (
            true,
            true,
            format!("Public base URL accepted: {public_base_url}"),
        )
    }
}

fn is_local_test_host(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "::1")
}

impl WebhookReceiverConnector {
    fn serialize_self_check_report(report: SelfCheckReport) -> FcpResult<serde_json::Value> {
        info!(
            event = "webhook_receiver.provisioning.self_check",
            status = ?report.status,
            reason_code = ?report.reason_code,
            "Webhook receiver self-check completed"
        );

        serde_json::to_value(report).map_err(|error| FcpError::Internal {
            message: format!("Failed to serialize self-check report: {error}"),
        })
    }
}

/// Build a single [`OperationInfo`].
#[allow(clippy::too_many_arguments)]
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
            "webhook.endpoints.delete" => ApprovalMode::Interactive,
            "webhook.endpoints.create" | "webhook.endpoints.rotate_secret" => ApprovalMode::Policy,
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
            "webhook.endpoints.create",
            "Register webhook endpoint metadata with provider-aware verification defaults",
            json!({
                "type": "object",
                "required": ["path"],
                "properties": {
                    "path": { "type": "string", "description": "URL path to provision for a host or gateway ingress adapter" },
                    "provider": { "type": "string", "description": "Provider preset: generic, github, stripe, slack, twilio" },
                    "signing_secret": { "type": "string", "description": "Optional signing secret; omitted values are generated in-memory" },
                    "signature_header": { "type": "string", "description": "Override the expected signature header for generic endpoints" },
                    "signature_algorithm": { "type": "string", "description": "Override the verification algorithm for generic endpoints" },
                    "allowed_sources": { "type": "array", "description": "IP CIDR ranges allowed to send webhooks" }
                }
            }),
            json!({
                "type": "object",
                "required": ["endpoint_id", "url", "provider", "signature_header", "signature_algorithm", "signing_secret", "signing_secret_generated", "secret_last_rotated_at"],
                "properties": {
                    "endpoint_id": { "type": "string" },
                    "url": { "type": "string" },
                    "provider": { "type": "string" },
                    "signature_header": { "type": "string" },
                    "signature_algorithm": { "type": "string" },
                    "recommended_events": { "type": "array" },
                    "signing_secret": { "type": "string" },
                    "signing_secret_generated": { "type": "boolean" },
                    "secret_last_rotated_at": { "type": "string" }
                }
            }),
            "webhook.endpoints.write",
            RiskLevel::Medium,
            SafetyTier::Risky,
            IdempotencyClass::Strict,
            AgentHint {
                when_to_use: "Register webhook endpoint metadata and auto-populate provider verification settings for a host or gateway ingress adapter.".into(),
                common_mistakes: vec![
                    "Using a provider preset with a mismatched signature header or algorithm.".into(),
                    "Configuring a localhost public_base_url and expecting the endpoint to be reachable from external webhook providers.".into(),
                    "Assuming this connector build opens an HTTP listener; native ingress is explicitly deferred.".into(),
                ],
                examples: vec![
                    r#"{"path": "/hooks/github", "provider": "github"}"#.into(),
                    r#"{"path": "/hooks/custom", "provider": "generic", "signature_header": "X-Signature", "signature_algorithm": "hmac-sha256"}"#.into(),
                ],
                related: vec![
                    CapabilityId::from_static("webhook.endpoints.rotate_secret"),
                    CapabilityId::from_static("webhook.endpoints.list"),
                    CapabilityId::from_static("webhook.endpoints.delete"),
                ],
            },
        ),
        op_info(
            "webhook.endpoints.rotate_secret",
            "Rotate the signing secret for an existing webhook endpoint",
            json!({
                "type": "object",
                "required": ["endpoint_id"],
                "properties": {
                    "endpoint_id": { "type": "string" },
                    "signing_secret": { "type": "string", "description": "Optional replacement signing secret; omitted values are generated in-memory" }
                }
            }),
            json!({
                "type": "object",
                "required": ["endpoint_id", "signing_secret", "signing_secret_generated", "secret_last_rotated_at"],
                "properties": {
                    "endpoint_id": { "type": "string" },
                    "url": { "type": "string" },
                    "provider": { "type": "string" },
                    "signature_header": { "type": "string" },
                    "signature_algorithm": { "type": "string" },
                    "recommended_events": { "type": "array" },
                    "signing_secret": { "type": "string" },
                    "signing_secret_generated": { "type": "boolean" },
                    "secret_last_rotated_at": { "type": "string" }
                }
            }),
            "webhook.endpoints.write",
            RiskLevel::Medium,
            SafetyTier::Risky,
            IdempotencyClass::None,
            AgentHint {
                when_to_use: "Rotate a webhook signing secret after suspected exposure or during routine credential hygiene.".into(),
                common_mistakes: vec![
                    "Rotating the local secret without updating the upstream webhook provider configuration.".into(),
                ],
                examples: vec![r#"{"endpoint_id": "ep_abc123"}"#.into()],
                related: vec![
                    CapabilityId::from_static("webhook.endpoints.create"),
                    CapabilityId::from_static("webhook.endpoints.list"),
                ],
            },
        ),
        op_info(
            "webhook.endpoints.delete",
            "Remove a webhook endpoint",
            json!({
                "type": "object",
                "required": ["endpoint_id"],
                "properties": {
                    "endpoint_id": { "type": "string" }
                }
            }),
            json!({ "type": "object" }),
            "webhook.endpoints.write",
            RiskLevel::High,
            SafetyTier::Dangerous,
            IdempotencyClass::Strict,
            AgentHint {
                when_to_use:
                    "Remove a webhook endpoint. Incoming webhooks to this path will be rejected."
                        .into(),
                common_mistakes: vec![
                    "Forgetting to unregister the webhook URL at the sending service before deleting the endpoint.".into(),
                    "Using the endpoint path instead of endpoint_id.".into(),
                ],
                examples: vec![r#"{"endpoint_id": "ep_abc123"}"#.into()],
                related: vec![CapabilityId::from_static("webhook.endpoints.list")],
            },
        ),
        op_info(
            "webhook.endpoints.list",
            "List registered webhook endpoints",
            json!({
                "type": "object",
                "required": [],
                "properties": {}
            }),
            json!({
                "type": "object",
                "required": ["endpoints"],
                "properties": {
                    "endpoints": { "type": "array" }
                }
            }),
            "webhook.endpoints.read",
            RiskLevel::Low,
            SafetyTier::Safe,
            IdempotencyClass::Strict,
            AgentHint {
                when_to_use: "List configured webhook endpoints.".into(),
                common_mistakes: vec![
                    "Assuming the list reflects live registration status at the sending service — it only shows locally registered endpoints.".into(),
                ],
                examples: vec!["{}".into()],
                related: vec![CapabilityId::from_static("webhook.endpoints.create")],
            },
        ),
        op_info(
            WEBHOOK_EVENTS_POLL_OPERATION,
            "Replay webhook events in arrival order with scoped cursors and loss detection",
            json!({
                "type": "object",
                "required": ["endpoint_id"],
                "additionalProperties": false,
                "properties": {
                    "endpoint_id": { "type": "string", "minLength": 1 },
                    "cursor": { "type": "string", "minLength": 1, "maxLength": MAX_EVENT_CURSOR_BYTES },
                    "start": { "type": "string", "enum": ["earliest", "latest"] },
                    "limit": { "type": "integer", "minimum": 1, "maximum": MAX_EVENTS_LIMIT, "default": DEFAULT_EVENTS_LIMIT },
                    "max_bytes": { "type": "integer", "minimum": 1, "maximum": MAX_RETAINED_EVENT_BYTES_PER_ENDPOINT, "default": DEFAULT_EVENT_PAGE_BYTES }
                },
                "not": { "required": ["cursor", "start"] }
            }),
            json!({
                "type": "object",
                "required": ["endpoint_id", "events", "start_cursor", "next_cursor", "has_more", "serialized_event_bytes", "retention"],
                "additionalProperties": false,
                "properties": {
                    "endpoint_id": { "type": "string" },
                    "events": {
                        "type": "array",
                        "maxItems": MAX_EVENTS_LIMIT,
                        "items": {
                            "type": "object",
                            "required": ["sequence", "event_id", "endpoint_id", "received_at", "headers", "payload", "signature_valid", "source_ip_hash"],
                            "additionalProperties": false,
                            "properties": {
                                "sequence": { "type": "integer", "minimum": 0 },
                                "event_id": { "type": "string" },
                                "endpoint_id": { "type": "string" },
                                "received_at": { "type": "string" },
                                "headers": { "type": "object", "additionalProperties": { "type": "string" } },
                                "payload": {},
                                "signature_valid": { "type": "boolean" },
                                "source_ip_hash": { "type": ["string", "null"] }
                            }
                        }
                    },
                    "start_cursor": { "type": "string", "minLength": 1, "maxLength": MAX_EVENT_CURSOR_BYTES },
                    "next_cursor": { "type": "string", "minLength": 1, "maxLength": MAX_EVENT_CURSOR_BYTES },
                    "has_more": { "type": "boolean" },
                    "serialized_event_bytes": { "type": "integer", "minimum": 0, "maximum": MAX_RETAINED_EVENT_BYTES_PER_ENDPOINT },
                    "retention": {
                        "type": "object",
                        "required": ["oldest_available_sequence", "next_sequence", "history_truncated"],
                        "additionalProperties": false,
                        "properties": {
                            "oldest_available_sequence": { "type": ["integer", "null"], "minimum": 0 },
                            "next_sequence": { "type": "integer", "minimum": 0 },
                            "history_truncated": { "type": "boolean" }
                        }
                    }
                }
            }),
            "webhook.events.read",
            RiskLevel::Low,
            SafetyTier::Safe,
            IdempotencyClass::Strict,
            AgentHint {
                when_to_use: "Consume retained events for one endpoint in arrival order, resuming from the returned cursor.".into(),
                common_mistakes: vec![
                    "Sending start with a continuation cursor; start selects only the first page.".into(),
                    "Treating a 410 replay gap or expired cursor as successful delivery; recovery must be explicit.".into(),
                    "Assuming cursors or event bodies survive receiver restart; retention is in-memory.".into(),
                ],
                examples: vec![r#"{"endpoint_id":"ep_abc123","start":"earliest","limit":50}"#.into()],
                related: vec![
                    CapabilityId::from_static("webhook.events.recent"),
                    CapabilityId::from_static("webhook.endpoints.list"),
                ],
            },
        ),
        op_info(
            "webhook.events.recent",
            "Get recent webhook events",
            json!({
                "type": "object",
                "required": [],
                "properties": {
                    "endpoint_id": { "type": "string" },
                    "limit": { "type": "integer", "maximum": 100 },
                    "since_ts": { "type": "string" }
                }
            }),
            json!({
                "type": "object",
                "required": ["events"],
                "properties": {
                    "events": { "type": "array" }
                }
            }),
            "webhook.events.read",
            RiskLevel::Low,
            SafetyTier::Safe,
            IdempotencyClass::Strict,
            AgentHint {
                when_to_use: "Get recent webhook events received on an endpoint.".into(),
                common_mistakes: vec![
                    "Not filtering by endpoint_id and receiving events from all endpoints mixed together.".into(),
                    "Expecting events that failed signature validation to appear in results — they are rejected before storage.".into(),
                ],
                examples: vec![r#"{"endpoint_id": "ep_abc123", "limit": 20}"#.into()],
                related: vec![CapabilityId::from_static("webhook.endpoints.list")],
            },
        ),
        op_info(
            WEBHOOK_EVENTS_INGEST_OPERATION,
            "Process a host-forwarded webhook request through provider-aware ingress guardrails",
            json!({
                "type": "object",
                "required": ["method", "path", "headers"],
                "properties": {
                    "method": { "type": "string", "description": "HTTP method accepted by the host or gateway adapter; POST is required" },
                    "path": { "type": "string", "description": "Webhook request path to route to a registered endpoint" },
                    "url": { "type": "string", "description": "Exact externally visible request URL; Twilio must match the configured endpoint destination" },
                    "headers": { "type": "object", "description": "HTTP headers after host canonicalization" },
                    "body": { "type": "string", "description": "Raw JSON, Twilio form, or Slack command/interaction form body exactly as received" },
                    "payload": { "type": "object", "description": "Parsed payload fallback; raw body is required for Twilio JSON and Slack forms" },
                    "params": { "type": "object", "description": "Optional Twilio form fields; must match the authenticated payload" },
                    "source_ip": { "type": "string", "description": "Client IP resolved by the host adapter for allowlist enforcement" },
                    "client_id": { "type": "string", "description": "Rate-limit key component chosen by the host adapter" },
                    "delivery_id": { "type": "string", "description": "Stable provider delivery ID used for replay suppression" },
                    "body_size_bytes": { "type": "integer", "description": "Host-measured body length for pre-parse body cap enforcement" },
                    "deadline_exceeded": { "type": "boolean", "description": "Set true when the host request-region deadline already expired" },
                    "body_timeout": { "type": "boolean", "description": "Set true when bounded body reading timed out in the host adapter" }
                }
            }),
            json!({
                "type": "object",
                "oneOf": [
                    {
                        "required": ["accepted", "status_code", "event", "ingest_log", "event_caps", "ingress_binding"],
                        "properties": {
                            "accepted": { "const": true },
                            "status_code": { "const": 202 },
                            "event": { "type": "object" },
                            "ingest_log": { "type": "object" },
                            "event_caps": { "type": "object" },
                            "ingress_binding": { "type": "object" }
                        },
                        "not": { "required": ["verification"] }
                    },
                    {
                        "required": ["accepted", "status_code", "verification"],
                        "additionalProperties": false,
                        "properties": {
                            "accepted": { "const": true },
                            "status_code": { "const": 200 },
                            "verification": {
                                "type": "object",
                                "required": ["provider", "kind", "challenge"],
                                "additionalProperties": false,
                                "properties": {
                                    "provider": { "const": "slack" },
                                    "kind": { "const": "url_verification" },
                                    "challenge": {
                                        "type": "string",
                                        "minLength": 1,
                                        "maxLength": MAX_SLACK_CHALLENGE_BYTES,
                                        "description": "Authenticated challenge; at most 4096 UTF-8 bytes with no control characters"
                                    }
                                }
                            }
                        }
                    },
                    {
                        "required": ["accepted", "status_code", "duplicate"],
                        "additionalProperties": false,
                        "properties": {
                            "accepted": { "const": true },
                            "status_code": { "const": 200 },
                            "duplicate": { "const": true }
                        }
                    },
                    {
                        "required": ["accepted", "status_code", "acknowledgement", "duplicate"],
                        "additionalProperties": false,
                        "properties": {
                            "accepted": { "const": true },
                            "status_code": { "const": 200 },
                            "duplicate": { "type": "boolean" },
                            "acknowledgement": {
                                "type": "object",
                                "required": ["provider", "kind"],
                                "additionalProperties": false,
                                "properties": {
                                    "provider": { "const": "slack" },
                                    "kind": { "const": "empty" }
                                }
                            }
                        }
                    }
                ]
            }),
            "webhook.events.write",
            RiskLevel::High,
            SafetyTier::Risky,
            IdempotencyClass::Strict,
            AgentHint {
                when_to_use: "Handle an HTTP webhook request already accepted into an FCP host or gateway request region. The connector verifies route, source, signature, body limits, rate limits, and replay before recording an event. A signed Slack URL-verification exchange returns its bounded challenge without retaining it as an event.".into(),
                common_mistakes: vec![
                    "Calling this operation with a reserialized body that no longer matches the provider signature.".into(),
                    "Forwarding signature, authorization, or cookie headers into downstream event history.".into(),
                    "Treating this as a native HTTP listener; the connector still opens no network socket.".into(),
                ],
                examples: vec![
                    r#"{"method": "POST", "path": "/hooks/github", "headers": {"Content-Type": "application/json", "X-Hub-Signature-256": "sha256=..."}, "body": "{\"id\":\"evt_1\"}", "source_ip": "203.0.113.10"}"#.into(),
                ],
                related: vec![
                    CapabilityId::from_static("webhook.endpoints.create"),
                    CapabilityId::from_static("webhook.events.recent"),
                ],
            },
        ),
        op_info(
            "webhook.health",
            "Report authenticated connector readiness and ingress diagnostics",
            json!({"type": "object"}),
            json!({"type": "object"}),
            "webhook.endpoints.read",
            RiskLevel::Low,
            SafetyTier::Safe,
            IdempotencyClass::Strict,
            AgentHint {
                when_to_use: "Inspect the active webhook receiver and its host-forwarded ingress state.".into(),
                common_mistakes: vec!["A ready receiver does not mean a public HTTP adapter is bound.".into()],
                examples: vec!["{}".into()],
                related: vec![CapabilityId::from_static("webhook.endpoints.list")],
            },
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_allowlist_rejects_malformed_policy_even_after_an_allowed_match() {
        let endpoint = WebhookEndpoint::new(
            "/hooks/policy".into(),
            "secret".into(),
            vec!["203.0.113.0/24".into(), "2001:db8::/129".into()],
            "https://hooks.flywheel.test",
            WebhookProvider::Generic,
            "X-Signature".into(),
            "hmac-sha256".into(),
        );
        assert!(matches!(
            enforce_source_allowlist(&endpoint, Some("203.0.113.10".into())),
            Err(WebhookReceiverError::InvalidInput { .. })
        ));
    }

    const TWILIO_FORM_URL: &str = "https://example.com/myapp.php?foo=1&bar=2";
    const TWILIO_FORM_BODY: &str = "CallSid=CA1234567890ABCDE&Caller=%2B14158675310&Digits=1234&From=%2B14158675310&To=%2B18005551212";
    const TWILIO_FORM_SIGNATURE: &str = "L/OH5YylLD5NRKLltdqwSvS0BnU=";
    const TWILIO_JSON_BODY: &str = "{\"CallSid\":\"CA123\",\"text\":\"hello\"}\n";
    const TWILIO_JSON_URL: &str = "https://example.com/twilio?bodySHA256=68a14dcded4795acd68ffbd71343b19bb3d210267a488c66ecb52f41e5cc453b";
    const TWILIO_JSON_SIGNATURE: &str = "IpXwHS3LnYu8UbfkceUMkviFkO4=";

    #[test]
    fn slack_form_decodes_native_command_without_rewriting_signed_bytes() {
        let raw = "command=%2Fdeploy&text=release+%2B+%E2%9C%93&response_url=https%3A%2F%2Fhooks.slack.com%2Fcommands%2Fprivate&trigger_id=42";
        let body = ingest_body(&json!({"body": raw}), raw.len(), BodyFormat::SlackForm).unwrap();
        assert_eq!(body.raw_body, raw);
        assert_eq!(body.body_bytes, raw.len());
        assert_eq!(body.payload["command"], "/deploy");
        assert_eq!(body.payload["text"], "release + ✓");
        assert_eq!(body.payload["trigger_id"], "42");
        assert_eq!(
            body.payload["response_url"],
            "https://hooks.slack.com/commands/private"
        );
    }

    #[test]
    fn slack_form_unwraps_typed_interactions_without_changing_native_fields() {
        for kind in [
            "block_actions",
            "interactive_message",
            "shortcut",
            "message_action",
            "view_submission",
            "view_closed",
        ] {
            let payload =
                json!({"type": kind, "user": {"id": "U123"}, "actions": [{"value": "a+b & c"}]});
            let encoded = percent_encoding::utf8_percent_encode(
                &payload.to_string(),
                percent_encoding::NON_ALPHANUMERIC,
            )
            .to_string();
            let raw = format!("payload={encoded}");
            let body = ingest_body(&json!({"body": raw}), 4096, BodyFormat::SlackForm).unwrap();
            assert_eq!(body.payload, payload);
            assert_eq!(body.raw_body, raw);
        }
    }

    #[test]
    fn slack_forms_reject_ambiguous_envelopes_and_content_type_polyglots() {
        for raw in [
            "",
            "command",
            "=value",
            "command=deploy",
            "command=%2F",
            "command=%2Fa+b",
            "command=%2Fok&command=%2Fother",
            "command=%2Fok&%63ommand=%2Fother",
            "command=%2Fok&&text=x",
            "command=%2Fok&text=%",
            "command=%2Fok&text=%FF",
            "payload=%7B%7D",
            "payload=%5B%5D",
            "payload=null",
            "payload=%7B%22type%22%3A1%7D",
            "payload=%7B%22type%22%3A%22%22%7D",
            "payload=%7B%22type%22%3A%22url_verification%22%7D",
            "payload=%7B%22type%22%3A%22event_callback%22%7D",
            "payload=%7B%22type%22%3A%22block_suggestion%22%7D",
            "payload=%7B%22type%22%3A%22unknown_interaction%22%7D",
            "payload=%7B%22type%22%3A%22block_actions%22%7D&command=%2Fok",
            "payload=%7B%22type%22%3A%22block_actions%22%7D&%70ayload=%7B%7D",
            r#"{"type":"event_callback","text":"&command=/pretend&text=accepted"}"#,
        ] {
            assert!(
                ingest_body(&json!({"body": raw}), 4096, BodyFormat::SlackForm).is_err(),
                "accepted {raw}"
            );
        }
        let form = "command=%2Fok&text=%7B%22type%22%3A%22url_verification%22%7D";
        assert!(ingest_body(&json!({"body": form}), 4096, BodyFormat::Json).is_err());
    }

    #[test]
    fn slack_forms_require_bounded_raw_input_without_payload_aliases() {
        for input in [
            json!({"payload": {"command": "/ok"}}),
            json!({"body": "command=%2Fok", "payload": {"command": "/other"}}),
            json!({"body": "command=%2Fok", "params": {}}),
            json!({"body": "command=%2Fok", "body_size_bytes": 5000}),
        ] {
            assert!(ingest_body(&input, 4096, BodyFormat::SlackForm).is_err());
        }
        assert!(matches!(
            ingest_body(&json!({"body": "command=%2Fok"}), 5, BodyFormat::SlackForm),
            Err(WebhookReceiverError::PayloadTooLarge { .. })
        ));
        let mut fields = vec!["command=%2Fok".to_owned()];
        fields.extend((0..MAX_FORM_FIELDS).map(|index| format!("field{index}=value")));
        assert!(matches!(
            parse_slack_form_body(&fields.join("&")),
            Err(WebhookReceiverError::PayloadTooLarge { .. })
        ));
    }

    fn twilio_test_endpoint(path: &str) -> WebhookEndpoint {
        WebhookEndpoint::new(
            path.into(),
            "12345".into(),
            Vec::new(),
            "https://example.com",
            WebhookProvider::Twilio,
            "X-Twilio-Signature".into(),
            "twilio-hmac-sha1".into(),
        )
    }

    fn twilio_test_headers(content_type: &str, signature: &str) -> BTreeMap<String, String> {
        parse_headers(&json!({"headers": {
            "Content-Type": content_type,
            "X-Twilio-Signature": signature,
        }}))
        .unwrap()
    }

    #[test]
    fn twilio_native_form_matches_published_signature_vector() {
        // Known-answer vector from https://www.twilio.com/docs/usage/security.
        let input = json!({"url": TWILIO_FORM_URL, "body": TWILIO_FORM_BODY});
        let headers = twilio_test_headers(
            "application/x-www-form-urlencoded; charset=UTF-8",
            TWILIO_FORM_SIGNATURE,
        );
        let body = ingest_body(&input, 4096, BodyFormat::TwilioForm).unwrap();
        assert_eq!(body.body_bytes, TWILIO_FORM_BODY.len());
        assert_eq!(
            body.payload,
            json!({
                "CallSid": "CA1234567890ABCDE", "Caller": "+14158675310",
                "Digits": "1234", "From": "+14158675310", "To": "+18005551212",
            })
        );
        let proof =
            verify_twilio_signature(&twilio_test_endpoint("/myapp.php"), &headers, &body, &input)
                .unwrap();
        assert_eq!(proof.provider, "twilio");
    }

    #[test]
    fn twilio_repeated_fields_use_the_authenticated_canonical_values() {
        // Independently generated with Python's hmac/hashlib, not this verifier.
        let input = json!({
            "url": "https://example.com/twilio?foo=1",
            "body": "Tag=z&Body=Hello+World%21&Tag=a&Tag=z&To=%2B1555",
            "params": {"Body": "Hello World!", "Tag": ["z", "a", "z"], "To": "+1555"},
        });
        let headers = twilio_test_headers(
            "application/x-www-form-urlencoded",
            "2OYKE/ZgQ63cMs42qYt7Y87XHos=",
        );
        let body = ingest_body(&input, 4096, BodyFormat::TwilioForm).unwrap();
        assert_eq!(
            body.payload,
            json!({"Body": "Hello World!", "Tag": ["a", "z"], "To": "+1555"})
        );
        verify_twilio_signature(&twilio_test_endpoint("/twilio"), &headers, &body, &input).unwrap();
    }

    #[test]
    fn twilio_signed_params_cannot_authorize_a_different_stored_payload() {
        let signed_payload = parse_twilio_form_body(TWILIO_FORM_BODY).unwrap();
        let mut input = json!({
            "url": TWILIO_FORM_URL,
            "payload": signed_payload,
            "params": signed_payload,
        });
        let endpoint = twilio_test_endpoint("/myapp.php");
        let headers =
            twilio_test_headers("application/x-www-form-urlencoded", TWILIO_FORM_SIGNATURE);
        let body = ingest_body(&input, 4096, BodyFormat::TwilioForm).unwrap();
        verify_twilio_signature(&endpoint, &headers, &body, &input).unwrap();

        input["payload"]["Digits"] = json!("9999");
        let body = ingest_body(&input, 4096, BodyFormat::TwilioForm).unwrap();
        assert!(matches!(
            verify_twilio_signature(&endpoint, &headers, &body, &input),
            Err(WebhookReceiverError::Unauthorized { .. })
        ));
        input.as_object_mut().unwrap().remove("params");
        assert!(matches!(
            verify_twilio_signature(&endpoint, &headers, &body, &input),
            Err(WebhookReceiverError::Unauthorized { .. })
        ));
    }

    #[test]
    fn twilio_json_authenticates_the_exact_raw_bytes() {
        // SHA256 and HMAC fixture generated independently with Python stdlib.
        let input = json!({"url": TWILIO_JSON_URL, "body": TWILIO_JSON_BODY});
        let headers = twilio_test_headers("application/json", TWILIO_JSON_SIGNATURE);
        let endpoint = twilio_test_endpoint("/twilio");
        let body = ingest_body(&input, 4096, BodyFormat::Json).unwrap();
        verify_twilio_signature(&endpoint, &headers, &body, &input).unwrap();

        let changed = json!({"url": TWILIO_JSON_URL, "body": TWILIO_JSON_BODY.trim_end()});
        let changed_body = ingest_body(&changed, 4096, BodyFormat::Json).unwrap();
        assert_eq!(changed_body.payload, body.payload);
        assert!(matches!(
            verify_twilio_signature(&endpoint, &headers, &changed_body, &changed),
            Err(WebhookReceiverError::Unauthorized { .. })
        ));
    }

    #[test]
    fn twilio_json_requires_raw_body_and_one_valid_hash_without_form_params() {
        let endpoint = twilio_test_endpoint("/twilio");
        let headers = twilio_test_headers("application/json", TWILIO_JSON_SIGNATURE);
        let no_raw = json!({
            "url": TWILIO_JSON_URL, "payload": {"CallSid": "CA123", "text": "hello"},
        });
        let body = ingest_body(&no_raw, 4096, BodyFormat::Json).unwrap();
        assert!(matches!(
            verify_twilio_signature(&endpoint, &headers, &body, &no_raw),
            Err(WebhookReceiverError::InvalidInput { .. })
        ));
        let params = json!({
            "url": TWILIO_JSON_URL, "body": TWILIO_JSON_BODY, "params": {"text": "hello"},
        });
        let body = ingest_body(&params, 4096, BodyFormat::Json).unwrap();
        assert!(matches!(
            verify_twilio_signature(&endpoint, &headers, &body, &params),
            Err(WebhookReceiverError::InvalidInput { .. })
        ));
        for url in [
            "https://example.com/twilio".to_string(),
            format!("{TWILIO_JSON_URL}&bodySHA256=00"),
            format!("https://example.com/twilio?bodySHA256={}", "z".repeat(64)),
            "https://example.com/twilio?bodySHA256=00".to_string(),
        ] {
            let input = json!({"url": url, "body": TWILIO_JSON_BODY});
            let body = ingest_body(&input, 4096, BodyFormat::Json).unwrap();
            assert!(matches!(
                verify_twilio_signature(&endpoint, &headers, &body, &input),
                Err(WebhookReceiverError::Unauthorized { .. })
            ));
        }
    }

    #[test]
    fn twilio_json_signature_cannot_be_replayed_as_an_empty_form() {
        let endpoint = twilio_test_endpoint("/twilio");
        let headers =
            twilio_test_headers("application/x-www-form-urlencoded", TWILIO_JSON_SIGNATURE);
        for raw_body in ["", "="] {
            let input = json!({"url": TWILIO_JSON_URL, "body": raw_body});
            let body = ingest_body(&input, 4096, BodyFormat::TwilioForm).unwrap();
            let error = verify_twilio_signature(&endpoint, &headers, &body, &input).unwrap_err();
            assert!(matches!(error, WebhookReceiverError::Unauthorized { .. }));
            assert!(error.to_string().contains("bodySHA256"));
        }
    }

    #[test]
    fn twilio_valid_signature_is_bound_to_the_configured_destination() {
        let input = json!({"url": TWILIO_FORM_URL, "body": TWILIO_FORM_BODY});
        let body = ingest_body(&input, 4096, BodyFormat::TwilioForm).unwrap();
        let headers =
            twilio_test_headers("application/x-www-form-urlencoded", TWILIO_FORM_SIGNATURE);
        let mut endpoint = twilio_test_endpoint("/myapp.php");
        for destination in [
            "https://example.com/other-route",
            "https://other.example/myapp.php",
            "http://example.com/myapp.php",
            "https://example.com:8443/myapp.php",
        ] {
            endpoint.url = destination.into();
            assert!(matches!(
                verify_twilio_signature(&endpoint, &headers, &body, &input),
                Err(WebhookReceiverError::Unauthorized { .. })
            ));
        }
        endpoint.url = "https://example.com:443/myapp.php".into();
        verify_twilio_signature(&endpoint, &headers, &body, &input).unwrap();
    }

    #[test]
    fn twilio_form_rejects_invalid_encoding_and_bounded_input_expansion() {
        for body in ["Body=%", "Body=%0", "Body=%GG", "Body=%FF"] {
            assert!(matches!(
                parse_twilio_form_body(body),
                Err(WebhookReceiverError::InvalidInput { .. })
            ));
        }
        assert_eq!(
            parse_twilio_form_body("Body=caf%C3%A9+%2B&Empty=&Bare").unwrap(),
            json!({"Body": "café +", "Empty": "", "Bare": ""})
        );
        assert!(matches!(
            ingest_body(&json!({"body": "Body=long"}), 3, BodyFormat::TwilioForm),
            Err(WebhookReceiverError::PayloadTooLarge { .. })
        ));
        assert!(matches!(
            parse_twilio_form_body(&"a=1&".repeat(MAX_FORM_FIELDS + 1)),
            Err(WebhookReceiverError::PayloadTooLarge { .. })
        ));
        let key = "x".repeat(MAX_BODY_BYTES / MAX_FORM_FIELDS + 1);
        let mut expanded = serde_json::Map::new();
        expanded.insert(key, json!(vec![""; MAX_FORM_FIELDS]));
        assert!(matches!(
            sorted_twilio_params(&Value::Object(expanded)),
            Err(WebhookReceiverError::PayloadTooLarge { .. })
        ));
        assert!(matches!(
            sorted_twilio_params(&json!({"Tag": []})),
            Err(WebhookReceiverError::InvalidInput { .. })
        ));
    }

    #[test]
    fn twilio_delivery_ids_preserve_status_changes_and_deduplicate_equivalent_forms() {
        let endpoint = twilio_test_endpoint("/twilio");
        let headers = twilio_test_headers("application/x-www-form-urlencoded", "unused");
        let identity = |raw: &str| {
            let payload = parse_twilio_form_body(raw).unwrap();
            event_id_for_ingest(&json!({}), &headers, &payload, &endpoint, raw).unwrap()
        };
        let queued = identity("MessageSid=SM123&MessageStatus=queued");
        let equivalent = identity("MessageStatus=%71ueued&MessageSid=SM123&MessageSid=SM123");
        let delivered = identity("MessageSid=SM123&MessageStatus=delivered");
        assert_eq!(queued, equivalent);
        assert_ne!(queued, delivered);
        assert_ne!(queued, "SM123");
        assert_eq!(
            event_id_for_ingest(
                &json!({"delivery_id": "trusted-delivery"}),
                &headers,
                &json!({"MessageSid": "SM123"}),
                &endpoint,
                "",
            )
            .unwrap(),
            "trusted-delivery"
        );
    }

    #[test]
    fn verified_body_replay_is_rejected_by_store_after_public_id_or_timestamp_changes() {
        for provider in [
            WebhookProvider::Generic,
            WebhookProvider::GitHub,
            WebhookProvider::Stripe,
            WebhookProvider::Slack,
        ] {
            let mut store = WebhookStore::new();
            let endpoint = store
                .create_endpoint_profile(
                    "/replay".into(),
                    "secret".into(),
                    Vec::new(),
                    provider,
                    provider.default_signature_header().into(),
                    provider.default_signature_algorithm().into(),
                )
                .unwrap();
            let record =
                |store: &mut WebhookStore, raw_body: &str, delivery_id: &str, timestamp: i64| {
                    let input = json!({"body": raw_body, "delivery_id": delivery_id});
                    let mut headers = json!({"Content-Type": "application/json"});
                    let data_to_sign = match provider {
                        WebhookProvider::Generic | WebhookProvider::GitHub => raw_body.to_string(),
                        WebhookProvider::Stripe => format!("{timestamp}.{raw_body}"),
                        WebhookProvider::Slack => format!("v0:{timestamp}:{raw_body}"),
                        WebhookProvider::Twilio => unreachable!(),
                    };
                    let signature =
                        hex::encode(hmac_sha256("secret", data_to_sign.as_bytes()).unwrap());
                    headers[endpoint.signature_header.as_str()] = match provider {
                        WebhookProvider::Generic | WebhookProvider::GitHub => json!(signature),
                        WebhookProvider::Stripe => json!(format!("t={timestamp},v1={signature}")),
                        WebhookProvider::Slack => json!(format!("v0={signature}")),
                        WebhookProvider::Twilio => unreachable!(),
                    };
                    if provider == WebhookProvider::Slack {
                        headers["X-Slack-Request-Timestamp"] = json!(timestamp.to_string());
                    }
                    let headers = parse_headers(&json!({"headers": headers})).unwrap();
                    let body = ingest_body(&input, 4096, BodyFormat::Json).unwrap();
                    let proof =
                        verify_endpoint_signature(&endpoint, &headers, &body, &input, 300).unwrap();
                    let mut event = WebhookEvent::new(
                        endpoint.endpoint_id.clone(),
                        body.payload.clone(),
                        true,
                        None,
                    );
                    event.event_id =
                        event_id_for_ingest(&input, &headers, &body.payload, &endpoint, raw_body)
                            .unwrap();
                    assert_eq!(event.event_id, delivery_id);
                    store.record_authenticated_event(event, proof.replay_digest)
                };
            let timestamp = now_unix_seconds();
            let body = r#"{"event_id":"signed-event","value":1}"#;
            record(&mut store, body, "original", timestamp).unwrap();
            assert!(matches!(
                record(&mut store, body, "changed-public-id", timestamp),
                Err(WebhookReceiverError::DuplicateEvent { .. })
            ));
            assert!(matches!(
                record(&mut store, body, "resigned-retry", timestamp - 1),
                Err(WebhookReceiverError::DuplicateEvent { .. })
            ));
            record(
                &mut store,
                r#"{"event_id":"signed-event","value":2}"#,
                "distinct-body",
                timestamp,
            )
            .unwrap();
            assert_eq!(store.total_event_count(), 2);
            assert_eq!(store.replay_event_count(), 2);
        }
    }

    #[test]
    fn verified_twilio_replay_uses_signed_bytes_and_query_at_store_admission() {
        let mut store = WebhookStore::new();
        store.set_public_base_url("https://example.com").unwrap();
        let endpoint = store
            .create_endpoint_profile(
                "/twilio".into(),
                "12345".into(),
                Vec::new(),
                WebhookProvider::Twilio,
                "X-Twilio-Signature".into(),
                "twilio-hmac-sha1".into(),
            )
            .unwrap();
        let record = |store: &mut WebhookStore, url: &str, raw_body: &str, delivery_id: &str| {
            // These fixtures all authenticate the form suffix ABC, even when
            // their parsed field boundaries or percent encodings differ.
            let signature =
                STANDARD.encode(hmac_sha1("12345", format!("{url}ABC").as_bytes()).unwrap());
            let headers = twilio_test_headers("application/x-www-form-urlencoded", &signature);
            let input = json!({"url": url, "body": raw_body, "delivery_id": delivery_id});
            let body = ingest_body(&input, 4096, BodyFormat::TwilioForm).unwrap();
            let proof = verify_endpoint_signature(&endpoint, &headers, &body, &input, 300).unwrap();
            let mut event = WebhookEvent::new(
                endpoint.endpoint_id.clone(),
                body.payload.clone(),
                true,
                None,
            );
            event.event_id =
                event_id_for_ingest(&input, &headers, &body.payload, &endpoint, raw_body).unwrap();
            assert_eq!(event.event_id, delivery_id);
            store.record_authenticated_event(event, proof.replay_digest)
        };
        let url = "https://example.com/twilio";
        record(&mut store, url, "A=BC", "original").unwrap();
        assert!(matches!(
            record(&mut store, url, "AB=C", "changed-boundary"),
            Err(WebhookReceiverError::DuplicateEvent { .. })
        ));
        assert!(matches!(
            record(&mut store, url, "A=%42C&A=BC", "changed-encoding"),
            Err(WebhookReceiverError::DuplicateEvent { .. })
        ));
        // Signed query context can distinguish callbacks; public IDs remain
        // independently checked, so the second context receives a fresh ID.
        record(
            &mut store,
            &format!("{url}?callback=second"),
            "A=BC",
            "second-query",
        )
        .unwrap();
        assert_eq!(store.total_event_count(), 2);
        assert_eq!(store.replay_event_count(), 2);
    }

    #[test]
    fn rate_limit_capacity_preserves_live_windows_and_reclaims_expired_clients() {
        let config = WebhookReceiverConfig::from_params(&json!({
            "rate_limit_max": 1,
            "rate_limit_window_ms": 1000,
        }))
        .unwrap();
        let mut ingress = IngressState::default();
        ingress
            .enforce_rate_limit("unauthenticated", "first", &config, 100)
            .unwrap();
        for client in 1..MAX_RATE_LIMIT_CLIENTS {
            ingress
                .enforce_rate_limit("unauthenticated", &format!("client-{client}"), &config, 200)
                .unwrap();
        }
        assert!(matches!(
            ingress.enforce_rate_limit("unauthenticated", "overflow", &config, 1099),
            Err(WebhookReceiverError::CapacityExceeded { .. })
        ));
        assert!(matches!(
            ingress.enforce_rate_limit("unauthenticated", "client-1", &config, 1099),
            Err(WebhookReceiverError::CapacityExceeded { .. })
        ));
        assert_eq!(
            ingress.unauthenticated_rate.clients.len(),
            MAX_RATE_LIMIT_CLIENTS
        );

        // Only the first client's window expired. The others must retain
        // their consumed allowance when the new client takes its place.
        ingress
            .enforce_rate_limit("unauthenticated", "overflow", &config, 1100)
            .unwrap();
        assert_eq!(
            ingress.unauthenticated_rate.clients.len(),
            MAX_RATE_LIMIT_CLIENTS
        );
        assert!(
            ingress
                .enforce_rate_limit("unauthenticated", "client-1", &config, 1100)
                .is_err()
        );
        assert!(
            ingress
                .enforce_rate_limit("unauthenticated", "another", &config, 1100)
                .is_err()
        );
        ingress
            .enforce_rate_limit("unauthenticated", "client-1", &config, 1200)
            .unwrap();
        ingress
            .enforce_rate_limit("unauthenticated", "another", &config, 1200)
            .unwrap();
        assert!(ingress.unauthenticated_rate.clients.len() < MAX_RATE_LIMIT_CLIENTS);

        // Authentication stages have independent allowances and capacity.
        ingress
            .enforce_rate_limit("authenticated", "client-1", &config, 1200)
            .unwrap();
        assert_eq!(ingress.authenticated_rate.clients.len(), 1);
    }

    #[test]
    fn ingress_headers_are_bounded_and_reject_case_aliases() {
        let aliases = json!({"headers": {
            "X-Signature": "one",
            "x-signature": "two",
        }});
        assert!(matches!(
            parse_headers(&aliases),
            Err(WebhookReceiverError::InvalidInput { .. })
        ));
        let oversized = json!({"headers": { "x-test": "x".repeat(MAX_INGRESS_HEADER_BYTES) }});
        assert!(matches!(
            parse_headers(&oversized),
            Err(WebhookReceiverError::PayloadTooLarge { .. })
        ));
        let headers: serde_json::Map<String, Value> = (0..=MAX_INGRESS_HEADERS)
            .map(|index| (format!("x-header-{index}"), json!("value")))
            .collect();
        assert!(matches!(
            parse_headers(&json!({"headers": headers})),
            Err(WebhookReceiverError::PayloadTooLarge { .. })
        ));
        let valid =
            parse_headers(&json!({"headers": {"Content-Type": " application/json "}})).unwrap();
        assert_eq!(valid["content-type"], "application/json");
        let name = "x".repeat(MAX_INGRESS_HEADER_NAME_BYTES);
        let valid = parse_headers(&json!({"headers": {(&name): "value"}})).unwrap();
        assert_eq!(valid[&name], "value");
        assert!(matches!(
            parse_headers(&json!({"headers": {(name + "x"): "value"}})),
            Err(WebhookReceiverError::PayloadTooLarge { .. })
        ));
    }

    #[test]
    fn ingress_headers_reject_invalid_names_and_controls_before_normalization() {
        for name in ["", "x bad", "x:bad", "x\r\nbad", "x-\u{e9}"] {
            let input = json!({"headers": {(name): "value"}});
            assert!(matches!(
                parse_headers(&input),
                Err(WebhookReceiverError::InvalidInput { message })
                    if message == "HTTP header names must be valid non-empty tokens"
            ));
        }
        for value in [
            "\rsecret-value",
            "secret-value\n",
            "secret\0value",
            "secret\u{7f}value",
            "secret\u{85}value",
        ] {
            let input = json!({"headers": {"x-metadata": value}});
            assert!(matches!(
                parse_headers(&input),
                Err(WebhookReceiverError::InvalidInput { message })
                    if message == "HTTP header values must not contain control characters except tabs"
            ));
        }
        let valid = parse_headers(&json!({"headers": {
            "X-Metadata": " \tfirst\tsecond \t",
            "X-Label": "caf\u{e9}",
        }}))
        .unwrap();
        assert_eq!(valid["x-metadata"], "first\tsecond");
        assert_eq!(valid["x-label"], "caf\u{e9}");
    }

    #[test]
    fn retained_headers_redact_api_credentials_and_custom_signature_headers() {
        let endpoint = WebhookEndpoint::new(
            "/hooks/metadata".into(),
            "endpoint-secret".into(),
            vec![],
            "https://hooks.example.com",
            WebhookProvider::Generic,
            "X-Proof".into(),
            "hmac-sha256".into(),
        );
        let headers = BTreeMap::from([
            ("content-type".into(), "application/json".into()),
            ("x-delivery-id".into(), "delivery-1".into()),
            ("x-proof".into(), "custom-signature".into()),
            ("authorization".into(), "Bearer secret".into()),
            ("set-cookie".into(), "session=secret".into()),
            ("x-signature".into(), "signature-secret".into()),
            ("x-secret".into(), "secret-value".into()),
            ("x-access-token".into(), "token-secret".into()),
            ("X-API-Key".into(), "api-key-secret".into()),
            ("x_api_key".into(), "api-key-underscore-secret".into()),
        ]);
        assert_eq!(
            redacted_event_headers(&headers, &endpoint),
            HashMap::from([
                ("content-type".into(), "application/json".into()),
                ("x-delivery-id".into(), "delivery-1".into()),
            ])
        );
    }

    #[test]
    fn in_flight_clients_are_bounded_and_released() {
        let config = WebhookReceiverConfig::from_params(&json!({ "in_flight_max": 1 })).unwrap();
        let mut ingress = IngressState::default();
        for client in 0..MAX_RATE_LIMIT_CLIENTS {
            ingress
                .try_acquire(&format!("client-{client}"), &config)
                .unwrap();
        }
        assert!(ingress.try_acquire("new", &config).is_err());
        assert!(ingress.try_acquire("client-0", &config).is_err());
        ingress.release("client-0");
        assert_eq!(ingress.try_acquire("new", &config).unwrap(), 1);
        assert_eq!(ingress.in_flight.len(), MAX_RATE_LIMIT_CLIENTS);
        ingress.release("new");
        ingress.release("new");
        assert_eq!(ingress.in_flight.len(), MAX_RATE_LIMIT_CLIENTS - 1);
    }

    #[test]
    fn require_str_present() {
        let input = json!({"path": "/hooks/github"});
        assert_eq!(require_str(&input, "path").unwrap(), "/hooks/github");
    }

    #[test]
    fn require_str_missing() {
        let input = json!({});
        assert!(require_str(&input, "path").is_err());
    }

    #[test]
    fn require_str_not_string() {
        let input = json!({"path": 42});
        assert!(require_str(&input, "path").is_err());
    }

    #[test]
    fn require_str_null_value() {
        let input = json!({"path": null});
        assert!(require_str(&input, "path").is_err());
    }

    #[test]
    fn operations_info_has_8_operations() {
        let ops = operations_info();
        assert_eq!(ops.len(), 8);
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
            // RiskLevel is a typed enum, always valid by construction
            let _ = op.risk_level;
        }
    }

    #[test]
    fn operations_safety_tiers_valid() {
        let ops = operations_info();
        for op in &ops {
            // SafetyTier is a typed enum, always valid by construction
            let _ = op.safety_tier;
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
        assert!(ids.contains(&"webhook.endpoints.create"));
        assert!(ids.contains(&"webhook.endpoints.rotate_secret"));
        assert!(ids.contains(&"webhook.endpoints.delete"));
        assert!(ids.contains(&"webhook.endpoints.list"));
        assert!(ids.contains(&"webhook.events.recent"));
        assert!(ids.contains(&WEBHOOK_EVENTS_POLL_OPERATION));
        assert!(ids.contains(&WEBHOOK_EVENTS_INGEST_OPERATION));
    }

    #[test]
    fn manifest_is_honest_about_deferred_ingress_listener() {
        let manifest = include_str!("../manifest.toml");

        assert!(manifest.contains("native HTTP ingress is deferred in this build"));
        assert!(manifest.contains("streaming = false"));
        assert!(!manifest.contains("\"network.listen\""));
        assert!(manifest.contains("host-forwarded webhook ingest"));
    }

    #[test]
    fn operations_all_have_idempotency() {
        let ops = operations_info();
        for op in &ops {
            // IdempotencyClass is a typed enum, always present by construction
            let _ = op.idempotency;
        }
    }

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

    #[test]
    fn doctor_result_empty_checks() {
        let r = DoctorResult::from_checks(vec![]);
        assert_eq!(r.status, DoctorStatus::Healthy);
    }

    #[test]
    fn connector_default() {
        let c = WebhookReceiverConnector::default();
        assert!(c.config.is_none());
        assert!(c.session_id.is_none());
    }

    #[test]
    fn connector_new_state() {
        let c = WebhookReceiverConnector::new();
        assert!(c.config.is_none());
        assert!(c.session_id.is_none());
        assert_eq!(c.store.endpoint_count(), 0);
        assert_eq!(c.store.total_event_count(), 0);
    }

    #[test]
    fn require_str_boolean_value() {
        let input = json!({"path": true});
        assert!(require_str(&input, "path").is_err());
    }

    #[test]
    fn require_str_array_value() {
        let input = json!({"path": ["a", "b"]});
        assert!(require_str(&input, "path").is_err());
    }

    #[test]
    fn operations_write_ops_are_not_safe() {
        let ops = operations_info();
        for op in &ops {
            let cap = op.capability.as_ref();
            #[allow(clippy::case_sensitive_file_extension_comparisons)]
            if cap.ends_with(".write") {
                assert_ne!(
                    op.safety_tier,
                    SafetyTier::Safe,
                    "write op {} should not be safe",
                    op.id.as_ref()
                );
            }
        }
    }

    #[test]
    fn require_str_object_value() {
        let input = json!({"path": {"nested": "val"}});
        assert!(require_str(&input, "path").is_err());
    }

    #[test]
    fn require_str_empty_string() {
        let input = json!({"path": ""});
        // Empty string is still a valid string
        assert_eq!(require_str(&input, "path").unwrap(), "");
    }

    #[test]
    fn operations_endpoints_create_capability() {
        let ops = operations_info();
        let op = ops
            .iter()
            .find(|o| o.id.as_ref() == "webhook.endpoints.create")
            .unwrap();
        assert_eq!(op.capability.as_ref(), "webhook.endpoints.write");
        assert_eq!(op.risk_level, RiskLevel::Medium);
        assert_eq!(op.safety_tier, SafetyTier::Risky);
    }

    #[test]
    fn operations_endpoints_rotate_secret_capability() {
        let ops = operations_info();
        let op = ops
            .iter()
            .find(|o| o.id.as_ref() == "webhook.endpoints.rotate_secret")
            .unwrap();
        assert_eq!(op.capability.as_ref(), "webhook.endpoints.write");
        assert_eq!(op.risk_level, RiskLevel::Medium);
        assert_eq!(op.safety_tier, SafetyTier::Risky);
        assert_eq!(op.idempotency, IdempotencyClass::None);
    }

    #[test]
    fn operations_endpoints_delete_capability() {
        let ops = operations_info();
        let op = ops
            .iter()
            .find(|o| o.id.as_ref() == "webhook.endpoints.delete")
            .unwrap();
        assert_eq!(op.capability.as_ref(), "webhook.endpoints.write");
        assert_eq!(op.risk_level, RiskLevel::High);
        assert_eq!(op.safety_tier, SafetyTier::Dangerous);
    }

    #[test]
    fn operations_endpoints_list_capability() {
        let ops = operations_info();
        let op = ops
            .iter()
            .find(|o| o.id.as_ref() == "webhook.endpoints.list")
            .unwrap();
        assert_eq!(op.capability.as_ref(), "webhook.endpoints.read");
    }

    #[test]
    fn operations_events_recent_capability() {
        let ops = operations_info();
        let op = ops
            .iter()
            .find(|o| o.id.as_ref() == "webhook.events.recent")
            .unwrap();
        assert_eq!(op.capability.as_ref(), "webhook.events.read");
    }

    #[test]
    fn operations_events_ingest_capability() {
        let ops = operations_info();
        let op = ops
            .iter()
            .find(|o| o.id.as_ref() == WEBHOOK_EVENTS_INGEST_OPERATION)
            .unwrap();
        assert_eq!(op.capability.as_ref(), "webhook.events.write");
        assert_eq!(op.risk_level, RiskLevel::High);
        assert_eq!(op.safety_tier, SafetyTier::Risky);
    }

    #[test]
    fn doctor_result_multiple_critical_failures() {
        let checks = vec![
            DoctorCheck {
                name: "a".into(),
                passed: false,
                message: Some("fail a".into()),
                critical: true,
            },
            DoctorCheck {
                name: "b".into(),
                passed: false,
                message: Some("fail b".into()),
                critical: true,
            },
        ];
        let r = DoctorResult::from_checks(checks);
        assert_eq!(r.status, DoctorStatus::Unhealthy);
        assert_eq!(r.checks.len(), 2);
    }

    #[test]
    fn doctor_check_serializes_message_when_some() {
        let check = DoctorCheck {
            name: "test".into(),
            passed: false,
            message: Some("error detail".into()),
            critical: true,
        };
        let v = serde_json::to_value(&check).unwrap();
        assert_eq!(v["message"], "error detail");
    }

    #[test]
    fn doctor_check_skips_message_when_none() {
        let check = DoctorCheck {
            name: "test".into(),
            passed: true,
            message: None,
            critical: false,
        };
        let v = serde_json::to_value(&check).unwrap();
        assert!(v.get("message").is_none());
    }

    #[test]
    fn doctor_status_serialize_lowercase() {
        let v = serde_json::to_value(DoctorStatus::Healthy).unwrap();
        assert_eq!(v, "healthy");
        let v = serde_json::to_value(DoctorStatus::Degraded).unwrap();
        assert_eq!(v, "degraded");
        let v = serde_json::to_value(DoctorStatus::Unhealthy).unwrap();
        assert_eq!(v, "unhealthy");
    }

    #[test]
    fn doctor_status_deserialize_lowercase() {
        let s: DoctorStatus = serde_json::from_value(json!("healthy")).unwrap();
        assert_eq!(s, DoctorStatus::Healthy);
        let s: DoctorStatus = serde_json::from_value(json!("degraded")).unwrap();
        assert_eq!(s, DoctorStatus::Degraded);
        let s: DoctorStatus = serde_json::from_value(json!("unhealthy")).unwrap();
        assert_eq!(s, DoctorStatus::Unhealthy);
    }

    #[test]
    fn doctor_result_clone() {
        let r = DoctorResult::from_checks(vec![DoctorCheck {
            name: "a".into(),
            passed: true,
            message: None,
            critical: true,
        }]);
        #[allow(clippy::redundant_clone)]
        let cloned = r.clone();
        assert_eq!(cloned.status, DoctorStatus::Healthy);
        assert_eq!(cloned.checks.len(), 1);
    }

    #[test]
    fn doctor_result_debug() {
        let r = DoctorResult::from_checks(vec![]);
        let dbg = format!("{r:?}");
        assert!(dbg.contains("DoctorResult"));
    }

    #[test]
    fn doctor_check_debug() {
        let check = DoctorCheck {
            name: "config".into(),
            passed: true,
            message: None,
            critical: true,
        };
        let dbg = format!("{check:?}");
        assert!(dbg.contains("DoctorCheck"));
    }

    #[test]
    fn doctor_check_clone() {
        let check = DoctorCheck {
            name: "test".into(),
            passed: false,
            message: Some("msg".into()),
            critical: true,
        };
        #[allow(clippy::redundant_clone)]
        let cloned = check.clone();
        assert_eq!(cloned.name, "test");
        assert!(!cloned.passed);
        assert_eq!(cloned.message, Some("msg".into()));
        assert!(cloned.critical);
    }

    #[test]
    fn doctor_result_deserialize_roundtrip() {
        let r = DoctorResult::from_checks(vec![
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
        ]);
        let s = serde_json::to_string(&r).unwrap();
        let r2: DoctorResult = serde_json::from_str(&s).unwrap();
        assert_eq!(r2.status, DoctorStatus::Degraded);
        assert_eq!(r2.checks.len(), 2);
    }

    #[test]
    fn parse_provider_defaults_to_generic() {
        let input = json!({});
        assert_eq!(parse_provider(&input).unwrap(), WebhookProvider::Generic);
    }

    #[test]
    fn parse_provider_rejects_unknown_values() {
        let input = json!({"provider": "unknown"});
        assert!(parse_provider(&input).is_err());
    }

    #[test]
    fn parse_string_array_rejects_blank_entries() {
        let input = json!({"allowed_sources": ["10.0.0.0/8", "  "]});
        assert!(parse_string_array(&input, "allowed_sources").is_err());
    }

    #[test]
    fn public_base_url_policy_accepts_https_host() {
        let (accepted, routable, message) = public_base_url_policy("https://hooks.flywheel.test");
        assert!(accepted);
        assert!(routable);
        assert!(message.contains("accepted"));
    }

    #[test]
    fn public_base_url_policy_marks_localhost_degraded() {
        let (accepted, routable, message) = public_base_url_policy("http://localhost:8080");
        assert!(accepted);
        assert!(!routable);
        assert!(message.contains("not publicly routable"));
    }
}
