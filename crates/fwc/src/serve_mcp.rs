//! MCP server module for exposing connectors as MCP tools via JSON-RPC 2.0.
//!
//! This module implements the data layer of `fwc serve-mcp`. It defines the
//! JSON-RPC protocol types, MCP server state, and request-handling logic. The
//! stdio transport stays small and delegates tool execution to a callback so
//! the CLI can reuse the existing invoke planning path.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use fcp_async_core::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};
use fcp_core::{ConnectorHealth, RateLimitDeclarations};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::history::{HistoryFilter, HistoryScope, HistoryStore};
use crate::mcp_resources::{
    self, McpPrompt as RegistryPrompt, McpResource as RegistryResource, McpResourceRegistry,
    ParsedUri,
};
use crate::readiness::DiscoveredConnector;
use crate::zone_scope::{
    ToolCapabilityToken, ViolationReason, ZoneId, ZoneRegistry, ZoneScopedTool, ZoneViolation,
    validate_tool_call,
};
use crate::{catalog, export_tools};

pub(crate) mod cancellation;
mod transport;

use transport::parse_jsonrpc_request;
#[cfg(test)]
pub use transport::{
    INTERNAL_ERROR, INVALID_PARAMS, INVALID_REQUEST, METHOD_NOT_FOUND, PARSE_ERROR,
};
pub use transport::{JsonRpcError, JsonRpcRequest, JsonRpcResponse, McpCallContext};

// ── Transport Mode ──────────────────────────────────────────────────────

/// Transport mode for the MCP server.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportMode {
    /// Standard I/O (newline-delimited JSON).
    #[default]
    Stdio,
    /// Server-Sent Events over HTTP.
    Sse {
        /// Port to listen on.
        port: u16,
    },
}

impl std::fmt::Display for TransportMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Stdio => write!(f, "stdio"),
            Self::Sse { port } => write!(f, "sse:{port}"),
        }
    }
}

// ── MCP Server Configuration ────────────────────────────────────────────

/// Configuration for the MCP server.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct McpServerConfig {
    /// Transport mode (stdio or SSE).
    pub transport: TransportMode,
    /// Optional zone filter — only expose connectors in this zone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone_filter: Option<String>,
    /// Effective invocation zone used to scope local history, even when the
    /// operator leaves the tool inventory unfiltered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history_zone: Option<String>,
    /// Optional connector filter — only expose this specific connector.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connector_filter: Option<String>,
    /// Optional risk ceiling — only expose tools at or below this risk level.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk_max: Option<String>,
    /// Whether to expose resources.
    #[serde(default = "default_true")]
    pub include_resources: bool,
    /// Whether to expose prompts.
    #[serde(default = "default_true")]
    pub include_prompts: bool,
}

const fn default_true() -> bool {
    true
}

impl Default for McpServerConfig {
    fn default() -> Self {
        Self {
            transport: TransportMode::default(),
            zone_filter: None,
            history_zone: None,
            connector_filter: None,
            risk_max: None,
            include_resources: true,
            include_prompts: true,
        }
    }
}

impl McpServerConfig {
    /// Create a new config with defaults.
    pub fn new() -> Self {
        Self::default()
    }

    /// Builder: set transport mode.
    pub const fn with_transport(mut self, transport: TransportMode) -> Self {
        self.transport = transport;
        self
    }

    /// Builder: set zone filter.
    pub fn with_zone_filter(mut self, zone: impl Into<String>) -> Self {
        self.zone_filter = Some(zone.into());
        self
    }

    /// Builder: bind local history to the effective invocation zone.
    pub fn with_history_zone(mut self, zone: impl Into<String>) -> Self {
        self.history_zone = Some(zone.into());
        self
    }

    /// Builder: set connector filter.
    pub fn with_connector_filter(mut self, connector: impl Into<String>) -> Self {
        self.connector_filter = Some(connector.into());
        self
    }

    /// Builder: set the maximum risk level to expose (inclusive).
    pub fn with_risk_max(mut self, risk_max: impl Into<String>) -> Self {
        self.risk_max = Some(risk_max.into());
        self
    }

    /// Builder: disable resources.
    pub const fn without_resources(mut self) -> Self {
        self.include_resources = false;
        self
    }

    /// Builder: disable prompts.
    pub const fn without_prompts(mut self) -> Self {
        self.include_prompts = false;
        self
    }
}

// ── MCP Server Info ─────────────────────────────────────────────────────

/// Server identity and protocol version.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct McpServerInfo {
    /// Server name.
    pub name: String,
    /// Server version.
    pub version: String,
    /// MCP protocol version supported.
    pub protocol_version: String,
}

impl Default for McpServerInfo {
    fn default() -> Self {
        Self {
            name: "fwc".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            protocol_version: "2024-11-05".to_string(),
        }
    }
}

impl McpServerInfo {
    /// Return the server name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Return the server version.
    pub fn version(&self) -> &str {
        &self.version
    }

    /// Return the protocol version.
    pub fn protocol_version(&self) -> &str {
        &self.protocol_version
    }
}

// ── MCP Tool Definition ─────────────────────────────────────────────────

/// An MCP tool registered with the server.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct McpToolDefinition {
    /// Tool name (unique identifier for the tool).
    pub name: String,
    /// Human-readable description of what the tool does.
    pub description: String,
    /// JSON Schema describing the tool's input parameters.
    #[serde(rename = "inputSchema")]
    pub input_schema: Value,
    /// Connector that provides this tool.
    pub connector_id: String,
    /// Exact live connector identity used for invocation, when inventory proved it.
    ///
    /// Presentation and resource filters retain the readable connector selector;
    /// live execution must not resolve that selector to a different installed
    /// connector after the tool's zone envelope has been checked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_connector_id: Option<String>,
    /// Private binding to the host's deployment version and complete operation
    /// descriptor, including authority fields absent from the MCP projection.
    #[serde(skip)]
    pub(crate) live_contract_digest: Option<[u8; 32]>,
    /// Host deployment version bound into the live contract and its observations.
    #[serde(skip)]
    pub(crate) live_connector_version: Option<semver::Version>,
    /// Operation within the connector.
    pub operation_id: String,
    /// Optional MCP annotations preserved from the export surface.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub annotations: Option<export_tools::McpToolAnnotations>,
    /// Truthfulness metadata describing the inventory source for this tool.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<catalog::ExportedToolProvenance>,
    /// Zones where this tool may be exposed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub supported_zones: Vec<String>,
}

impl McpToolDefinition {
    /// Create a new tool definition.
    pub fn new(
        name: impl Into<String>,
        description: impl Into<String>,
        input_schema: Value,
        connector_id: impl Into<String>,
        operation_id: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            description: description.into(),
            input_schema,
            connector_id: connector_id.into(),
            runtime_connector_id: None,
            live_contract_digest: None,
            live_connector_version: None,
            operation_id: operation_id.into(),
            annotations: None,
            provenance: None,
            supported_zones: Vec::new(),
        }
    }

    /// Return the tool name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Return the connector that provides this tool.
    pub fn connector_id(&self) -> &str {
        &self.connector_id
    }

    /// Return the exact live identity, or the selector for non-runtime definitions.
    pub fn execution_connector_id(&self) -> &str {
        self.runtime_connector_id
            .as_deref()
            .unwrap_or(&self.connector_id)
    }

    /// Attach an exact identity from authenticated host inventory.
    pub fn with_runtime_connector_id(mut self, connector_id: impl Into<String>) -> Self {
        self.runtime_connector_id = Some(connector_id.into());
        self
    }

    pub(crate) fn with_live_contract_digest(mut self, digest: [u8; 32]) -> Self {
        self.live_contract_digest = Some(digest);
        self
    }

    pub(crate) fn with_live_connector_version(mut self, version: semver::Version) -> Self {
        self.live_connector_version = Some(version);
        self
    }

    /// Return the operation id.
    pub fn operation_id(&self) -> &str {
        &self.operation_id
    }

    /// Builder: attach supported zones to this tool.
    pub fn with_supported_zones(mut self, mut supported_zones: Vec<String>) -> Self {
        supported_zones.sort();
        supported_zones.dedup();
        self.supported_zones = supported_zones;
        self
    }

    /// Builder: attach MCP annotations to this tool.
    pub fn with_annotations(
        mut self,
        annotations: Option<export_tools::McpToolAnnotations>,
    ) -> Self {
        self.annotations = annotations;
        self
    }

    /// Builder: attach provenance metadata to this tool.
    pub fn with_provenance(mut self, provenance: catalog::ExportedToolProvenance) -> Self {
        self.provenance = Some(provenance);
        self
    }

    /// Return the supported zones.
    pub fn supported_zones(&self) -> &[String] {
        &self.supported_zones
    }

    /// Whether the tool can be exposed in the given zone.
    pub fn supports_zone(&self, zone: &str) -> bool {
        self.supported_zones.is_empty()
            || self
                .supported_zones
                .iter()
                .any(|candidate| zone_selector_matches(candidate, zone))
    }
}

fn zone_selector_matches(selector: &str, zone: &str) -> bool {
    selector == zone
        || (selector == fcp_manifest::ZonePattern::PROJECT_WILDCARD
            && zone
                .parse::<fcp_core::ZoneId>()
                .is_ok_and(|zone| zone.as_str().starts_with("z:project:")))
}

// ── MCP Resource Entry ──────────────────────────────────────────────────

/// A resource registered with the MCP server.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct McpResourceEntry {
    /// Resource URI.
    pub uri: String,
    /// Human-readable name.
    pub name: String,
    /// Description of the resource.
    pub description: String,
    /// MIME type of the resource content.
    #[serde(rename = "mimeType")]
    pub mime_type: String,
}

impl McpResourceEntry {
    /// Create a new resource entry.
    pub fn new(
        uri: impl Into<String>,
        name: impl Into<String>,
        description: impl Into<String>,
        mime_type: impl Into<String>,
    ) -> Self {
        Self {
            uri: uri.into(),
            name: name.into(),
            description: description.into(),
            mime_type: mime_type.into(),
        }
    }

    /// Return the resource URI.
    pub fn uri(&self) -> &str {
        &self.uri
    }

    /// Return the resource name.
    pub fn name(&self) -> &str {
        &self.name
    }

    fn from_registry(resource: &RegistryResource) -> Self {
        Self::new(
            resource.uri.clone(),
            resource.name.clone(),
            resource.description.clone(),
            resource.mime_type.clone(),
        )
    }
}

// ── MCP Prompt Entry ────────────────────────────────────────────────────

/// A prompt registered with the MCP server.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct McpPromptEntry {
    /// Prompt name.
    pub name: String,
    /// Human-readable description.
    pub description: String,
    /// Arguments accepted by this prompt.
    pub arguments: Vec<PromptArgDef>,
}

impl McpPromptEntry {
    /// Create a new prompt entry.
    pub fn new(name: impl Into<String>, description: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            description: description.into(),
            arguments: Vec::new(),
        }
    }

    /// Builder: add an argument.
    pub fn with_argument(mut self, arg: PromptArgDef) -> Self {
        self.arguments.push(arg);
        self
    }

    /// Return the prompt name.
    pub fn name(&self) -> &str {
        &self.name
    }

    fn from_registry(prompt: &RegistryPrompt) -> Self {
        let mut entry = Self::new(prompt.uri.clone(), prompt.description.clone());
        for argument in &prompt.arguments {
            entry = entry.with_argument(if argument.required {
                PromptArgDef::required(argument.name.clone(), argument.description.clone())
            } else {
                PromptArgDef::optional(argument.name.clone(), argument.description.clone())
            });
        }
        entry
    }
}

/// A single prompt argument definition.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PromptArgDef {
    /// Argument name.
    pub name: String,
    /// Human-readable description.
    pub description: String,
    /// Whether this argument is required.
    pub required: bool,
}

impl PromptArgDef {
    /// Create a required argument.
    pub fn required(name: impl Into<String>, desc: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            description: desc.into(),
            required: true,
        }
    }

    /// Create an optional argument.
    pub fn optional(name: impl Into<String>, desc: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            description: desc.into(),
            required: false,
        }
    }
}

// ── Discovered Operation Entry ──────────────────────────────────────────

/// Minimal operation record used to populate MCP tools
/// without pulling in the full [`crate::readiness::DiscoveredOperation`]
/// dependency graph.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DiscoveredOperationEntry {
    /// Connector that owns this operation (e.g. `"github"`).
    pub connector_id: String,
    /// Operation identifier (e.g. `"list_issues"`).
    pub operation_id: String,
    /// Human-readable description.
    pub description: String,
    /// JSON Schema for the operation's input.
    pub input_schema: Value,
}

impl DiscoveredOperationEntry {
    /// Create a new operation entry.
    pub fn new(
        connector_id: impl Into<String>,
        operation_id: impl Into<String>,
        description: impl Into<String>,
        input_schema: Value,
    ) -> Self {
        Self {
            connector_id: connector_id.into(),
            operation_id: operation_id.into(),
            description: description.into(),
            input_schema,
        }
    }

    /// Return the fully-qualified tool name.
    pub fn tool_name(&self) -> String {
        format!("{}.{}", self.connector_id, self.operation_id)
    }
}

// ── MCP Server State ────────────────────────────────────────────────────

/// Host observations collected with the exact connector's tool inventory.
#[derive(Clone, Debug, Serialize)]
pub struct McpConnectorTelemetry {
    /// Canonical identity used by the host, never a presentation alias.
    pub runtime_connector_id: String,
    /// Deployment version checked against the same discovery generation.
    pub version: semver::Version,
    /// Last health value reported by the host.
    pub health: ConnectorHealth,
    /// Evidence that the health value came from an actual observation.
    pub last_health_check: Option<DateTime<Utc>>,
    /// Configured limits; these do not measure current quota consumption.
    pub rate_limits: Option<RateLimitDeclarations>,
    /// Validated read origin and executor route returned by the selected host.
    pub read_provenance: Value,
    /// Bind observations to the deployment/operation contracts loaded with them.
    #[serde(skip)]
    pub(crate) tool_contracts: BTreeMap<String, [u8; 32]>,
}

impl McpConnectorTelemetry {
    fn matches_tool(&self, tool: &McpToolDefinition) -> bool {
        tool.runtime_connector_id.as_deref() == Some(self.runtime_connector_id.as_str())
            && tool.live_connector_version.as_ref() == Some(&self.version)
            && tool.live_contract_digest.is_some()
            && self.tool_contracts.get(&tool.operation_id) == tool.live_contract_digest.as_ref()
    }
}

/// One atomic live inventory, including observations read with its contracts.
#[derive(Clone, Debug, Default, Serialize)]
pub struct McpLiveSnapshot {
    /// Complete tool inventory for the selected connector identities.
    pub tools: Vec<McpToolDefinition>,
    /// Observations indexed by exact runtime identity.
    pub connector_telemetry: BTreeMap<String, McpConnectorTelemetry>,
}

/// Holds the complete state for the MCP server: tools, resources, prompts,
/// configuration, and server identity.
#[derive(Clone, Debug, Default)]
pub struct McpServerState {
    /// Registered MCP tools.
    pub tools: Vec<McpToolDefinition>,
    /// Registered MCP resources.
    pub resources: Vec<McpResourceEntry>,
    /// Registered MCP prompts.
    pub prompts: Vec<McpPromptEntry>,
    /// Server configuration.
    pub config: McpServerConfig,
    /// Server identity info.
    pub server_info: McpServerInfo,
    /// Host observations published atomically with the current tools.
    pub connector_telemetry: BTreeMap<String, McpConnectorTelemetry>,
}

impl McpServerState {
    /// Create a new builder for `McpServerState`.
    pub fn builder() -> McpServerBuilder {
        McpServerBuilder::default()
    }

    /// Return the number of registered tools.
    pub fn tool_count(&self) -> usize {
        self.tools.len()
    }

    /// Return the number of registered resources.
    pub fn resource_count(&self) -> usize {
        self.resources.len()
    }

    /// Return the number of registered prompts.
    pub fn prompt_count(&self) -> usize {
        self.prompts.len()
    }

    /// Look up a tool by name.
    pub fn find_tool(&self, name: &str) -> Option<&McpToolDefinition> {
        self.tools.iter().find(|t| t.name == name)
    }

    /// Look up a resource by URI.
    pub fn find_resource(&self, uri: &str) -> Option<&McpResourceEntry> {
        self.resources.iter().find(|r| r.uri == uri)
    }

    /// Look up a prompt by name.
    pub fn find_prompt(&self, name: &str) -> Option<&McpPromptEntry> {
        self.prompts.iter().find(|p| p.name == name)
    }

    /// Return tools filtered by connector id.
    pub fn tools_for_connector(&self, connector_id: &str) -> Vec<&McpToolDefinition> {
        self.tools
            .iter()
            .filter(|t| t.connector_id == connector_id)
            .collect()
    }
}

/// Convenience constructor: build an `McpServerState` from a list of
/// [`DiscoveredOperationEntry`] values.
pub fn from_operations(ops: &[DiscoveredOperationEntry]) -> McpServerState {
    let tools = ops.iter().map(|op| {
        McpToolDefinition::new(
            op.tool_name(),
            &op.description,
            op.input_schema.clone(),
            &op.connector_id,
            &op.operation_id,
        )
    });
    state_from_tools(tools, McpServerConfig::default())
}

/// Build an MCP server state from discovered connectors.
pub fn state_from_connectors(
    connectors: &[&DiscoveredConnector],
    config: McpServerConfig,
) -> Result<McpServerState> {
    let options = export_tools::ExportOptions::default();
    let tools = connectors
        .iter()
        .flat_map(|connector| {
            connector.operations.iter().map(|operation| {
                let tool = export_tools::try_to_mcp_tool(operation, &options)?;
                Ok(McpToolDefinition::new(
                    tool.name.clone(),
                    tool.description,
                    tool.input_schema,
                    connector.slug.clone(),
                    operation.preferred_selector.clone(),
                )
                .with_annotations(tool.annotations)
                .with_provenance(catalog::tool_provenance(
                    &tool.name,
                    &connector.slug,
                    catalog::ToolInventorySource::WorkspaceManifest,
                    catalog::ToolAvailability::Unknown,
                ))
                .with_supported_zones(connector.supported_zones.clone()))
            })
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(state_from_tools(tools, config))
}

/// Build an MCP server state from already-prepared tool definitions.
#[must_use]
pub fn state_from_tools<I>(tools: I, config: McpServerConfig) -> McpServerState
where
    I: IntoIterator<Item = McpToolDefinition>,
{
    let tools: Vec<McpToolDefinition> = tools.into_iter().collect();
    let registry = registry_from_tools(&tools);
    let mut builder = McpServerState::builder().with_config(config);
    for tool in &tools {
        builder = builder.with_tool(tool.clone());
    }
    for resource in registry.list_resources() {
        builder = builder.with_resource(McpResourceEntry::from_registry(resource));
    }
    for prompt in registry.list_prompts() {
        builder = builder.with_prompt(McpPromptEntry::from_registry(prompt));
    }
    builder.build()
}

/// Build live state only after tools and observations pass their joint bounds.
pub fn state_from_live_snapshot(
    snapshot: McpLiveSnapshot,
    config: McpServerConfig,
) -> Result<McpServerState> {
    validate_live_snapshot(&snapshot.tools, &snapshot.connector_telemetry)?;
    let mut state = state_from_tools(snapshot.tools, config);
    state.connector_telemetry = snapshot.connector_telemetry;
    Ok(state)
}

fn registry_from_tools(tools: &[McpToolDefinition]) -> McpResourceRegistry {
    let mut operations_by_connector: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for tool in tools {
        operations_by_connector
            .entry(tool.connector_id.clone())
            .or_default()
            .insert(tool.operation_id.clone());
    }

    let mut registry = McpResourceRegistry::new();
    for (connector_id, operations) in &operations_by_connector {
        registry.register_connector(connector_id);
        for operation_id in operations {
            registry.register_operation_prompt(connector_id, operation_id);
        }
    }
    if !operations_by_connector.is_empty() {
        registry.register_global_resources();
    }
    registry
}

fn tool_matches_server_filters(tool: &McpToolDefinition, config: &McpServerConfig) -> bool {
    let connector_ok = config
        .connector_filter
        .as_deref()
        .is_none_or(|connector| tool.connector_id() == connector);
    let zone_ok = config
        .zone_filter
        .as_deref()
        .is_none_or(|zone| tool.supports_zone(zone));
    let risk_ok = tool_passes_risk_filter(tool, config.risk_max.as_deref());
    connector_ok && zone_ok && risk_ok
}

/// Same inclusive ceiling semantics as `export_tools::passes_risk_filter`. A
/// tool without declared risk metadata ranks above `critical`, so any
/// recognized ceiling excludes it (default deny).
fn tool_passes_risk_filter(tool: &McpToolDefinition, risk_max: Option<&str>) -> bool {
    let Some(max) = risk_max else {
        return true;
    };
    let level = tool
        .annotations
        .as_ref()
        .and_then(|annotations| annotations.risk_level.as_deref())
        .unwrap_or("undeclared");
    export_tools::risk_filter_rank(level) <= export_tools::risk_filter_rank(max)
}

fn filtered_tools(state: &McpServerState) -> impl Iterator<Item = &McpToolDefinition> + '_ {
    state
        .tools
        .iter()
        .filter(|tool| tool_matches_server_filters(tool, &state.config))
}

fn filtered_tools_for_connector<'a>(
    state: &'a McpServerState,
    connector_id: &str,
) -> Vec<&'a McpToolDefinition> {
    filtered_tools(state)
        .filter(|tool| tool.connector_id() == connector_id)
        .collect()
}

fn resource_matches_server_filters(state: &McpServerState, resource: &McpResourceEntry) -> bool {
    match mcp_resources::parse_uri(resource.uri()) {
        ParsedUri::GlobalStatus => true,
        ParsedUri::ConnectorResource { connector_id, .. } => {
            !filtered_tools_for_connector(state, &connector_id).is_empty()
        }
        ParsedUri::ConnectorPrompt { .. } | ParsedUri::Unknown(_) => true,
    }
}

fn prompt_matches_server_filters(state: &McpServerState, prompt: &McpPromptEntry) -> bool {
    match mcp_resources::parse_uri(prompt.name()) {
        ParsedUri::ConnectorPrompt {
            connector_id,
            operation,
            ..
        } => {
            let connector_tools = filtered_tools_for_connector(state, &connector_id);
            if let Some(operation_id) = operation {
                connector_tools
                    .iter()
                    .any(|tool| tool.operation_id() == operation_id)
            } else {
                !connector_tools.is_empty()
            }
        }
        ParsedUri::ConnectorResource { .. } | ParsedUri::GlobalStatus | ParsedUri::Unknown(_) => {
            true
        }
    }
}

fn capability_token_from_params(
    params: &Value,
) -> Result<Option<ToolCapabilityToken>, JsonRpcError> {
    let meta = params.get("meta").and_then(Value::as_object);
    let candidates = [
        params.get("capability_token"),
        params.get("capabilityToken"),
        meta.and_then(|inner| inner.get("capability_token")),
        meta.and_then(|inner| inner.get("capabilityToken")),
    ];

    for candidate in candidates.into_iter().flatten() {
        let token = serde_json::from_value(candidate.clone()).map_err(|error| {
            JsonRpcError::invalid_params(format!("Invalid capability token: {error}"))
        })?;
        return Ok(Some(token));
    }

    Ok(None)
}

fn zone_registry_for_tools(tools: &[McpToolDefinition], default_zone: &str) -> ZoneRegistry {
    let mut registry = ZoneRegistry::new();
    for tool in tools {
        let mut scoped = ZoneScopedTool::new(tool.connector_id.clone(), tool.operation_id.clone())
            .with_description(tool.description.clone());
        if tool.supported_zones.is_empty() {
            scoped = scoped.with_zone(ZoneId::new(default_zone.to_owned()));
        } else {
            for zone in &tool.supported_zones {
                let scoped_zone = if zone_selector_matches(zone, default_zone) {
                    default_zone
                } else {
                    zone
                };
                scoped = scoped.with_zone(ZoneId::new(scoped_zone.to_owned()));
            }
        }
        registry.register_tool(scoped);
    }
    registry
}

fn zone_violation_error(
    tool: &McpToolDefinition,
    violation: ZoneViolation,
    token: Option<&ToolCapabilityToken>,
) -> JsonRpcError {
    let required_capability = tool
        .annotations
        .as_ref()
        .and_then(|annotations| annotations.capability.as_deref());
    let available_zones = violation
        .available_in
        .iter()
        .map(|zone| zone.as_str().to_owned())
        .collect::<Vec<_>>();
    let available_capabilities = token
        .map(|current| {
            current
                .allowed_connectors
                .iter()
                .cloned()
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    JsonRpcError::invalid_params(violation.message.clone()).with_data(json!({
        "type": "zone-violation",
        "tool": tool.name(),
        "connector_id": tool.connector_id(),
        "operation_id": tool.operation_id(),
        "zone_id": violation.zone.as_str(),
        "reason": violation.reason,
        "required_capability": required_capability,
        "available_capabilities": available_capabilities,
        "available_zones": available_zones,
    }))
}

fn validate_tool_access(
    state: &McpServerState,
    tool: &McpToolDefinition,
    params: &Value,
) -> Result<(), JsonRpcError> {
    if let Some(connector_filter) = state.config.connector_filter.as_deref()
        && tool.connector_id() != connector_filter
    {
        return Err(JsonRpcError::invalid_params(format!(
            "Tool `{}` is hidden by the active connector filter.",
            tool.name()
        ))
        .with_data(json!({
            "type": "connector-filter-mismatch",
            "tool": tool.name(),
            "connector_id": tool.connector_id(),
            "required_connector": connector_filter,
        })));
    }

    if !tool_passes_risk_filter(tool, state.config.risk_max.as_deref()) {
        return Err(JsonRpcError::invalid_params(format!(
            "Tool `{}` is hidden by the active risk ceiling.",
            tool.name()
        ))
        .with_data(json!({
            "type": "risk-ceiling-exceeded",
            "tool": tool.name(),
            "risk_level": tool
                .annotations
                .as_ref()
                .and_then(|annotations| annotations.risk_level.as_deref()),
            "risk_max": state.config.risk_max,
        })));
    }

    let Some(zone) = state.config.zone_filter.as_deref() else {
        return Ok(());
    };

    if !tool.supports_zone(zone) {
        let violation = ZoneViolation::new(
            tool.name().to_owned(),
            ZoneId::new(zone.to_owned()),
            ViolationReason::ConnectorNotInZone,
        )
        .with_available_in(
            tool.supported_zones()
                .iter()
                .cloned()
                .map(ZoneId::new)
                .collect(),
        );
        return Err(zone_violation_error(tool, violation, None));
    }

    let token = capability_token_from_params(params)?;
    let registry = zone_registry_for_tools(std::slice::from_ref(tool), zone);
    validate_tool_call(
        &registry,
        tool.name(),
        &ZoneId::new(zone.to_owned()),
        token.as_ref(),
    )
    .map_err(|violation| zone_violation_error(tool, violation, token.as_ref()))
}

// ── Builder ─────────────────────────────────────────────────────────────

/// Builder for [`McpServerState`].
#[derive(Clone, Debug, Default)]
pub struct McpServerBuilder {
    tools: Vec<McpToolDefinition>,
    resources: Vec<McpResourceEntry>,
    prompts: Vec<McpPromptEntry>,
    config: Option<McpServerConfig>,
    server_info: Option<McpServerInfo>,
}

impl McpServerBuilder {
    /// Set the server configuration.
    pub fn with_config(mut self, config: McpServerConfig) -> Self {
        self.config = Some(config);
        self
    }

    /// Set the server info.
    pub fn with_server_info(mut self, info: McpServerInfo) -> Self {
        self.server_info = Some(info);
        self
    }

    /// Register a tool.
    pub fn with_tool(mut self, tool: McpToolDefinition) -> Self {
        self.tools.push(tool);
        self
    }

    /// Register a resource.
    pub fn with_resource(mut self, resource: McpResourceEntry) -> Self {
        self.resources.push(resource);
        self
    }

    /// Register a prompt.
    pub fn with_prompt(mut self, prompt: McpPromptEntry) -> Self {
        self.prompts.push(prompt);
        self
    }

    /// Consume the builder and produce the server state.
    pub fn build(self) -> McpServerState {
        McpServerState {
            tools: self.tools,
            resources: self.resources,
            prompts: self.prompts,
            config: self.config.unwrap_or_default(),
            server_info: self.server_info.unwrap_or_default(),
            connector_telemetry: BTreeMap::new(),
        }
    }
}

// ── Request Handling ────────────────────────────────────────────────────

/// Route a JSON-RPC request to the appropriate MCP method handler.
///
/// This is a pure function: it reads the server state and the request,
/// and produces a response without performing any I/O.
pub fn handle_request(state: &McpServerState, request: &JsonRpcRequest) -> JsonRpcResponse {
    let id = request.id.clone().unwrap_or(Value::Null);

    match request.method.as_str() {
        "initialize" => handle_initialize(state, id),
        "ping" => JsonRpcResponse::success(id, json!({})),
        "notifications/initialized" => handle_initialized_notification(id),
        "tools/list" => handle_tools_list(state, id),
        "tools/call" => handle_tools_call(state, id, request.params.as_ref()),
        "resources/list" => handle_resources_list(state, id),
        "resources/read" => handle_resources_read(state, id, request.params.as_ref()),
        "prompts/list" => handle_prompts_list(state, id),
        "prompts/get" => handle_prompts_get(state, id, request.params.as_ref()),
        _ => JsonRpcResponse::error(id, JsonRpcError::method_not_found(&request.method)),
    }
}

/// Parse a raw JSON string into a request and route it.
///
/// Returns a response even if parsing fails (as a parse error).
pub fn handle_raw(state: &McpServerState, raw: &str) -> JsonRpcResponse {
    match parse_jsonrpc_request(raw) {
        Ok(request) => handle_request(state, &request),
        Err(response) => response,
    }
}

/// Run the newline-delimited JSON stdio transport for `fwc serve-mcp`.
///
/// # Errors
///
/// Returns an error if reading from stdin, writing to stdout, or serializing a
/// response fails.
pub async fn run_stdio_transport<R, W, F>(
    state: &McpServerState,
    reader: R,
    mut writer: W,
    mut tool_handler: F,
) -> Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
    F: FnMut(&McpToolDefinition, Value, Value) -> JsonRpcResponse,
{
    let mut lines = reader.lines();

    while let Some(line) = lines.next_line().await? {
        let raw = line.trim();
        if raw.is_empty() {
            continue;
        }

        let response = match parse_jsonrpc_request(raw) {
            Ok(request) => {
                if request.id.is_none() {
                    if request.method.starts_with("notifications/") {
                        let _ = handle_request(state, &request);
                    }
                    continue;
                }
                if request.method == "tools/call" {
                    handle_stdio_tools_call(state, &request, &mut tool_handler)
                } else {
                    handle_request(state, &request)
                }
            }
            Err(response) => response,
        };

        let encoded = serde_json::to_string(&response)?;
        writer.write_all(encoded.as_bytes()).await?;
        writer.write_all(b"\n").await?;
        writer.flush().await?;
    }

    Ok(())
}

/// Run bounded concurrent MCP calls on blocking stdio handles.
///
/// At most eight queued or running tool calls are admitted. Input and output
/// frames are capped at 32 MiB, and request IDs at 256 bytes. Cancellation and
/// metadata requests remain responsive while the owned tool workers run.
/// The callback must observe its context and bound its external I/O; EOF or a
/// transport error cancels active calls and joins them before returning.
///
/// # Errors
///
/// Returns an error if reading from stdin, writing to stdout, or serializing a
/// response fails.
pub fn run_stdio_transport_blocking<R, W, F>(
    state: &McpServerState,
    reader: R,
    writer: W,
    tool_handler: F,
) -> Result<()>
where
    R: std::io::BufRead,
    W: std::io::Write + Send,
    F: Fn(&McpToolDefinition, Value, Value, McpCallContext) -> JsonRpcResponse + Sync,
{
    transport::run_blocking(
        reader,
        writer,
        transport::TransportLimits::default(),
        |request| handle_request(state, request),
        |request| prepare_stdio_tools_call(state, request),
        |(tool, id, arguments), context| tool_handler(tool, id, arguments, context),
    )?;
    Ok(())
}

/// One complete live inventory refresh shares this budget, including waiting
/// for a concurrent refresh. Tool execution retains its separate host budget.
pub const LIVE_INVENTORY_TIMEOUT: Duration = Duration::from_secs(10);
/// Leave room for protocol wrappers within the transport's response bound.
pub const MAX_LIVE_INVENTORY_BYTES: usize = 16 * 1024 * 1024;
const MAX_LIVE_TOOLS: usize = 16_384;

struct LiveInventoryState {
    current: Arc<McpServerState>,
    advertised: Arc<McpServerState>,
    refreshing: bool,
    last_refresh_ok: bool,
}

/// Only complete snapshots become visible. The last tools/list contract is
/// retained separately so a refresh cannot silently retarget an accepted call
/// to another connector version or a different input/risk/zone contract.
struct LiveMcpInventory {
    state: Mutex<LiveInventoryState>,
    changed: Condvar,
    config: McpServerConfig,
    server_info: McpServerInfo,
}

impl LiveMcpInventory {
    fn new(initial: &McpServerState) -> Result<Self> {
        validate_live_snapshot(&initial.tools, &initial.connector_telemetry)?;
        let initial = Arc::new(initial.clone());
        Ok(Self {
            state: Mutex::new(LiveInventoryState {
                current: Arc::clone(&initial),
                advertised: Arc::clone(&initial),
                refreshing: false,
                last_refresh_ok: true,
            }),
            changed: Condvar::new(),
            config: initial.config.clone(),
            server_info: initial.server_info.clone(),
        })
    }

    fn advertised(&self) -> Arc<McpServerState> {
        Arc::clone(
            &self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .advertised,
        )
    }

    fn refresh<F>(
        &self,
        loader: &F,
        advertise: bool,
        context: Option<&McpCallContext>,
    ) -> Result<Arc<McpServerState>, JsonRpcError>
    where
        F: Fn(Instant) -> Result<McpLiveSnapshot>,
    {
        let deadline = Instant::now() + LIVE_INVENTORY_TIMEOUT;
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.refreshing {
            while state.refreshing {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() || context.is_some_and(McpCallContext::is_cancelled) {
                    return Err(live_inventory_unavailable());
                }
                (state, _) = self
                    .changed
                    .wait_timeout(state, remaining)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
            }
            if !state.last_refresh_ok
                || Instant::now() >= deadline
                || context.is_some_and(McpCallContext::is_cancelled)
            {
                return Err(live_inventory_unavailable());
            }
            if advertise {
                state.advertised = Arc::clone(&state.current);
            }
            return Ok(Arc::clone(&state.current));
        }
        if context.is_some_and(McpCallContext::is_cancelled) {
            return Err(live_inventory_unavailable());
        }
        state.refreshing = true;
        drop(state);

        // A loader panic must also release waiting readers and calls. Loading
        // performs metadata reads only; no connector effect has been admitted.
        let refreshed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let loaded = loader(deadline)?;
            let mut snapshot = state_from_live_snapshot(loaded, self.config.clone())?;
            snapshot.server_info = self.server_info.clone();
            anyhow::ensure!(Instant::now() < deadline, "live inventory refresh expired");
            Ok::<_, anyhow::Error>(Arc::new(snapshot))
        }))
        .unwrap_or_else(|_| Err(anyhow::anyhow!("live inventory refresh panicked")));
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.refreshing = false;
        state.last_refresh_ok = refreshed.is_ok();
        if let Ok(snapshot) = refreshed {
            state.current = snapshot;
            if advertise {
                state.advertised = Arc::clone(&state.current);
            }
        }
        self.changed.notify_all();
        if !state.last_refresh_ok || context.is_some_and(McpCallContext::is_cancelled) {
            return Err(live_inventory_unavailable());
        }
        Ok(Arc::clone(&state.current))
    }
}

fn validate_live_tools(tools: &[McpToolDefinition]) -> Result<()> {
    anyhow::ensure!(
        tools.len() <= MAX_LIVE_TOOLS,
        "live MCP inventory has too many tools"
    );
    let mut names = BTreeSet::new();
    for tool in tools {
        anyhow::ensure!(
            !tool.name.is_empty()
                && !tool.connector_id.is_empty()
                && !tool.operation_id.is_empty()
                && tool
                    .runtime_connector_id
                    .as_ref()
                    .is_some_and(|id| !id.is_empty())
                && tool.live_contract_digest.is_some()
                && tool.input_schema.is_object(),
            "live MCP inventory contains an incomplete tool definition"
        );
        anyhow::ensure!(
            names.insert(&tool.name),
            "live MCP inventory contains a duplicate tool name"
        );
    }
    anyhow::ensure!(
        serde_json::to_vec(tools)?.len() <= MAX_LIVE_INVENTORY_BYTES,
        "live MCP inventory exceeds its byte limit"
    );
    Ok(())
}

fn validate_live_snapshot(
    tools: &[McpToolDefinition],
    telemetry: &BTreeMap<String, McpConnectorTelemetry>,
) -> Result<()> {
    validate_live_tools(tools)?;
    for (identity, observation) in telemetry {
        let connector_tools = tools
            .iter()
            .filter(|tool| tool.execution_connector_id() == identity)
            .collect::<Vec<_>>();
        anyhow::ensure!(
            identity == &observation.runtime_connector_id
                && !connector_tools.is_empty()
                && connector_tools.len() == observation.tool_contracts.len()
                && connector_tools
                    .iter()
                    .all(|tool| observation.matches_tool(tool)),
            "live MCP observations do not match their connector contracts"
        );
        if let Some(declarations) = &observation.rate_limits {
            declarations.validate()?;
        }
    }
    anyhow::ensure!(
        serde_json::to_vec(&(tools, telemetry))?.len() <= MAX_LIVE_INVENTORY_BYTES,
        "live MCP inventory and observations exceed their byte limit"
    );
    Ok(())
}

fn live_inventory_unavailable() -> JsonRpcError {
    JsonRpcError::internal(
        "Live tool inventory could not be refreshed. Retry tools/list after the host recovers; no connector invocation was sent.",
    )
    .with_data(json!({
        "kind": "live_inventory_unavailable", "retryable": true, "invoked": false,
    }))
}

fn same_live_tool_contract(listed: &McpToolDefinition, current: &McpToolDefinition) -> bool {
    listed.execution_connector_id() == current.execution_connector_id()
        && listed.live_connector_version == current.live_connector_version
        && listed.live_contract_digest == current.live_contract_digest
        && listed.connector_id == current.connector_id
        && listed.operation_id == current.operation_id
        && listed.input_schema == current.input_schema
        && listed.supported_zones == current.supported_zones
        && listed.annotations == current.annotations
}

/// Serve a live host inventory without restarting the MCP session. Listing
/// tools/resources/prompts refreshes all metadata atomically. Every tool worker
/// also refreshes before execution and requires the contract advertised to that
/// call to remain valid. Host failures never authorize stale inventory.
///
/// Refresh callbacks must honor the supplied absolute deadline and bound their
/// response bodies. Refreshes are coalesced; no background polling is started.
/// Tools/list runs on the reader and can delay metadata/cancellation intake by
/// at most one refresh budget. Tool-call refreshes run on the existing workers.
pub fn run_live_stdio_transport_blocking<R, W, Refresh, F>(
    initial: &McpServerState,
    reader: R,
    writer: W,
    refresh: Refresh,
    tool_handler: F,
) -> Result<()>
where
    R: std::io::BufRead,
    W: std::io::Write + Send,
    Refresh: Fn(Instant) -> Result<McpLiveSnapshot> + Sync,
    F: Fn(&McpToolDefinition, Value, Value, McpCallContext) -> JsonRpcResponse + Sync,
{
    let inventory = LiveMcpInventory::new(initial)?;
    transport::run_blocking(
        reader,
        writer,
        transport::TransportLimits::default(),
        |request| {
            if matches!(
                request.method.as_str(),
                "tools/list" | "resources/list" | "resources/read" | "prompts/list" | "prompts/get"
            ) {
                return match inventory.refresh(&refresh, request.method == "tools/list", None) {
                    Ok(state) => handle_request(&state, request),
                    Err(error) => {
                        JsonRpcResponse::error(request.id.clone().unwrap_or(Value::Null), error)
                    }
                };
            }
            let mut response = handle_request(initial, request);
            if request.method == "initialize"
                && let Some(result) = response.result.as_mut()
            {
                // These surfaces may become nonempty after initialization.
                if initial.config.include_resources {
                    result["capabilities"]["resources"] = json!({});
                }
                if initial.config.include_prompts {
                    result["capabilities"]["prompts"] = json!({});
                }
            }
            response
        },
        |request| {
            let state = inventory.advertised();
            let (tool, id, arguments) = prepare_stdio_tools_call(&state, request)?;
            Ok((tool.clone(), id, arguments, request.clone()))
        },
        |(listed, id, arguments, request), context| {
            let state = match inventory.refresh(&refresh, false, Some(&context)) {
                Ok(state) => state,
                Err(error) => return JsonRpcResponse::error(id, error),
            };
            let changed = || {
                let error = JsonRpcError::invalid_params(
                    "The tool definition changed. Call tools/list and review its current contract before invoking it again.",
                ).with_data(json!({
                    "kind": "tool_definition_changed", "tool": listed.name,
                    "retryable": false, "invoked": false,
                }));
                JsonRpcResponse::error(id.clone(), error)
            };
            let Some(current) = state.find_tool(&listed.name) else {
                return changed();
            };
            if let Err(error) = validate_tool_access(
                &state,
                current,
                request.params.as_ref().unwrap_or(&Value::Null),
            ) {
                return JsonRpcResponse::error(id, error);
            }
            if !same_live_tool_contract(&listed, current) {
                return changed();
            }
            if context.is_cancelled() {
                return JsonRpcResponse::error(id, live_inventory_unavailable());
            }
            tool_handler(current, id, arguments, context)
        },
    )?;
    Ok(())
}

fn handle_stdio_tools_call<F>(
    state: &McpServerState,
    request: &JsonRpcRequest,
    tool_handler: &mut F,
) -> JsonRpcResponse
where
    F: FnMut(&McpToolDefinition, Value, Value) -> JsonRpcResponse,
{
    match prepare_stdio_tools_call(state, request) {
        Ok((tool, id, arguments)) => tool_handler(tool, id, arguments),
        Err(response) => response,
    }
}

fn prepare_stdio_tools_call<'a>(
    state: &'a McpServerState,
    request: &JsonRpcRequest,
) -> Result<(&'a McpToolDefinition, Value, Value), JsonRpcResponse> {
    let id = request.id.clone().unwrap_or(Value::Null);
    let Some(params) = request.params.as_ref() else {
        return Err(JsonRpcResponse::error(
            id,
            JsonRpcError::invalid_params("Missing params for tools/call"),
        ));
    };

    let tool_name = params
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or_default();

    if tool_name.is_empty() {
        return Err(JsonRpcResponse::error(
            id,
            JsonRpcError::invalid_params("Missing 'name' in tools/call params"),
        ));
    }

    let Some(tool) = state.find_tool(tool_name) else {
        return Err(JsonRpcResponse::error(
            id,
            JsonRpcError::invalid_params(format!("Tool not found: {tool_name}")),
        ));
    };

    if let Err(error) = validate_tool_access(state, tool, params) {
        return Err(JsonRpcResponse::error(id, error));
    }

    let arguments = params.get("arguments").cloned().unwrap_or(Value::Null);
    Ok((tool, id, arguments))
}

// ── Method Handlers ─────────────────────────────────────────────────────

fn handle_initialize(state: &McpServerState, id: Value) -> JsonRpcResponse {
    let mut capabilities = json!({
        "tools": {}
    });

    if state.config.include_resources && !state.resources.is_empty() {
        capabilities["resources"] = json!({});
    }
    if state.config.include_prompts && !state.prompts.is_empty() {
        capabilities["prompts"] = json!({});
    }

    JsonRpcResponse::success(
        id,
        json!({
            "protocolVersion": state.server_info.protocol_version,
            "capabilities": capabilities,
            "serverInfo": {
                "name": state.server_info.name,
                "version": state.server_info.version,
            }
        }),
    )
}

fn handle_initialized_notification(id: Value) -> JsonRpcResponse {
    // Acknowledgment — nothing to return beyond success.
    JsonRpcResponse::success(id, json!({}))
}

/// Top-level JSON-Schema keywords that OpenAI's / Codex's function-tool validator
/// rejects in a tool's `parameters` schema (HTTP 400 `invalid_function_parameters`).
/// A single offending tool fails the *entire* `tools` array, so one connector with a
/// top-level `anyOf` (e.g. `gmail.send_message`) makes every tool unusable from Codex.
const OPENAI_INCOMPATIBLE_TOP_LEVEL_KEYS: [&str; 5] = ["anyOf", "oneOf", "allOf", "enum", "not"];

/// Rewrite a tool input schema so it imports cleanly as an OpenAI/Codex function tool
/// while staying faithful to the connector's parameter surface.
///
/// Connector manifests legitimately use top-level `anyOf`/`oneOf`/`allOf` to express
/// XOR-style required-field constraints (`gmail.send_message` needs `raw` *or*
/// `to`+`subject`+`body`; `stripe.update_customer` needs `email` *or* `name`). These
/// are valid JSON Schema and remain enforced at invoke time against the connector's
/// stored schema — but OpenAI's stricter validator rejects them at the *top level*.
///
/// This flattens only the top level: it drops the offending keywords, guarantees
/// `type: "object"` with a `properties` map, and folds any `properties` declared
/// inside the combinator branches back up (top-level definitions win) so no parameter
/// is lost even if a manifest declares fields only inside branches. Nested combinators
/// inside individual properties are valid for OpenAI and are deliberately left intact.
///
/// The stored schema is never mutated — only the value emitted in `tools/list` is
/// rewritten — so the full constraint is preserved for runtime validation and for the
/// richer `resource://` inventory views.
fn sanitize_schema_for_openai_tool_import(schema: &Value) -> Value {
    let Some(obj) = schema.as_object() else {
        return schema.clone();
    };
    // Fast path: nothing OpenAI dislikes at the top level — emit verbatim and untouched.
    if !OPENAI_INCOMPATIBLE_TOP_LEVEL_KEYS
        .iter()
        .any(|key| obj.contains_key(*key))
    {
        return schema.clone();
    }

    let mut sanitized = obj.clone();

    // Salvage `properties` from combinator branches so schemas that declare fields only
    // inside branches don't lose them. `allOf` branches must all hold, so their
    // `required` is cumulative; `anyOf`/`oneOf` branches are alternatives, so folding
    // their `required` up would over-constrain the tool — we drop it (the real XOR is
    // still enforced at invoke time against the unmodified stored schema).
    let mut merged_properties = serde_json::Map::new();
    let mut required: Vec<Value> = match obj.get("required") {
        Some(Value::Array(reqs)) => reqs.clone(),
        _ => Vec::new(),
    };
    for key in ["allOf", "anyOf", "oneOf"] {
        let Some(Value::Array(branches)) = obj.get(key) else {
            continue;
        };
        for branch in branches {
            let Some(branch_obj) = branch.as_object() else {
                continue;
            };
            if let Some(Value::Object(props)) = branch_obj.get("properties") {
                for (name, value) in props {
                    merged_properties
                        .entry(name.clone())
                        .or_insert_with(|| value.clone());
                }
            }
            if key == "allOf" {
                if let Some(Value::Array(reqs)) = branch_obj.get("required") {
                    required.extend(reqs.iter().cloned());
                }
            }
        }
    }

    for key in OPENAI_INCOMPATIBLE_TOP_LEVEL_KEYS {
        sanitized.remove(key);
    }

    // Top-level `properties` win over branch-salvaged ones.
    if let Some(Value::Object(top_properties)) = sanitized.remove("properties") {
        for (name, value) in top_properties {
            merged_properties.insert(name, value);
        }
    }

    sanitized.insert("type".to_owned(), Value::String("object".to_owned()));
    sanitized.insert("properties".to_owned(), Value::Object(merged_properties));

    // De-duplicate `required` (preserving order); omit entirely if empty.
    if required.is_empty() {
        sanitized.remove("required");
    } else {
        let mut seen = std::collections::HashSet::new();
        required.retain(|value| match value.as_str() {
            Some(name) => seen.insert(name.to_owned()),
            None => true,
        });
        sanitized.insert("required".to_owned(), Value::Array(required));
    }

    Value::Object(sanitized)
}

fn handle_tools_list(state: &McpServerState, id: Value) -> JsonRpcResponse {
    let tools: Vec<Value> = filtered_tools(state)
        .map(|t| {
            let mut payload = json!({
                "name": t.name,
                "description": t.description,
                "inputSchema": sanitize_schema_for_openai_tool_import(&t.input_schema),
            });
            if let Some(object) = payload.as_object_mut() {
                if let Some(annotations) = &t.annotations {
                    object.insert(
                        "annotations".to_owned(),
                        serde_json::to_value(annotations).unwrap_or(Value::Null),
                    );
                }
                if let Some(provenance) = &t.provenance {
                    object.insert(
                        "provenance".to_owned(),
                        serde_json::to_value(provenance).unwrap_or(Value::Null),
                    );
                }
                if !t.supported_zones.is_empty() {
                    object.insert("supportedZones".to_owned(), json!(t.supported_zones));
                }
            }
            payload
        })
        .collect();

    JsonRpcResponse::success(id, json!({ "tools": tools }))
}

fn handle_tools_call(state: &McpServerState, id: Value, params: Option<&Value>) -> JsonRpcResponse {
    let Some(params) = params else {
        return JsonRpcResponse::error(
            id,
            JsonRpcError::invalid_params("Missing params for tools/call"),
        );
    };

    let tool_name = params
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or_default();

    if tool_name.is_empty() {
        return JsonRpcResponse::error(
            id,
            JsonRpcError::invalid_params("Missing 'name' in tools/call params"),
        );
    }

    let Some(tool) = state.find_tool(tool_name) else {
        return JsonRpcResponse::error(
            id,
            JsonRpcError::invalid_params(format!("Tool not found: {tool_name}")),
        );
    };

    if let Err(error) = validate_tool_access(state, tool, params) {
        return JsonRpcResponse::error(id, error);
    }

    let arguments = params.get("arguments").cloned().unwrap_or(Value::Null);

    JsonRpcResponse::error(
        id,
        JsonRpcError::internal(format!(
            "Direct tools/call handling is not available in the pure request router for `{}`. Use the transport-bound tool handler so invocations run for real.",
            tool.name
        ))
        .with_data(json!({
            "tool": tool.name,
            "connector_id": tool.connector_id,
            "operation_id": tool.operation_id,
            "arguments": arguments,
        })),
    )
}

fn handle_resources_list(state: &McpServerState, id: Value) -> JsonRpcResponse {
    if !state.config.include_resources {
        return JsonRpcResponse::success(id, json!({ "resources": [] }));
    }

    let resources: Vec<Value> = state
        .resources
        .iter()
        .filter(|resource| resource_matches_server_filters(state, resource))
        .map(|r| {
            json!({
                "uri": r.uri,
                "name": r.name,
                "description": r.description,
                "mimeType": r.mime_type,
            })
        })
        .collect();

    JsonRpcResponse::success(id, json!({ "resources": resources }))
}

fn handle_resources_read(
    state: &McpServerState,
    id: Value,
    params: Option<&Value>,
) -> JsonRpcResponse {
    let Some(params) = params else {
        return JsonRpcResponse::error(
            id,
            JsonRpcError::invalid_params("Missing params for resources/read"),
        );
    };

    let uri = params
        .get("uri")
        .and_then(Value::as_str)
        .unwrap_or_default();

    if uri.is_empty() {
        return JsonRpcResponse::error(
            id,
            JsonRpcError::invalid_params("Missing 'uri' in resources/read params"),
        );
    }

    if !state.config.include_resources {
        return JsonRpcResponse::error(
            id,
            JsonRpcError::invalid_params(format!("Resources are disabled; cannot read: {uri}")),
        );
    }

    let Some(resource) = state
        .find_resource(uri)
        .filter(|resource| resource_matches_server_filters(state, resource))
    else {
        return JsonRpcResponse::error(
            id,
            JsonRpcError::invalid_params(format!("Resource not found: {uri}")),
        );
    };

    let content = resolve_resource_content(state, uri).unwrap_or_else(|| {
        mcp_resources::ResourceContent::new(
            resource.uri.clone(),
            json!({
                "uri": resource.uri,
                "name": resource.name,
                "description": resource.description,
                "mimeType": resource.mime_type,
            }),
        )
    });
    JsonRpcResponse::success(
        id,
        json!({
            "contents": [{
                "uri": content.uri,
                "mimeType": content.mime_type,
                "text": serde_json::to_string_pretty(&content.content)
                    .unwrap_or_else(|_| content.content.to_string()),
            }],
        }),
    )
}

fn handle_prompts_list(state: &McpServerState, id: Value) -> JsonRpcResponse {
    if !state.config.include_prompts {
        return JsonRpcResponse::success(id, json!({ "prompts": [] }));
    }

    let prompts: Vec<Value> = state
        .prompts
        .iter()
        .filter(|prompt| prompt_matches_server_filters(state, prompt))
        .map(|p| {
            let args: Vec<Value> = p
                .arguments
                .iter()
                .map(|a| {
                    json!({
                        "name": a.name,
                        "description": a.description,
                        "required": a.required,
                    })
                })
                .collect();
            json!({
                "name": p.name,
                "description": p.description,
                "arguments": args,
            })
        })
        .collect();

    JsonRpcResponse::success(id, json!({ "prompts": prompts }))
}

fn handle_prompts_get(
    state: &McpServerState,
    id: Value,
    params: Option<&Value>,
) -> JsonRpcResponse {
    let Some(params) = params else {
        return JsonRpcResponse::error(
            id,
            JsonRpcError::invalid_params("Missing params for prompts/get"),
        );
    };

    let name = params
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or_default();

    if name.is_empty() {
        return JsonRpcResponse::error(
            id,
            JsonRpcError::invalid_params("Missing 'name' in prompts/get params"),
        );
    }

    if !state.config.include_prompts {
        return JsonRpcResponse::error(
            id,
            JsonRpcError::invalid_params(format!("Prompts are disabled; cannot get: {name}")),
        );
    }

    let Some(prompt) = state
        .find_prompt(name)
        .filter(|prompt| prompt_matches_server_filters(state, prompt))
    else {
        return JsonRpcResponse::error(
            id,
            JsonRpcError::invalid_params(format!("Prompt not found: {name}")),
        );
    };

    let provided_args = params
        .get("arguments")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    if let Some(content) = resolve_prompt_content(state, prompt, &provided_args) {
        let messages = content
            .messages
            .iter()
            .map(|message| {
                json!({
                    "role": message.role,
                    "content": {
                        "type": "text",
                        "text": message.content,
                    },
                })
            })
            .collect::<Vec<_>>();
        return JsonRpcResponse::success(
            id,
            json!({
                "description": prompt.description,
                "messages": messages,
            }),
        );
    }

    let rendered_arguments = if prompt.arguments.is_empty() {
        "No prompt arguments.".to_string()
    } else {
        prompt
            .arguments
            .iter()
            .map(|argument| {
                let value = provided_args
                    .get(&argument.name)
                    .map(Value::to_string)
                    .unwrap_or_else(|| {
                        if argument.required {
                            "<missing required value>".to_string()
                        } else {
                            "<optional omitted>".to_string()
                        }
                    });
                format!("- {}: {}", argument.name, value)
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    let rendered_prompt = format!(
        "Prompt: {}\n\n{}\n\nArguments:\n{}",
        prompt.name, prompt.description, rendered_arguments
    );
    JsonRpcResponse::success(
        id,
        json!({
            "description": prompt.description,
            "messages": [{
                "role": "user",
                "content": {
                    "type": "text",
                    "text": rendered_prompt,
                },
            }],
        }),
    )
}

fn resolve_resource_content(
    state: &McpServerState,
    uri: &str,
) -> Option<mcp_resources::ResourceContent> {
    match mcp_resources::parse_uri(uri) {
        ParsedUri::GlobalStatus => Some(global_status_content(state)),
        ParsedUri::ConnectorResource {
            connector_id,
            resource_type,
        } => {
            let connector_tools = filtered_tools_for_connector(state, &connector_id);
            if connector_tools.is_empty() {
                return None;
            }
            match resource_type.as_str() {
                "health" => Some(connector_health_content(
                    state,
                    uri,
                    &connector_id,
                    &connector_tools,
                )),
                "rate-limits" => Some(connector_rate_limits_content(
                    state,
                    uri,
                    &connector_id,
                    &connector_tools,
                )),
                "operations" => Some(connector_operations_content(
                    uri,
                    &connector_id,
                    &connector_tools,
                )),
                "history" => Some(connector_history_content(
                    state,
                    uri,
                    &connector_id,
                    &connector_tools,
                )),
                _ => None,
            }
        }
        ParsedUri::ConnectorPrompt { .. } | ParsedUri::Unknown(_) => None,
    }
}

fn resolve_prompt_content(
    state: &McpServerState,
    prompt: &McpPromptEntry,
    provided_args: &serde_json::Map<String, Value>,
) -> Option<mcp_resources::PromptContent> {
    let args = prompt_arguments_as_strings(provided_args);
    match mcp_resources::parse_uri(prompt.name()) {
        ParsedUri::ConnectorPrompt {
            connector_id,
            prompt_type,
            operation,
        } => {
            let connector_tools = filtered_tools_for_connector(state, &connector_id);
            if connector_tools.is_empty() {
                return None;
            }
            match prompt_type.as_str() {
                "how-to-use" => {
                    let operations = connector_tools
                        .iter()
                        .map(|tool| tool.operation_id.clone())
                        .collect::<Vec<_>>();
                    Some(mcp_resources::generate_usage_guide(
                        &connector_id,
                        &operations,
                        &args,
                    ))
                }
                "troubleshoot" => Some(mcp_resources::generate_troubleshoot_guide(
                    &connector_id,
                    &args,
                )),
                "operation-example" => operation.and_then(|operation_id| {
                    connector_tools
                        .into_iter()
                        .find(|tool| tool.operation_id == operation_id)
                        .map(|tool| operation_example_prompt(prompt.name(), tool, &args))
                }),
                _ => None,
            }
        }
        ParsedUri::ConnectorResource { .. } | ParsedUri::GlobalStatus | ParsedUri::Unknown(_) => {
            None
        }
    }
}

fn prompt_arguments_as_strings(
    provided_args: &serde_json::Map<String, Value>,
) -> BTreeMap<String, String> {
    provided_args
        .iter()
        .map(|(key, value)| {
            let rendered = value
                .as_str()
                .map_or_else(|| value.to_string(), str::to_owned);
            (key.clone(), rendered)
        })
        .collect()
}

fn connector_telemetry_for_tools<'a>(
    state: &'a McpServerState,
    tools: &[&McpToolDefinition],
) -> Option<&'a McpConnectorTelemetry> {
    let identity = tools.first()?.runtime_connector_id.as_ref()?;
    let observation = state.connector_telemetry.get(identity)?;
    // A resource selector can group tools, but cannot borrow an observation
    // from another runtime or from an older deployment/operation contract.
    tools
        .iter()
        .all(|tool| observation.matches_tool(tool))
        .then_some(observation)
}

fn connector_health_content(
    state: &McpServerState,
    uri: &str,
    connector_id: &str,
    tools: &[&McpToolDefinition],
) -> mcp_resources::ResourceContent {
    let inventory = inventory_truth_summary(tools);
    if let Some(observation) = connector_telemetry_for_tools(state, tools) {
        let observed = observation.last_health_check.is_some();
        let status = if observed {
            match &observation.health {
                ConnectorHealth::Healthy => "healthy",
                ConnectorHealth::Degraded { .. } => "degraded",
                ConnectorHealth::Unavailable { .. } => "unavailable",
            }
        } else {
            "unknown"
        };
        return mcp_resources::ResourceContent::new(
            uri,
            json!({
                "connector_id": connector_id,
                "runtime_connector_id": observation.runtime_connector_id,
                "version": observation.version,
                "status": status,
                "authoritative": observed,
                "source": "host-introspection",
                "read_provenance": observation.read_provenance,
                "last_health_check": observation.last_health_check,
                "health": observed.then_some(&observation.health),
                "operation_count": tools.len(),
                "surface_state": inventory["surface_state"].clone(),
                "inventory": inventory,
                "message": if observed {
                    "Last health observation reported by the selected host; consult last_health_check for its age."
                } else {
                    "The host supplied no timestamped health observation for this connector."
                },
            }),
        );
    }
    mcp_resources::ResourceContent::new(
        uri.to_owned(),
        json!({
            "connector_id": connector_id,
            "status": "unknown",
            "authoritative": false,
            "source": "serve-mcp-tool-inventory",
            "operation_count": tools.len(),
            "surface_state": inventory["surface_state"].clone(),
            "inventory": inventory,
            "message": "No matching host health observation is attached to this tool inventory.",
        }),
    )
}

fn connector_rate_limits_content(
    state: &McpServerState,
    uri: &str,
    connector_id: &str,
    tools: &[&McpToolDefinition],
) -> mcp_resources::ResourceContent {
    let inventory = inventory_truth_summary(tools);
    if let Some(observation) = connector_telemetry_for_tools(state, tools) {
        let declarations = observation.rate_limits.as_ref().map(|declarations| {
            let visible_operations = tools
                .iter()
                .map(|tool| tool.operation_id.as_str())
                .collect::<BTreeSet<_>>();
            let tool_pool_map = declarations
                .tool_pool_map
                .iter()
                .filter(|(operation, _)| visible_operations.contains(operation.as_str()))
                .collect::<BTreeMap<_, _>>();
            let visible_pools = tool_pool_map
                .values()
                .flat_map(|pools| pools.iter().map(String::as_str))
                .collect::<BTreeSet<_>>();
            let assigned_pools = declarations
                .tool_pool_map
                .values()
                .flat_map(|pools| pools.iter().map(String::as_str))
                .collect::<BTreeSet<_>>();
            // Retain connector-wide declarations with no operation mapping,
            // but do not disclose pools assigned only to hidden operations.
            let limits = declarations
                .limits
                .iter()
                .filter(|pool| {
                    visible_pools.contains(pool.id.as_str())
                        || !assigned_pools.contains(pool.id.as_str())
                })
                .collect::<Vec<_>>();
            json!({"limits": limits, "tool_pool_map": tool_pool_map})
        });
        return mcp_resources::ResourceContent::new(
            uri,
            json!({
                "connector_id": connector_id,
                "runtime_connector_id": observation.runtime_connector_id,
                "version": observation.version,
                "status": "unknown",
                "authoritative": false,
                "source": "host-introspection",
                "read_provenance": observation.read_provenance,
                "usage_status": "unknown",
                "declarations_status": if declarations.is_some() { "known" } else { "unknown" },
                "declarations_authoritative": declarations.is_some(),
                "declarations": declarations,
                "surface_state": inventory["surface_state"].clone(),
                "inventory": inventory,
                "message": "Configured limits cover visible operations and unassigned connector pools. Current usage, remaining quota and reset time are not reported by host introspection.",
            }),
        );
    }
    mcp_resources::ResourceContent::new(
        uri.to_owned(),
        json!({
            "connector_id": connector_id,
            "status": "unknown",
            "authoritative": false,
            "source": "serve-mcp-tool-inventory",
            "surface_state": inventory["surface_state"].clone(),
            "inventory": inventory,
            "usage_status": "unknown",
            "declarations_status": "unknown",
            "message": "No matching host rate-limit declarations or quota observations are attached to this tool inventory.",
        }),
    )
}

fn connector_operations_content(
    uri: &str,
    connector_id: &str,
    tools: &[&McpToolDefinition],
) -> mcp_resources::ResourceContent {
    let operations = tools
        .iter()
        .map(|tool| {
            json!({
                "tool_name": tool.name,
                "connector_id": tool.connector_id,
                "operation_id": tool.operation_id,
                "description": tool.description,
                "input_schema": tool.input_schema,
                "annotations": tool.annotations.clone(),
                "provenance": tool.provenance.clone(),
                "supported_zones": tool.supported_zones.clone(),
            })
        })
        .collect::<Vec<_>>();

    mcp_resources::ResourceContent::new(
        uri.to_owned(),
        json!({
            "connector_id": connector_id,
            "surface_state": inventory_truth_summary(tools)["surface_state"].clone(),
            "operation_count": operations.len(),
            "operations": operations,
        }),
    )
}

fn connector_history_content(
    state: &McpServerState,
    uri: &str,
    connector_id: &str,
    tools: &[&McpToolDefinition],
) -> mcp_resources::ResourceContent {
    match load_connector_history(&state.config, tools, 10) {
        Ok((history_path, entries)) => mcp_resources::ResourceContent::new(
            uri.to_owned(),
            json!({
                "connector_id": connector_id,
                "source": "local-history-log",
                "zone": state.config.history_zone.as_ref().or(state.config.zone_filter.as_ref()),
                "history_path": history_path.display().to_string(),
                "entry_count": entries.len(),
                "entries": entries,
            }),
        ),
        Err(error) => mcp_resources::ResourceContent::new(
            uri.to_owned(),
            json!({
                "connector_id": connector_id,
                "source": "local-history-log",
                "status": "unavailable",
                "error": error.to_string(),
            }),
        ),
    }
}

fn global_status_content(state: &McpServerState) -> mcp_resources::ResourceContent {
    let connectors = filtered_tools(state)
        .fold(BTreeMap::<String, usize>::new(), |mut counts, tool| {
            *counts.entry(tool.connector_id.clone()).or_insert(0) += 1;
            counts
        })
        .into_iter()
        .map(|(connector_id, operation_count)| {
            let connector_tools = filtered_tools_for_connector(state, &connector_id);
            let inventory = inventory_truth_summary(&connector_tools);
            json!({
                "connector_id": connector_id,
                "status": inventory["status"].clone(),
                "authoritative": inventory["authoritative"].clone(),
                "source": "serve-mcp-tool-inventory",
                "operation_count": operation_count,
                "surface_state": inventory["surface_state"].clone(),
                "inventory": inventory,
            })
        })
        .collect::<Vec<_>>();

    mcp_resources::ResourceContent::new(
        "resource://connectors/status",
        json!({
            "connector_count": connectors.len(),
            "source": "serve-mcp-tool-inventory",
            "connectors": connectors,
        }),
    )
}

fn inventory_truth_summary(tools: &[&McpToolDefinition]) -> Value {
    let provenances = tools
        .iter()
        .filter_map(|tool| tool.provenance.as_ref())
        .collect::<Vec<_>>();

    let source = if provenances.is_empty() {
        catalog::ToolInventorySource::Unknown
    } else if provenances
        .iter()
        .all(|provenance| provenance.source == catalog::ToolInventorySource::LiveHostInventory)
    {
        catalog::ToolInventorySource::LiveHostInventory
    } else if provenances
        .iter()
        .all(|provenance| provenance.source == catalog::ToolInventorySource::WorkspaceManifest)
    {
        catalog::ToolInventorySource::WorkspaceManifest
    } else {
        catalog::ToolInventorySource::Unknown
    };

    let availability = if provenances.is_empty() {
        catalog::ToolAvailability::Unknown
    } else if provenances
        .iter()
        .all(|provenance| provenance.availability == catalog::ToolAvailability::Live)
    {
        catalog::ToolAvailability::Live
    } else if provenances
        .iter()
        .any(|provenance| provenance.availability == catalog::ToolAvailability::Withheld)
    {
        catalog::ToolAvailability::Withheld
    } else if provenances
        .iter()
        .any(|provenance| provenance.availability == catalog::ToolAvailability::Unavailable)
    {
        catalog::ToolAvailability::Unavailable
    } else if provenances
        .iter()
        .any(|provenance| provenance.availability == catalog::ToolAvailability::Unsupported)
    {
        catalog::ToolAvailability::Unsupported
    } else {
        catalog::ToolAvailability::Unknown
    };

    let surface_state = match source {
        catalog::ToolInventorySource::LiveHostInventory => catalog::McpSurfaceState::LiveServing,
        catalog::ToolInventorySource::WorkspaceManifest
        | catalog::ToolInventorySource::StaticCatalog => catalog::McpSurfaceState::OfflineServing,
        catalog::ToolInventorySource::Unknown => catalog::McpSurfaceState::Degraded {
            reason: "Tool inventory provenance is mixed or unknown.".to_owned(),
        },
    };

    json!({
        "source": source.tag(),
        "availability": availability.tag(),
        "authoritative": source.is_authoritative() && availability.is_usable(),
        "caveat": source.freshness_caveat(),
        "status": if availability.is_usable() { "live_inventory" } else { "unknown" },
        "surface_state": surface_state.tag(),
        "tool_count": tools.len(),
    })
}

fn load_connector_history(
    config: &McpServerConfig,
    tools: &[&McpToolDefinition],
    limit: usize,
) -> Result<(std::path::PathBuf, Vec<Value>)> {
    // Tool metadata proves neither membership in every zone nor ownership of
    // similarly named connectors. Resolve an exact disclosure scope before
    // opening the log, and apply it before the query's result limit.
    let zone = config
        .history_zone
        .as_deref()
        .or(config.zone_filter.as_deref())
        .context("Local history requires an explicit execution zone")?
        .parse::<fcp_core::ZoneId>()
        .context("Local history execution zone is invalid")?;
    anyhow::ensure!(
        config
            .zone_filter
            .as_deref()
            .is_none_or(|filter| filter == zone.as_str()),
        "Local history zone does not match the MCP zone filter"
    );
    let mut scope = HistoryScope {
        zone: zone.to_string(),
        ..HistoryScope::default()
    };
    for tool in tools {
        // Offline tool slugs and guessed operation aliases cannot establish
        // the exact runtime identity recorded by live invocation history.
        let Some(connector) = tool.runtime_connector_id.as_deref() else {
            continue;
        };
        if !tool.supports_zone(zone.as_str()) {
            continue;
        }
        scope
            .operations
            .entry(connector.to_owned())
            .or_default()
            .insert(tool.operation_id.clone());
    }
    let history_path = crate::cli_history_store_path()?;
    let store = HistoryStore::new(history_path.clone());
    let mut filter = HistoryFilter::new();
    filter.scope = Some(scope);
    filter.limit = limit;

    let entries = store
        .query(&filter)
        .context("failed to query scoped local connector history")?
        .into_iter()
        .map(serde_json::to_value)
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("failed to serialize history entries")?;

    Ok((history_path, entries))
}

fn operation_example_prompt(
    uri: &str,
    tool: &McpToolDefinition,
    args: &BTreeMap<String, String>,
) -> mcp_resources::PromptContent {
    let requested_format = args.get("format").map_or("json", String::as_str);
    let example_input = example_input_from_schema(&tool.input_schema);
    let example_json =
        serde_json::to_string_pretty(&example_input).unwrap_or_else(|_| example_input.to_string());
    let cli_snippet = format!(
        "fwc invoke {} {} --input '{}'",
        tool.connector_id,
        tool.operation_id,
        example_json.replace('\n', " ")
    );
    let guidance = match requested_format {
        "cli" => format!("CLI example:\n{cli_snippet}"),
        "toml" => format!(
            "Structured example (rendered from JSON schema because TOML-specific examples are not yet modeled):\n{example_json}"
        ),
        _ => format!("JSON example input:\n{example_json}"),
    };

    mcp_resources::PromptContent::new(uri.to_owned())
        .with_message(mcp_resources::PromptMessage::user(format!(
            "Show an example for {}.{}",
            tool.connector_id, tool.operation_id
        )))
        .with_message(mcp_resources::PromptMessage::assistant(format!(
            "Operation: {}.{}\nDescription: {}\n\n{}\n\nInput schema:\n{}",
            tool.connector_id,
            tool.operation_id,
            tool.description,
            guidance,
            serde_json::to_string_pretty(&tool.input_schema)
                .unwrap_or_else(|_| tool.input_schema.to_string()),
        )))
}

fn example_input_from_schema(schema: &Value) -> Value {
    if let Some(example) = schema.get("example") {
        return example.clone();
    }

    match schema.get("type").and_then(Value::as_str) {
        Some("string") => Value::String("<string>".to_owned()),
        Some("integer") => json!(0),
        Some("number") => json!(0.0),
        Some("boolean") => Value::Bool(true),
        Some("array") => {
            let item = schema.get("items").map_or(
                Value::String("<item>".to_owned()),
                example_input_from_schema,
            );
            Value::Array(vec![item])
        }
        Some("object") => {
            let mut object = serde_json::Map::new();
            if let Some(properties) = schema.get("properties").and_then(Value::as_object) {
                for (key, property_schema) in properties {
                    object.insert(key.clone(), example_input_from_schema(property_schema));
                }
            }
            Value::Object(object)
        }
        _ => schema
            .get("properties")
            .and_then(Value::as_object)
            .map(|properties| {
                let mut object = serde_json::Map::new();
                for (key, property_schema) in properties {
                    object.insert(key.clone(), example_input_from_schema(property_schema));
                }
                Value::Object(object)
            })
            .unwrap_or_else(|| Value::String("<value>".to_owned())),
    }
}

// ── Tests ───────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use fcp_async_core::io::{AsyncReadExt, AsyncWriteExt, BufReader};
    use fcp_async_core::net::{TcpListener, TcpStream};

    // ── Helpers ─────────────────────────────────────────────────────

    fn sample_tool() -> McpToolDefinition {
        McpToolDefinition::new(
            "github.list_issues",
            "List issues in a repository",
            json!({
                "type": "object",
                "required": ["owner", "repo"],
                "properties": {
                    "owner": { "type": "string" },
                    "repo": { "type": "string" }
                }
            }),
            "github",
            "list_issues",
        )
        .with_supported_zones(vec!["z:work".to_owned()])
    }

    fn sample_private_tool() -> McpToolDefinition {
        McpToolDefinition::new(
            "vault.get_secret",
            "Read a secret from vault",
            json!({
                "type": "object",
                "required": ["path"],
                "properties": {
                    "path": { "type": "string" }
                }
            }),
            "vault",
            "get_secret",
        )
        .with_supported_zones(vec!["z:private".to_owned()])
    }

    fn sample_project_tool() -> McpToolDefinition {
        McpToolDefinition::new(
            "github.project_issue",
            "Read a project issue",
            json!({
                "type": "object",
                "properties": {
                    "project": { "type": "string" }
                }
            }),
            "github",
            "project_issue",
        )
        .with_supported_zones(vec!["z:project:*".to_owned()])
    }

    fn sample_live_tool() -> McpToolDefinition {
        sample_tool()
            .with_live_contract_digest([1; 32])
            .with_annotations(Some(export_tools::McpToolAnnotations {
                risk_level: Some("low".to_owned()),
                safety_tier: Some("safe".to_owned()),
                idempotency: Some("strict".to_owned()),
                capability: Some("github.read".to_owned()),
                read_only: Some(true),
                destructive: Some(false),
            }))
            .with_provenance(catalog::tool_provenance(
                "github.list_issues",
                "github",
                catalog::ToolInventorySource::LiveHostInventory,
                catalog::ToolAvailability::Live,
            ))
    }

    fn observed_snapshot() -> McpLiveSnapshot {
        let tool = sample_live_tool()
            .with_runtime_connector_id("fcp.github:utility:1.0.0")
            .with_live_connector_version(semver::Version::new(1, 0, 0));
        let identity = tool.execution_connector_id().to_owned();
        let observation = McpConnectorTelemetry {
            runtime_connector_id: identity.clone(),
            version: semver::Version::new(1, 0, 0),
            health: ConnectorHealth::degraded("provider latency"),
            last_health_check: Some("2026-12-02T12:00:00Z".parse().unwrap()),
            rate_limits: None,
            read_provenance: json!({"truth_source": "host-backed", "attested": true}),
            tool_contracts: BTreeMap::from([(tool.operation_id.clone(), [1; 32])]),
        };
        McpLiveSnapshot {
            tools: vec![tool],
            connector_telemetry: BTreeMap::from([(identity, observation)]),
        }
    }

    fn resource_payload(response: &JsonRpcResponse) -> Value {
        serde_json::from_str(
            response.result().expect("resource response")["contents"][0]["text"]
                .as_str()
                .expect("resource text"),
        )
        .unwrap()
    }

    fn risk_annotated_tool(name: &str, risk_level: &str) -> McpToolDefinition {
        McpToolDefinition::new(
            name,
            "Risk-annotated fixture tool",
            json!({"type": "object"}),
            "github",
            name.rsplit('.').next().unwrap_or(name),
        )
        .with_annotations(Some(export_tools::McpToolAnnotations {
            risk_level: Some(risk_level.to_owned()),
            safety_tier: None,
            idempotency: None,
            capability: None,
            read_only: None,
            destructive: None,
        }))
    }

    fn sample_token(zone: &str) -> Value {
        serde_json::to_value(
            ToolCapabilityToken::new(ZoneId::new(zone.to_owned()), "agent:test")
                .with_connector("github"),
        )
        .expect("sample capability token")
    }

    fn sample_resource() -> McpResourceEntry {
        McpResourceEntry::new(
            "resource://connector/github/health",
            "GitHub Health",
            "Current health snapshot for the GitHub connector",
            "application/json",
        )
    }

    fn sample_prompt() -> McpPromptEntry {
        McpPromptEntry::new("how-to-use-github", "How to use the GitHub connector")
            .with_argument(PromptArgDef::required(
                "task",
                "What you want to accomplish",
            ))
            .with_argument(PromptArgDef::optional("style", "Output style preference"))
    }

    fn sample_state() -> McpServerState {
        McpServerState::builder()
            .with_tool(sample_tool())
            .with_resource(sample_resource())
            .with_prompt(sample_prompt())
            .build()
    }

    fn derived_connector_state() -> McpServerState {
        from_operations(&[
            DiscoveredOperationEntry::new(
                "github",
                "list_issues",
                "List issues",
                json!({
                    "type": "object",
                    "properties": {
                        "owner": { "type": "string" },
                        "repo": { "type": "string" }
                    },
                    "required": ["owner", "repo"]
                }),
            ),
            DiscoveredOperationEntry::new(
                "github",
                "create_issue",
                "Create issue",
                json!({
                    "type": "object",
                    "properties": {
                        "owner": { "type": "string" },
                        "repo": { "type": "string" },
                        "title": { "type": "string" }
                    },
                    "required": ["owner", "repo", "title"]
                }),
            ),
        ])
    }

    fn make_request(method: &str, params: Option<Value>) -> JsonRpcRequest {
        JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(1)),
            method: method.to_string(),
            params,
        }
    }

    struct LiveTestClient {
        input: std::net::TcpStream,
        output: std::io::BufReader<std::net::TcpStream>,
        server: Option<std::thread::JoinHandle<Result<()>>>,
    }

    impl LiveTestClient {
        fn start<Refresh, F>(initial: McpServerState, refresh: Refresh, handler: F) -> Self
        where
            Refresh: Fn(Instant) -> Result<McpLiveSnapshot> + Send + Sync + 'static,
            F: Fn(&McpToolDefinition, Value, Value, McpCallContext) -> JsonRpcResponse
                + Send
                + Sync
                + 'static,
        {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let input = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            input
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            input
                .set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let output = std::io::BufReader::new(input.try_clone().unwrap());
            let (server, _) = listener.accept().unwrap();
            let worker = std::thread::spawn(move || {
                run_live_stdio_transport_blocking(
                    &initial,
                    std::io::BufReader::new(server.try_clone().unwrap()),
                    server,
                    refresh,
                    handler,
                )
            });
            Self {
                input,
                output,
                server: Some(worker),
            }
        }

        fn send(&mut self, value: Value) {
            use std::io::Write;
            serde_json::to_writer(&mut self.input, &value).unwrap();
            self.input.write_all(b"\n").unwrap();
            self.input.flush().unwrap();
        }

        fn request(&mut self, method: &str, params: Value) -> JsonRpcResponse {
            use std::io::BufRead;
            self.send(json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}));
            let mut line = String::new();
            self.output.read_line(&mut line).unwrap();
            serde_json::from_str(&line).unwrap()
        }
    }

    impl Drop for LiveTestClient {
        fn drop(&mut self) {
            let _ = self.input.shutdown(std::net::Shutdown::Both);
            if let Some(server) = self.server.take() {
                let result = server.join();
                if !std::thread::panicking() {
                    result.unwrap().unwrap();
                }
            }
        }
    }

    #[test]
    fn live_stdio_refreshes_added_tools_resources_and_removals_without_reconnecting() {
        let github = sample_live_tool().with_runtime_connector_id("fcp.github:utility:1.0.0");
        let slack = McpToolDefinition::new(
            "slack.channels",
            "List channels",
            json!({"type": "object"}),
            "slack",
            "slack.channels",
        )
        .with_runtime_connector_id("fcp.slack:utility:1.0.0")
        .with_live_contract_digest([2; 32]);
        let next = Arc::new(Mutex::new(McpLiveSnapshot {
            tools: vec![github.clone()],
            ..McpLiveSnapshot::default()
        }));
        let loader = Arc::clone(&next);
        let mut client = LiveTestClient::start(
            state_from_tools([], McpServerConfig::default()),
            move |_| Ok(loader.lock().unwrap().clone()),
            |tool, id, _, _| {
                JsonRpcResponse::success(id, json!({"executed": tool.execution_connector_id()}))
            },
        );
        let initialized = client.request("initialize", json!({}));
        assert!(
            initialized.result().unwrap()["capabilities"]
                .get("resources")
                .is_some()
        );
        let first = client.request("tools/list", json!({}));
        assert_eq!(
            first.result().unwrap()["tools"].as_array().unwrap().len(),
            1
        );

        next.lock().unwrap().tools = vec![github, slack.clone()];
        let resources = client.request("resources/list", json!({}));
        assert!(
            resources.result().unwrap()["resources"]
                .as_array()
                .unwrap()
                .iter()
                .any(|resource| resource["uri"].as_str().unwrap().contains("/slack/"))
        );
        let added = client.request("tools/list", json!({}));
        assert_eq!(
            added.result().unwrap()["tools"].as_array().unwrap().len(),
            2
        );
        let called = client.request(
            "tools/call",
            json!({"name": "slack.channels", "arguments": {}}),
        );
        assert_eq!(
            called.result().unwrap()["executed"],
            "fcp.slack:utility:1.0.0"
        );

        next.lock().unwrap().tools = vec![slack];
        let removed = client.request("tools/list", json!({}));
        assert_eq!(
            removed.result().unwrap()["tools"].as_array().unwrap().len(),
            1
        );
        let missing = client.request(
            "tools/call",
            json!({"name": "github.list_issues", "arguments": {}}),
        );
        assert_eq!(missing.error.unwrap().code, INVALID_PARAMS);
    }

    #[test]
    fn live_stdio_refreshes_observations_atomically_and_never_serves_failed_snapshots() {
        let snapshot = observed_snapshot();
        let identity = snapshot.tools[0].execution_connector_id().to_owned();
        let next = Arc::new(Mutex::new(Some(snapshot.clone())));
        let loader = Arc::clone(&next);
        let mut client = LiveTestClient::start(
            state_from_live_snapshot(snapshot.clone(), McpServerConfig::default()).unwrap(),
            move |_| loader.lock().unwrap().clone().context("host unavailable"),
            |_, _, _, _| panic!("resource reads must not invoke a connector"),
        );
        let params = json!({"uri": "resource://connector/github/health"});
        let first = resource_payload(&client.request("resources/read", params.clone()));
        assert_eq!(first["status"], "degraded");

        let mut updated = snapshot;
        let observation = updated.connector_telemetry.get_mut(&identity).unwrap();
        observation.health = ConnectorHealth::Healthy;
        observation.last_health_check = Some("2026-12-02T12:05:00Z".parse().unwrap());
        *next.lock().unwrap() = Some(updated.clone());
        let healthy = resource_payload(&client.request("resources/read", params.clone()));
        assert_eq!(healthy["status"], "healthy");
        assert_eq!(healthy["last_health_check"], "2026-12-02T12:05:00Z");

        // A deployment contract change cannot retain the prior observation.
        updated.tools[0].live_contract_digest = Some([2; 32]);
        for unavailable in [Some(updated), None] {
            *next.lock().unwrap() = unavailable;
            let response = client.request("resources/read", params.clone());
            assert!(response.result.is_none());
            assert_eq!(
                response.error.unwrap().data.unwrap()["kind"],
                "live_inventory_unavailable"
            );
        }
        *next.lock().unwrap() = Some(McpLiveSnapshot::default());
        let removed = client.request("resources/read", params);
        assert_eq!(removed.error.unwrap().code, INVALID_PARAMS);
    }

    #[test]
    fn live_stdio_revalidates_listed_contracts_and_recovers_from_failed_refreshes() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let original = sample_live_tool().with_runtime_connector_id("fcp.github:utility:1.0.0");
        let next = Arc::new(Mutex::new(Some(McpLiveSnapshot {
            tools: vec![original.clone()],
            ..McpLiveSnapshot::default()
        })));
        let loader = Arc::clone(&next);
        let invoked = Arc::new(AtomicUsize::new(0));
        let effects = Arc::clone(&invoked);
        let mut client = LiveTestClient::start(
            state_from_tools(
                [original.clone()],
                McpServerConfig::new().with_risk_max("low"),
            ),
            move |_| {
                loader
                    .lock()
                    .unwrap()
                    .clone()
                    .ok_or_else(|| anyhow::anyhow!("host down"))
            },
            move |tool, id, _, _| {
                effects.fetch_add(1, Ordering::SeqCst);
                JsonRpcResponse::success(id, json!({"executed": tool.execution_connector_id()}))
            },
        );
        for changed in [
            original
                .clone()
                .with_runtime_connector_id("fcp.github:utility:2.0.0"),
            original.clone().with_live_contract_digest([2; 32]),
            {
                let mut tool = original.clone();
                tool.input_schema["required"] = json!(["new_required_field"]);
                tool
            },
            {
                let mut tool = original.clone();
                tool.annotations.as_mut().unwrap().risk_level = Some("high".to_owned());
                tool
            },
            original
                .clone()
                .with_supported_zones(vec!["z:private".to_owned()]),
        ] {
            *next.lock().unwrap() = Some(McpLiveSnapshot {
                tools: vec![original.clone()],
                ..McpLiveSnapshot::default()
            });
            assert!(!client.request("tools/list", json!({})).is_error());
            *next.lock().unwrap() = Some(McpLiveSnapshot {
                tools: vec![changed],
                ..McpLiveSnapshot::default()
            });
            let refused = client.request(
                "tools/call",
                json!({"name": original.name, "arguments": {}}),
            );
            assert!(refused.is_error());
            assert_eq!(invoked.load(Ordering::SeqCst), 0);
        }
        for unavailable in [
            None,
            Some(McpLiveSnapshot {
                tools: vec![original.clone(), original.clone()],
                ..McpLiveSnapshot::default()
            }),
        ] {
            *next.lock().unwrap() = unavailable;
            assert!(client.request("tools/list", json!({})).is_error());
            let refused = client.request(
                "tools/call",
                json!({"name": original.name, "arguments": {}}),
            );
            assert_eq!(
                refused.error.unwrap().data.unwrap()["kind"],
                "live_inventory_unavailable"
            );
            assert_eq!(invoked.load(Ordering::SeqCst), 0);
        }
        let replacement = original.with_runtime_connector_id("fcp.github:utility:2.0.0");
        *next.lock().unwrap() = Some(McpLiveSnapshot {
            tools: vec![replacement],
            ..McpLiveSnapshot::default()
        });
        assert!(!client.request("tools/list", json!({})).is_error());
        let resumed = client.request(
            "tools/call",
            json!({"name": "github.list_issues", "arguments": {}}),
        );
        assert_eq!(
            resumed.result().unwrap()["executed"],
            "fcp.github:utility:2.0.0"
        );
        assert_eq!(invoked.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn live_stdio_keeps_cancellation_responsive_while_a_worker_refreshes_metadata() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let tool = sample_live_tool().with_runtime_connector_id("fcp.github:utility:1.0.0");
        let (started, start) = std::sync::mpsc::channel();
        let (release, released) = std::sync::mpsc::channel();
        let released = Mutex::new(released);
        let invoked = Arc::new(AtomicUsize::new(0));
        let effects = Arc::clone(&invoked);
        let mut client = LiveTestClient::start(
            state_from_tools([tool.clone()], McpServerConfig::default()),
            move |_| {
                started.send(()).unwrap();
                released
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(5))
                    .unwrap();
                Ok(McpLiveSnapshot {
                    tools: vec![tool.clone()],
                    ..McpLiveSnapshot::default()
                })
            },
            move |_, id, _, _| {
                effects.fetch_add(1, Ordering::SeqCst);
                JsonRpcResponse::success(id, json!({}))
            },
        );
        client.send(json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call",
            "params": {"name": "github.list_issues", "arguments": {}}}));
        start.recv_timeout(Duration::from_secs(5)).unwrap();
        client.send(
            json!({"jsonrpc": "2.0", "method": "notifications/cancelled",
            "params": {"requestId": 7}}),
        );
        assert!(!client.request("ping", json!({})).is_error());
        release.send(()).unwrap();
        drop(client);
        assert_eq!(invoked.load(Ordering::SeqCst), 0);
    }

    async fn connected_tcp_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind tcp pair listener");
        let addr = listener.local_addr().expect("listener addr");
        let accept_task = fcp_async_core::task::spawn(async move {
            listener.accept().await.expect("accept tcp pair").0
        });

        let client = TcpStream::connect(addr).await.expect("connect tcp pair");
        let server = accept_task.await.expect("tcp pair accept task");
        (client, server)
    }

    async fn drive_stdio_transport<F>(state: McpServerState, input: &str, callback: F) -> String
    where
        F: FnMut(&McpToolDefinition, Value, Value) -> JsonRpcResponse + Send + 'static,
    {
        let (mut client_input, server_input) = connected_tcp_pair().await;
        let (server_output, client_output) = connected_tcp_pair().await;

        let task = fcp_async_core::task::spawn(async move {
            run_stdio_transport(
                &state,
                BufReader::new(server_input),
                server_output,
                callback,
            )
            .await
            .unwrap();
        });

        client_input.write_all(input.as_bytes()).await.unwrap();
        client_input.shutdown(std::net::Shutdown::Write).unwrap();
        task.await.unwrap();

        let mut output = String::new();
        let mut reader = BufReader::new(client_output);
        reader.read_to_string(&mut output).await.unwrap();
        output
    }

    // ── JSON-RPC Serialization ──────────────────────────────────────

    #[test]
    fn request_roundtrip_with_params() {
        let req = make_request("tools/list", Some(json!({})));
        let serialized = serde_json::to_string(&req).unwrap();
        let deserialized: JsonRpcRequest = serde_json::from_str(&serialized).unwrap();
        assert_eq!(deserialized.method, "tools/list");
        assert_eq!(deserialized.jsonrpc, "2.0");
    }

    #[test]
    fn request_roundtrip_without_params() {
        let req = make_request("tools/list", None);
        let serialized = serde_json::to_string(&req).unwrap();
        let deserialized: JsonRpcRequest = serde_json::from_str(&serialized).unwrap();
        assert!(deserialized.params.is_none());
    }

    #[test]
    fn request_roundtrip_without_id() {
        let req = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: None,
            method: "notifications/initialized".to_string(),
            params: None,
        };
        let serialized = serde_json::to_string(&req).unwrap();
        assert!(!serialized.contains("\"id\""));
        let deserialized: JsonRpcRequest = serde_json::from_str(&serialized).unwrap();
        assert!(deserialized.id.is_none());
    }

    #[test]
    fn response_success_roundtrip() {
        let resp = JsonRpcResponse::success(json!(1), json!({"status": "ok"}));
        let serialized = serde_json::to_string(&resp).unwrap();
        let deserialized: JsonRpcResponse = serde_json::from_str(&serialized).unwrap();
        assert_eq!(deserialized.id, json!(1));
        assert!(deserialized.result.is_some());
        assert!(deserialized.error.is_none());
    }

    #[test]
    fn response_error_roundtrip() {
        let resp = JsonRpcResponse::error(json!(2), JsonRpcError::method_not_found("bogus"));
        let serialized = serde_json::to_string(&resp).unwrap();
        let deserialized: JsonRpcResponse = serde_json::from_str(&serialized).unwrap();
        assert_eq!(deserialized.id, json!(2));
        assert!(deserialized.error.is_some());
        assert!(deserialized.result.is_none());
    }

    #[test]
    fn response_success_omits_error_field() {
        let resp = JsonRpcResponse::success(json!(1), json!("ok"));
        let serialized = serde_json::to_string(&resp).unwrap();
        assert!(!serialized.contains("\"error\""));
    }

    #[test]
    fn response_error_omits_result_field() {
        let resp = JsonRpcResponse::error(json!(1), JsonRpcError::internal("boom"));
        let serialized = serde_json::to_string(&resp).unwrap();
        assert!(!serialized.contains("\"result\""));
    }

    #[test]
    fn response_id_accessor() {
        let resp = JsonRpcResponse::success(json!(42), json!(null));
        assert_eq!(*resp.id(), json!(42));
    }

    #[test]
    fn response_result_accessor() {
        let resp = JsonRpcResponse::success(json!(1), json!("hello"));
        assert_eq!(resp.result(), Some(&json!("hello")));
    }

    #[test]
    fn response_is_error_true() {
        let resp = JsonRpcResponse::error(json!(1), JsonRpcError::internal("x"));
        assert!(resp.is_error());
    }

    #[test]
    fn response_is_error_false() {
        let resp = JsonRpcResponse::success(json!(1), json!(null));
        assert!(!resp.is_error());
    }

    // ── JSON-RPC Error Codes ────────────────────────────────────────

    #[test]
    fn error_code_parse_error() {
        assert_eq!(PARSE_ERROR, -32_700);
    }

    #[test]
    fn error_code_invalid_request() {
        assert_eq!(INVALID_REQUEST, -32_600);
    }

    #[test]
    fn error_code_method_not_found() {
        assert_eq!(METHOD_NOT_FOUND, -32_601);
    }

    #[test]
    fn error_code_invalid_params() {
        assert_eq!(INVALID_PARAMS, -32_602);
    }

    #[test]
    fn error_code_internal_error() {
        assert_eq!(INTERNAL_ERROR, -32_603);
    }

    #[test]
    fn error_factory_parse() {
        let e = JsonRpcError::parse_error("bad json");
        assert_eq!(e.code(), PARSE_ERROR);
        assert!(e.message().contains("bad json"));
    }

    #[test]
    fn error_factory_invalid_request() {
        let e = JsonRpcError::invalid_request("wrong shape");
        assert_eq!(e.code(), INVALID_REQUEST);
    }

    #[test]
    fn error_factory_method_not_found() {
        let e = JsonRpcError::method_not_found("bogus/method");
        assert_eq!(e.code(), METHOD_NOT_FOUND);
        assert!(e.message().contains("bogus/method"));
    }

    #[test]
    fn error_factory_invalid_params() {
        let e = JsonRpcError::invalid_params("missing name");
        assert_eq!(e.code(), INVALID_PARAMS);
    }

    #[test]
    fn error_factory_internal() {
        let e = JsonRpcError::internal("crash");
        assert_eq!(e.code(), INTERNAL_ERROR);
    }

    #[test]
    fn error_with_data() {
        let e = JsonRpcError::internal("fail").with_data(json!({"detail": "stack trace"}));
        assert!(e.data.is_some());
        assert_eq!(e.data.as_ref().unwrap()["detail"], "stack trace");
    }

    #[test]
    fn error_display_format() {
        let e = JsonRpcError::new(-32_000, "custom error");
        let display = format!("{e}");
        assert!(display.contains("-32000"));
        assert!(display.contains("custom error"));
    }

    // ── Transport Mode ──────────────────────────────────────────────

    #[test]
    fn transport_default_is_stdio() {
        assert_eq!(TransportMode::default(), TransportMode::Stdio);
    }

    #[test]
    fn transport_stdio_display() {
        assert_eq!(TransportMode::Stdio.to_string(), "stdio");
    }

    #[test]
    fn transport_sse_display() {
        let t = TransportMode::Sse { port: 8080 };
        assert_eq!(t.to_string(), "sse:8080");
    }

    #[test]
    fn transport_mode_serde_roundtrip_stdio() {
        let t = TransportMode::Stdio;
        let json = serde_json::to_string(&t).unwrap();
        let back: TransportMode = serde_json::from_str(&json).unwrap();
        assert_eq!(back, TransportMode::Stdio);
    }

    #[test]
    fn transport_mode_serde_roundtrip_sse() {
        let t = TransportMode::Sse { port: 3000 };
        let json = serde_json::to_string(&t).unwrap();
        let back: TransportMode = serde_json::from_str(&json).unwrap();
        assert_eq!(back, TransportMode::Sse { port: 3000 });
    }

    // ── Server Config ───────────────────────────────────────────────

    #[test]
    fn config_defaults() {
        let c = McpServerConfig::default();
        assert_eq!(c.transport, TransportMode::Stdio);
        assert!(c.zone_filter.is_none());
        assert!(c.connector_filter.is_none());
        assert!(c.risk_max.is_none());
        assert!(c.include_resources);
        assert!(c.include_prompts);
    }

    #[test]
    fn config_new_matches_default() {
        let a = McpServerConfig::new();
        let b = McpServerConfig::default();
        assert_eq!(a.transport, b.transport);
        assert_eq!(a.include_resources, b.include_resources);
    }

    #[test]
    fn config_builder_transport() {
        let c = McpServerConfig::new().with_transport(TransportMode::Sse { port: 9090 });
        assert_eq!(c.transport, TransportMode::Sse { port: 9090 });
    }

    #[test]
    fn config_builder_zone_filter() {
        let c = McpServerConfig::new().with_zone_filter("prod");
        assert_eq!(c.zone_filter.as_deref(), Some("prod"));
    }

    #[test]
    fn config_builder_connector_filter() {
        let c = McpServerConfig::new().with_connector_filter("github");
        assert_eq!(c.connector_filter.as_deref(), Some("github"));
    }

    #[test]
    fn config_builder_risk_max() {
        let c = McpServerConfig::new().with_risk_max("medium");
        assert_eq!(c.risk_max.as_deref(), Some("medium"));
    }

    #[test]
    fn config_builder_without_resources() {
        let c = McpServerConfig::new().without_resources();
        assert!(!c.include_resources);
    }

    #[test]
    fn config_builder_without_prompts() {
        let c = McpServerConfig::new().without_prompts();
        assert!(!c.include_prompts);
    }

    #[test]
    fn config_serde_roundtrip() {
        let c = McpServerConfig::new()
            .with_transport(TransportMode::Sse { port: 4000 })
            .with_zone_filter("staging")
            .with_risk_max("high");
        let json = serde_json::to_string(&c).unwrap();
        let back: McpServerConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(back.zone_filter.as_deref(), Some("staging"));
        assert_eq!(back.risk_max.as_deref(), Some("high"));
    }

    // ── Server Info ─────────────────────────────────────────────────

    #[test]
    fn server_info_defaults() {
        let info = McpServerInfo::default();
        assert_eq!(info.name(), "fwc");
        assert_eq!(info.protocol_version(), "2024-11-05");
        assert!(!info.version().is_empty());
    }

    #[test]
    fn server_info_serde_roundtrip() {
        let info = McpServerInfo::default();
        let json = serde_json::to_string(&info).unwrap();
        let back: McpServerInfo = serde_json::from_str(&json).unwrap();
        assert_eq!(back.name(), info.name());
        assert_eq!(back.protocol_version(), info.protocol_version());
    }

    // ── Tool Definition ─────────────────────────────────────────────

    #[test]
    fn tool_definition_accessors() {
        let t = sample_tool();
        assert_eq!(t.name(), "github.list_issues");
        assert_eq!(t.connector_id(), "github");
        assert_eq!(t.operation_id(), "list_issues");
    }

    #[test]
    fn tool_definition_serde_roundtrip() {
        let t = sample_tool();
        let json = serde_json::to_string(&t).unwrap();
        let back: McpToolDefinition = serde_json::from_str(&json).unwrap();
        assert_eq!(back.name, t.name);
        assert_eq!(back.connector_id, t.connector_id);
        assert_eq!(back.supported_zones, t.supported_zones);
    }

    #[test]
    fn tool_definition_input_schema_key_name() {
        let t = sample_tool();
        let val = serde_json::to_value(&t).unwrap();
        assert!(val.get("inputSchema").is_some());
        assert!(val.get("input_schema").is_none());
    }

    // ── Resource Entry ──────────────────────────────────────────────

    #[test]
    fn resource_entry_accessors() {
        let r = sample_resource();
        assert_eq!(r.uri(), "resource://connector/github/health");
        assert_eq!(r.name(), "GitHub Health");
    }

    #[test]
    fn resource_entry_serde_roundtrip() {
        let r = sample_resource();
        let json = serde_json::to_string(&r).unwrap();
        let back: McpResourceEntry = serde_json::from_str(&json).unwrap();
        assert_eq!(back.uri, r.uri);
    }

    #[test]
    fn resource_entry_mime_type_key_name() {
        let r = sample_resource();
        let val = serde_json::to_value(&r).unwrap();
        assert!(val.get("mimeType").is_some());
        assert!(val.get("mime_type").is_none());
    }

    // ── Prompt Entry ────────────────────────────────────────────────

    #[test]
    fn prompt_entry_accessors() {
        let p = sample_prompt();
        assert_eq!(p.name(), "how-to-use-github");
        assert_eq!(p.arguments.len(), 2);
    }

    #[test]
    fn prompt_entry_serde_roundtrip() {
        let p = sample_prompt();
        let json = serde_json::to_string(&p).unwrap();
        let back: McpPromptEntry = serde_json::from_str(&json).unwrap();
        assert_eq!(back.name, p.name);
        assert_eq!(back.arguments.len(), 2);
    }

    #[test]
    fn prompt_arg_required() {
        let a = PromptArgDef::required("task", "what to do");
        assert!(a.required);
        assert_eq!(a.name, "task");
    }

    #[test]
    fn prompt_arg_optional() {
        let a = PromptArgDef::optional("style", "output style");
        assert!(!a.required);
        assert_eq!(a.name, "style");
    }

    // ── Discovered Operation Stub ───────────────────────────────────

    #[test]
    fn operation_entry_tool_name() {
        let entry = DiscoveredOperationEntry::new(
            "github",
            "list_issues",
            "List issues",
            json!({"type": "object"}),
        );
        assert_eq!(entry.tool_name(), "github.list_issues");
    }

    #[test]
    fn operation_entry_serde_roundtrip() {
        let entry = DiscoveredOperationEntry::new(
            "slack",
            "send_message",
            "Send a message",
            json!({"type": "object"}),
        );
        let json = serde_json::to_string(&entry).unwrap();
        let back: DiscoveredOperationEntry = serde_json::from_str(&json).unwrap();
        assert_eq!(back.connector_id, "slack");
        assert_eq!(back.operation_id, "send_message");
    }

    // ── from_operations ─────────────────────────────────────────────

    #[test]
    fn from_operations_empty() {
        let state = from_operations(&[]);
        assert_eq!(state.tool_count(), 0);
    }

    #[test]
    fn from_operations_single() {
        let ops = vec![DiscoveredOperationEntry::new(
            "github",
            "list_issues",
            "List issues",
            json!({"type": "object"}),
        )];
        let state = from_operations(&ops);
        assert_eq!(state.tool_count(), 1);
        let tool = &state.tools[0];
        assert_eq!(tool.name, "github.list_issues");
        assert_eq!(tool.connector_id, "github");
        assert_eq!(tool.operation_id, "list_issues");
    }

    #[test]
    fn from_operations_multiple() {
        let ops = vec![
            DiscoveredOperationEntry::new("a", "op1", "desc1", json!({})),
            DiscoveredOperationEntry::new("a", "op2", "desc2", json!({})),
            DiscoveredOperationEntry::new("b", "op3", "desc3", json!({})),
        ];
        let state = from_operations(&ops);
        assert_eq!(state.tool_count(), 3);
    }

    #[test]
    fn from_operations_derives_resources_and_prompts() {
        let ops = vec![
            DiscoveredOperationEntry::new("github", "list_issues", "List issues", json!({})),
            DiscoveredOperationEntry::new("github", "create_issue", "Create issue", json!({})),
            DiscoveredOperationEntry::new("slack", "send_message", "Send a message", json!({})),
        ];
        let state = from_operations(&ops);

        assert!(
            state
                .find_resource("resource://connector/github/operations")
                .is_some()
        );
        assert!(
            state
                .find_resource("resource://connector/slack/history")
                .is_some()
        );
        assert!(
            state
                .find_resource("resource://connectors/status")
                .is_some()
        );

        assert!(
            state
                .find_prompt("prompt://connector/github/how-to-use")
                .is_some()
        );
        assert!(
            state
                .find_prompt("prompt://connector/github/op/list_issues/example")
                .is_some()
        );
        assert!(
            state
                .find_prompt("prompt://connector/slack/troubleshoot")
                .is_some()
        );
    }

    #[test]
    fn from_operations_preserves_input_schema() {
        let schema = json!({"type": "object", "required": ["x"]});
        let ops = vec![DiscoveredOperationEntry::new(
            "c",
            "op",
            "desc",
            schema.clone(),
        )];
        let state = from_operations(&ops);
        assert_eq!(state.tools[0].input_schema, schema);
    }

    // ── Builder API ─────────────────────────────────────────────────

    #[test]
    fn builder_default_state() {
        let state = McpServerState::builder().build();
        assert_eq!(state.tool_count(), 0);
        assert_eq!(state.resource_count(), 0);
        assert_eq!(state.prompt_count(), 0);
        assert_eq!(state.server_info.name(), "fwc");
    }

    #[test]
    fn builder_with_config() {
        let config = McpServerConfig::new().with_zone_filter("dev");
        let state = McpServerState::builder().with_config(config).build();
        assert_eq!(state.config.zone_filter.as_deref(), Some("dev"));
    }

    #[test]
    fn builder_with_server_info() {
        let info = McpServerInfo {
            name: "custom".to_string(),
            version: "1.2.3".to_string(),
            protocol_version: "2024-11-05".to_string(),
        };
        let state = McpServerState::builder().with_server_info(info).build();
        assert_eq!(state.server_info.name(), "custom");
        assert_eq!(state.server_info.version(), "1.2.3");
    }

    #[test]
    fn builder_with_tool() {
        let state = McpServerState::builder().with_tool(sample_tool()).build();
        assert_eq!(state.tool_count(), 1);
    }

    #[test]
    fn builder_with_resource() {
        let state = McpServerState::builder()
            .with_resource(sample_resource())
            .build();
        assert_eq!(state.resource_count(), 1);
    }

    #[test]
    fn builder_with_prompt() {
        let state = McpServerState::builder()
            .with_prompt(sample_prompt())
            .build();
        assert_eq!(state.prompt_count(), 1);
    }

    #[test]
    fn builder_chained() {
        let state = McpServerState::builder()
            .with_tool(sample_tool())
            .with_resource(sample_resource())
            .with_prompt(sample_prompt())
            .build();
        assert_eq!(state.tool_count(), 1);
        assert_eq!(state.resource_count(), 1);
        assert_eq!(state.prompt_count(), 1);
    }

    // ── State Lookups ───────────────────────────────────────────────

    #[test]
    fn find_tool_by_name() {
        let state = sample_state();
        assert!(state.find_tool("github.list_issues").is_some());
    }

    #[test]
    fn find_tool_missing() {
        let state = sample_state();
        assert!(state.find_tool("nonexistent").is_none());
    }

    #[test]
    fn find_resource_by_uri() {
        let state = sample_state();
        assert!(
            state
                .find_resource("resource://connector/github/health")
                .is_some()
        );
    }

    #[test]
    fn find_resource_missing() {
        let state = sample_state();
        assert!(state.find_resource("resource://missing").is_none());
    }

    #[test]
    fn find_prompt_by_name() {
        let state = sample_state();
        assert!(state.find_prompt("how-to-use-github").is_some());
    }

    #[test]
    fn find_prompt_missing() {
        let state = sample_state();
        assert!(state.find_prompt("nonexistent").is_none());
    }

    #[test]
    fn tools_for_connector() {
        let state = McpServerState::builder()
            .with_tool(McpToolDefinition::new(
                "github.list_issues",
                "d1",
                json!({}),
                "github",
                "list_issues",
            ))
            .with_tool(McpToolDefinition::new(
                "github.create_issue",
                "d2",
                json!({}),
                "github",
                "create_issue",
            ))
            .with_tool(McpToolDefinition::new(
                "slack.send",
                "d3",
                json!({}),
                "slack",
                "send",
            ))
            .build();
        assert_eq!(state.tools_for_connector("github").len(), 2);
        assert_eq!(state.tools_for_connector("slack").len(), 1);
        assert_eq!(state.tools_for_connector("missing").len(), 0);
    }

    // ── handle_request: initialize ──────────────────────────────────

    #[test]
    fn handle_initialize_returns_capabilities() {
        let state = sample_state();
        let req = make_request("initialize", None);
        let resp = handle_request(&state, &req);
        assert!(!resp.is_error());
        let result = resp.result().unwrap();
        assert_eq!(result["protocolVersion"], "2024-11-05");
        assert!(result["capabilities"]["tools"].is_object());
        assert!(result["serverInfo"]["name"].is_string());
    }

    #[test]
    fn handle_initialize_includes_resources_capability() {
        let state = sample_state();
        let req = make_request("initialize", None);
        let resp = handle_request(&state, &req);
        let result = resp.result().unwrap();
        assert!(result["capabilities"]["resources"].is_object());
    }

    #[test]
    fn handle_initialize_includes_prompts_capability() {
        let state = sample_state();
        let req = make_request("initialize", None);
        let resp = handle_request(&state, &req);
        let result = resp.result().unwrap();
        assert!(result["capabilities"]["prompts"].is_object());
    }

    #[test]
    fn handle_initialize_omits_resources_when_disabled() {
        let config = McpServerConfig::new().without_resources();
        let state = McpServerState::builder().with_config(config).build();
        let req = make_request("initialize", None);
        let resp = handle_request(&state, &req);
        let result = resp.result().unwrap();
        assert!(result["capabilities"].get("resources").is_none());
    }

    #[test]
    fn handle_initialize_omits_prompts_when_disabled() {
        let config = McpServerConfig::new().without_prompts();
        let state = McpServerState::builder().with_config(config).build();
        let req = make_request("initialize", None);
        let resp = handle_request(&state, &req);
        let result = resp.result().unwrap();
        assert!(result["capabilities"].get("prompts").is_none());
    }

    #[test]
    fn handle_initialize_omits_resources_when_empty() {
        let state = McpServerState::builder().build();
        let req = make_request("initialize", None);
        let resp = handle_request(&state, &req);
        let result = resp.result().unwrap();
        // No resources registered, so no resources capability.
        assert!(result["capabilities"].get("resources").is_none());
    }

    #[test]
    fn handle_initialize_server_info() {
        let state = sample_state();
        let req = make_request("initialize", None);
        let resp = handle_request(&state, &req);
        let result = resp.result().unwrap();
        assert_eq!(result["serverInfo"]["name"], "fwc");
    }

    // ── handle_request: notifications/initialized ───────────────────

    #[test]
    fn handle_initialized_notification_is_ok() {
        let state = sample_state();
        let req = make_request("notifications/initialized", None);
        let resp = handle_request(&state, &req);
        assert!(!resp.is_error());
    }

    // ── handle_request: tools/list ──────────────────────────────────

    #[test]
    fn handle_tools_list() {
        let state = sample_state();
        let req = make_request("tools/list", None);
        let resp = handle_request(&state, &req);
        assert!(!resp.is_error());
        let result = resp.result().unwrap();
        let tools = result["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0]["name"], "github.list_issues");
    }

    #[test]
    fn handle_tools_list_empty() {
        let state = McpServerState::builder().build();
        let req = make_request("tools/list", None);
        let resp = handle_request(&state, &req);
        let result = resp.result().unwrap();
        let tools = result["tools"].as_array().unwrap();
        assert!(tools.is_empty());
    }

    #[test]
    fn handle_tools_list_includes_schema() {
        let state = sample_state();
        let req = make_request("tools/list", None);
        let resp = handle_request(&state, &req);
        let result = resp.result().unwrap();
        let tool = &result["tools"][0];
        assert!(tool["inputSchema"]["properties"]["owner"].is_object());
    }

    #[test]
    fn handle_tools_list_strips_top_level_combinators_for_openai_import() {
        // gmail.send_message-style schema: a top-level `anyOf` expressing a required
        // XOR (raw OR to+subject+body). OpenAI/Codex rejects top-level combinators.
        let schema = json!({
            "type": "object",
            "anyOf": [
                { "required": ["raw"] },
                { "required": ["to", "subject", "body"] }
            ],
            "properties": {
                "raw": { "type": "string" },
                "to": { "type": "string" },
                "subject": { "type": "string" },
                "body": { "type": "string" }
            },
            "additionalProperties": false
        });
        let state = McpServerState::builder()
            .with_tool(McpToolDefinition::new(
                "gmail.send_message",
                "Send a message",
                schema,
                "gmail",
                "gmail.send_message",
            ))
            .build();

        let req = make_request("tools/list", None);
        let resp = handle_request(&state, &req);
        let emitted = &resp.result().unwrap()["tools"][0]["inputSchema"];

        // Emitted schema is OpenAI/Codex-importable: a flat object, no top-level combinators.
        assert_eq!(emitted["type"], "object");
        assert!(emitted.get("anyOf").is_none());
        assert!(emitted.get("oneOf").is_none());
        assert!(emitted.get("allOf").is_none());
        // Every parameter is preserved, along with sibling keywords.
        assert!(emitted["properties"]["raw"].is_object());
        assert!(emitted["properties"]["to"].is_object());
        assert!(emitted["properties"]["subject"].is_object());
        assert!(emitted["properties"]["body"].is_object());
        assert_eq!(emitted["additionalProperties"], false);

        // The stored schema is untouched — the full XOR constraint is kept for runtime
        // validation and the resource:// inventory views.
        assert!(state.tools[0].input_schema.get("anyOf").is_some());
    }

    #[test]
    fn handle_tools_list_salvages_branch_properties_and_top_level_required() {
        // bluebubbles.send_media-style: top-level `required` + a `oneOf` whose branches
        // carry their own `required`/`properties`. Branch properties must survive.
        let schema = json!({
            "type": "object",
            "required": ["local_path"],
            "oneOf": [
                { "required": ["chat_guid"], "properties": { "chat_guid": { "type": "string" } } },
                { "required": ["chat_id"], "properties": { "chat_id": { "type": "integer" } } }
            ],
            "properties": {
                "local_path": { "type": "string" }
            }
        });
        let state = McpServerState::builder()
            .with_tool(McpToolDefinition::new(
                "bluebubbles.send_media",
                "Send media",
                schema,
                "bluebubbles",
                "bluebubbles.send_media",
            ))
            .build();

        let req = make_request("tools/list", None);
        let resp = handle_request(&state, &req);
        let emitted = &resp.result().unwrap()["tools"][0]["inputSchema"];

        assert_eq!(emitted["type"], "object");
        assert!(emitted.get("oneOf").is_none());
        // Top-level required is retained; alternative-branch required is dropped (the
        // XOR is enforced at invoke time, not advertised as universally required).
        assert_eq!(emitted["required"], json!(["local_path"]));
        // Properties from both the top level and the oneOf branches are present.
        assert!(emitted["properties"]["local_path"].is_object());
        assert!(emitted["properties"]["chat_guid"].is_object());
        assert!(emitted["properties"]["chat_id"].is_object());
    }

    #[test]
    fn handle_tools_list_preserves_nested_combinators() {
        // A combinator nested inside a property is valid for OpenAI and must NOT be
        // stripped; such a schema must pass through byte-for-byte (fast path).
        let schema = json!({
            "type": "object",
            "properties": {
                "thread": { "anyOf": [ { "type": "object" }, { "type": "null" } ] }
            }
        });
        let state = McpServerState::builder()
            .with_tool(McpToolDefinition::new(
                "demo.op",
                "demo",
                schema.clone(),
                "demo",
                "demo.op",
            ))
            .build();

        let req = make_request("tools/list", None);
        let resp = handle_request(&state, &req);
        let emitted = &resp.result().unwrap()["tools"][0]["inputSchema"];

        assert!(emitted["properties"]["thread"].get("anyOf").is_some());
        assert_eq!(emitted, &schema);
    }

    #[test]
    fn handle_tools_list_includes_annotations_provenance_and_supported_zones() {
        let state = McpServerState::builder()
            .with_tool(sample_live_tool())
            .build();
        let req = make_request("tools/list", None);
        let resp = handle_request(&state, &req);
        let tool = &resp.result().unwrap()["tools"][0];

        assert_eq!(tool["annotations"]["capability"], "github.read");
        assert_eq!(tool["provenance"]["source"], "live_host_inventory");
        assert_eq!(tool["provenance"]["availability"], "live");
        assert_eq!(tool["supportedZones"][0], "z:work");
    }

    #[test]
    fn handle_tools_list_respects_zone_filter() {
        let state = McpServerState::builder()
            .with_config(McpServerConfig::new().with_zone_filter("z:work"))
            .with_tool(sample_tool())
            .with_tool(sample_private_tool())
            .build();
        let req = make_request("tools/list", None);
        let resp = handle_request(&state, &req);
        let result = resp.result().unwrap();
        let tools = result["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0]["name"], "github.list_issues");
    }

    #[test]
    fn handle_tools_list_respects_project_wildcard_zone_filter() {
        let state = McpServerState::builder()
            .with_config(McpServerConfig::new().with_zone_filter("z:project:alpha"))
            .with_tool(sample_project_tool())
            .with_tool(sample_private_tool())
            .build();
        let req = make_request("tools/list", None);
        let resp = handle_request(&state, &req);
        let result = resp.result().unwrap();
        let tools = result["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0]["name"], "github.project_issue");
    }

    #[test]
    fn handle_tools_list_risk_max_is_inclusive_boundary() {
        let state = McpServerState::builder()
            .with_config(McpServerConfig::new().with_risk_max("medium"))
            .with_tool(risk_annotated_tool("github.read_issue", "low"))
            .with_tool(risk_annotated_tool("github.create_issue", "medium"))
            .with_tool(risk_annotated_tool("github.delete_repo", "high"))
            .with_tool(risk_annotated_tool("github.transfer_org", "critical"))
            .build();
        let req = make_request("tools/list", None);
        let resp = handle_request(&state, &req);
        let tools = resp.result().unwrap()["tools"].as_array().unwrap().clone();
        let names: Vec<_> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
        assert_eq!(names, vec!["github.read_issue", "github.create_issue"]);
    }

    #[test]
    fn handle_tools_list_risk_max_critical_includes_critical() {
        let state = McpServerState::builder()
            .with_config(McpServerConfig::new().with_risk_max("critical"))
            .with_tool(risk_annotated_tool("github.transfer_org", "critical"))
            .build();
        let req = make_request("tools/list", None);
        let resp = handle_request(&state, &req);
        let tools = resp.result().unwrap()["tools"].as_array().unwrap().clone();
        assert_eq!(tools.len(), 1);
    }

    #[test]
    fn handle_tools_list_risk_max_excludes_tools_without_risk_metadata() {
        let state = McpServerState::builder()
            .with_config(McpServerConfig::new().with_risk_max("critical"))
            .with_tool(sample_tool())
            .with_tool(risk_annotated_tool("github.read_issue", "low"))
            .build();
        let req = make_request("tools/list", None);
        let resp = handle_request(&state, &req);
        let tools = resp.result().unwrap()["tools"].as_array().unwrap().clone();
        let names: Vec<_> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
        assert_eq!(names, vec!["github.read_issue"]);
    }

    #[test]
    fn handle_tools_list_without_risk_max_includes_unannotated_tools() {
        let state = McpServerState::builder()
            .with_tool(sample_tool())
            .with_tool(risk_annotated_tool("github.delete_repo", "high"))
            .build();
        let req = make_request("tools/list", None);
        let resp = handle_request(&state, &req);
        let tools = resp.result().unwrap()["tools"].as_array().unwrap().clone();
        assert_eq!(tools.len(), 2);
    }

    // ── handle_request: tools/call ──────────────────────────────────

    #[test]
    fn handle_tools_call_requires_transport_handler() {
        let state = sample_state();
        let req = make_request(
            "tools/call",
            Some(json!({
                "name": "github.list_issues",
                "arguments": {"owner": "acme", "repo": "widgets"}
            })),
        );
        let resp = handle_request(&state, &req);
        assert!(resp.is_error());
        let error = resp.error.as_ref().unwrap();
        assert_eq!(error.code, INTERNAL_ERROR);
        assert!(error.message.contains("transport-bound tool handler"));
    }

    #[test]
    fn handle_tools_call_refuses_tool_above_risk_ceiling() {
        let state = McpServerState::builder()
            .with_config(McpServerConfig::new().with_risk_max("medium"))
            .with_tool(risk_annotated_tool("github.delete_repo", "high"))
            .build();
        let req = make_request(
            "tools/call",
            Some(json!({
                "name": "github.delete_repo",
                "arguments": {}
            })),
        );
        let resp = handle_request(&state, &req);
        assert!(resp.is_error());
        let error = resp.error.as_ref().unwrap();
        assert_eq!(error.code, INVALID_PARAMS);
        assert!(error.message.contains("risk ceiling"));
        let data = error.data.as_ref().unwrap();
        assert_eq!(data["type"], "risk-ceiling-exceeded");
        assert_eq!(data["risk_level"], "high");
        assert_eq!(data["risk_max"], "medium");
    }

    #[test]
    fn handle_tools_call_allows_tool_at_risk_ceiling() {
        let state = McpServerState::builder()
            .with_config(McpServerConfig::new().with_risk_max("medium"))
            .with_tool(risk_annotated_tool("github.create_issue", "medium"))
            .build();
        let req = make_request(
            "tools/call",
            Some(json!({
                "name": "github.create_issue",
                "arguments": {}
            })),
        );
        let resp = handle_request(&state, &req);
        // Passes the risk gate; fails only at the transport-handler boundary.
        assert!(resp.is_error());
        let error = resp.error.as_ref().unwrap();
        assert_eq!(error.code, INTERNAL_ERROR);
        assert!(error.message.contains("transport-bound tool handler"));
    }

    #[test]
    fn handle_tools_call_error_includes_arguments() {
        let state = sample_state();
        let req = make_request(
            "tools/call",
            Some(json!({"name": "github.list_issues", "arguments": {"owner": "x"}})),
        );
        let resp = handle_request(&state, &req);
        let data = resp.error.as_ref().unwrap().data.as_ref().unwrap();
        assert_eq!(data["arguments"]["owner"], "x");
    }

    #[test]
    fn handle_tools_call_missing_params() {
        let state = sample_state();
        let req = make_request("tools/call", None);
        let resp = handle_request(&state, &req);
        assert!(resp.is_error());
        assert_eq!(resp.error.as_ref().unwrap().code(), INVALID_PARAMS);
    }

    #[test]
    fn handle_tools_call_missing_name() {
        let state = sample_state();
        let req = make_request("tools/call", Some(json!({})));
        let resp = handle_request(&state, &req);
        assert!(resp.is_error());
        assert_eq!(resp.error.as_ref().unwrap().code(), INVALID_PARAMS);
    }

    #[test]
    fn handle_tools_call_unknown_tool() {
        let state = sample_state();
        let req = make_request("tools/call", Some(json!({"name": "nonexistent.tool"})));
        let resp = handle_request(&state, &req);
        assert!(resp.is_error());
        let err = resp.error.as_ref().unwrap();
        assert_eq!(err.code(), INVALID_PARAMS);
        assert!(err.message().contains("Tool not found"));
    }

    #[test]
    fn handle_tools_call_no_arguments() {
        let state = sample_state();
        let req = make_request("tools/call", Some(json!({"name": "github.list_issues"})));
        let resp = handle_request(&state, &req);
        assert!(resp.is_error());
        let error = resp.error.as_ref().unwrap();
        assert_eq!(error.code(), INTERNAL_ERROR);
        let data = error.data.as_ref().unwrap();
        assert_eq!(data["tool"], "github.list_issues");
        assert!(data["arguments"].is_null());
    }

    #[test]
    fn handle_tools_call_accepts_project_wildcard_supported_zone() {
        let state = McpServerState::builder()
            .with_config(McpServerConfig::new().with_zone_filter("z:project:alpha"))
            .with_tool(sample_project_tool())
            .build();
        let req = make_request(
            "tools/call",
            Some(json!({
                "name": "github.project_issue",
                "arguments": {"project": "alpha"},
                "capabilityToken": sample_token("z:project:alpha"),
            })),
        );
        let resp = handle_request(&state, &req);
        assert!(resp.is_error());
        let error = resp.error.as_ref().unwrap();
        assert_eq!(error.code(), INTERNAL_ERROR);
        assert!(error.message().contains("transport-bound tool handler"));
    }

    #[test]
    fn handle_tools_call_returns_zone_violation_when_tool_not_in_active_zone() {
        let state = McpServerState::builder()
            .with_config(McpServerConfig::new().with_zone_filter("z:work"))
            .with_tool(sample_private_tool())
            .build();
        let req = make_request(
            "tools/call",
            Some(json!({
                "name": "vault.get_secret",
                "arguments": {"path": "prod/api"},
                "capabilityToken": sample_token("z:work"),
            })),
        );
        let resp = handle_request(&state, &req);
        assert!(resp.is_error());
        let error = resp.error.as_ref().unwrap();
        assert_eq!(error.code(), INVALID_PARAMS);
        let data = error.data.as_ref().unwrap();
        assert_eq!(data["type"], "zone-violation");
        assert_eq!(data["zone_id"], "z:work");
        assert_eq!(data["reason"], "connector_not_in_zone");
        assert_eq!(data["available_zones"][0], "z:private");
    }

    #[test]
    fn handle_tools_call_zone_violation_reports_annotated_required_capability() {
        let state = McpServerState::builder()
            .with_config(McpServerConfig::new().with_zone_filter("z:work"))
            .with_tool(sample_private_tool().with_annotations(Some(
                export_tools::McpToolAnnotations {
                    risk_level: Some("low".to_owned()),
                    safety_tier: Some("safe".to_owned()),
                    idempotency: Some("strict".to_owned()),
                    capability: Some("vault.secret_read".to_owned()),
                    read_only: Some(true),
                    destructive: Some(false),
                },
            )))
            .build();
        let req = make_request(
            "tools/call",
            Some(json!({
                "name": "vault.get_secret",
                "arguments": {"path": "prod/api"},
                "capabilityToken": sample_token("z:work"),
            })),
        );
        let resp = handle_request(&state, &req);
        let error = resp
            .error
            .as_ref()
            .expect("zone violation should return an error");
        let data = error
            .data
            .as_ref()
            .expect("zone violation should include structured data");

        assert_eq!(data["type"], "zone-violation");
        assert_eq!(data["required_capability"], "vault.secret_read");
    }

    // ── handle_request: resources/list ──────────────────────────────

    #[test]
    fn handle_resources_list() {
        let state = sample_state();
        let req = make_request("resources/list", None);
        let resp = handle_request(&state, &req);
        assert!(!resp.is_error());
        let result = resp.result().unwrap();
        let resources = result["resources"].as_array().unwrap();
        assert_eq!(resources.len(), 1);
        assert_eq!(resources[0]["uri"], "resource://connector/github/health");
    }

    #[test]
    fn handle_resources_list_respects_zone_filter_for_derived_state() {
        let state = state_from_tools(
            [sample_tool(), sample_private_tool()],
            McpServerConfig::new().with_zone_filter("z:work"),
        );
        let req = make_request("resources/list", None);
        let resp = handle_request(&state, &req);
        let resources = resp.result().unwrap()["resources"].as_array().unwrap();
        let uris = resources
            .iter()
            .filter_map(|resource| resource["uri"].as_str())
            .collect::<Vec<_>>();

        assert!(uris.contains(&"resource://connector/github/health"));
        assert!(uris.contains(&"resource://connectors/status"));
        assert!(uris.iter().all(|uri| !uri.contains("/vault/")));
    }

    #[test]
    fn handle_resources_list_empty_when_disabled() {
        let config = McpServerConfig::new().without_resources();
        let state = McpServerState::builder()
            .with_config(config)
            .with_resource(sample_resource())
            .build();
        let req = make_request("resources/list", None);
        let resp = handle_request(&state, &req);
        let result = resp.result().unwrap();
        let resources = result["resources"].as_array().unwrap();
        assert!(resources.is_empty());
    }

    // ── handle_request: resources/read ──────────────────────────────

    #[test]
    fn handle_resources_read_success() {
        let state = sample_state();
        let req = make_request(
            "resources/read",
            Some(json!({"uri": "resource://connector/github/health"})),
        );
        let resp = handle_request(&state, &req);
        assert!(!resp.is_error());
        let result = resp.result().unwrap();
        let contents = result["contents"].as_array().unwrap();
        assert_eq!(contents.len(), 1);
        assert_eq!(contents[0]["mimeType"], "application/json");
    }

    #[test]
    fn handle_resources_read_health_reports_unknown_without_live_telemetry() {
        let state = state_from_tools([sample_live_tool()], McpServerConfig::default());
        let req = make_request(
            "resources/read",
            Some(json!({"uri": "resource://connector/github/health"})),
        );
        let resp = handle_request(&state, &req);
        let text = resp.result().unwrap()["contents"][0]["text"]
            .as_str()
            .expect("resource text should exist");
        let payload: Value = serde_json::from_str(text).expect("health payload should be valid");

        assert_eq!(payload["status"], "unknown");
        assert_eq!(payload["inventory"]["source"], "live_host_inventory");
        assert_eq!(payload["inventory"]["surface_state"], "live_serving");
    }

    #[test]
    fn health_resources_require_timestamped_observations_and_respect_zone_visibility() {
        let mut snapshot = observed_snapshot();
        let identity = snapshot.tools[0].execution_connector_id().to_owned();
        let request = make_request(
            "resources/read",
            Some(json!({"uri": "resource://connector/github/health"})),
        );
        let mut state =
            state_from_live_snapshot(snapshot.clone(), McpServerConfig::default()).unwrap();
        let health = resource_payload(&handle_request(&state, &request));
        assert_eq!(health["status"], "degraded");
        assert_eq!(health["health"]["reason"], "provider latency");
        assert_eq!(health["authoritative"], true);
        assert_eq!(health["runtime_connector_id"], identity);
        assert_eq!(health["version"], "1.0.0");
        assert_eq!(health["last_health_check"], "2026-12-02T12:00:00Z");
        assert_eq!(health["read_provenance"]["truth_source"], "host-backed");

        state.config.zone_filter = Some("z:private".to_owned());
        assert!(handle_request(&state, &request).is_error());

        let observation = snapshot.connector_telemetry.get_mut(&identity).unwrap();
        observation.health = ConnectorHealth::Healthy;
        observation.last_health_check = None;
        let state = state_from_live_snapshot(snapshot, McpServerConfig::default()).unwrap();
        let unknown = resource_payload(&handle_request(&state, &request));
        assert_eq!(unknown["status"], "unknown");
        assert_eq!(unknown["authoritative"], false);
        assert!(unknown["health"].is_null());
        assert!(unknown["last_health_check"].is_null());
    }

    #[test]
    fn live_snapshot_rejects_observations_from_other_identities_or_contracts() {
        for mismatch in ["identity", "version", "contract", "orphan"] {
            let mut snapshot = observed_snapshot();
            let identity = snapshot.tools[0].execution_connector_id().to_owned();
            match mismatch {
                "identity" => {
                    snapshot
                        .connector_telemetry
                        .get_mut(&identity)
                        .unwrap()
                        .runtime_connector_id = "fcp.github:utility:2.0.0".to_owned();
                }
                "version" => {
                    snapshot
                        .connector_telemetry
                        .get_mut(&identity)
                        .unwrap()
                        .version = semver::Version::new(2, 0, 0);
                }
                "contract" => snapshot.tools[0].live_contract_digest = Some([9; 32]),
                "orphan" => snapshot.tools.clear(),
                _ => unreachable!(),
            }
            assert!(state_from_live_snapshot(snapshot, McpServerConfig::default()).is_err());
        }
    }

    #[test]
    fn rate_resources_distinguish_declarations_from_usage_and_hide_unexposed_operations() {
        let mut snapshot = observed_snapshot();
        let identity = snapshot.tools[0].execution_connector_id().to_owned();
        let request = make_request(
            "resources/read",
            Some(json!({"uri": "resource://connector/github/rate-limits"})),
        );
        let absent =
            state_from_live_snapshot(snapshot.clone(), McpServerConfig::default()).unwrap();
        let unknown = resource_payload(&handle_request(&absent, &request));
        assert_eq!(unknown["declarations_status"], "unknown");
        assert!(unknown["declarations"].is_null());

        snapshot
            .connector_telemetry
            .get_mut(&identity)
            .unwrap()
            .rate_limits = Some(RateLimitDeclarations::default());
        let empty = state_from_live_snapshot(snapshot.clone(), McpServerConfig::default()).unwrap();
        let declared_empty = resource_payload(&handle_request(&empty, &request));
        assert_eq!(declared_empty["declarations_status"], "known");
        assert_eq!(declared_empty["declarations"]["limits"], json!([]));
        assert_eq!(declared_empty["usage_status"], "unknown");
        assert_eq!(declared_empty["authoritative"], false);

        let hidden = risk_annotated_tool("github.delete_repo", "high")
            .with_runtime_connector_id(identity.clone())
            .with_live_connector_version(semver::Version::new(1, 0, 0))
            .with_live_contract_digest([2; 32]);
        let observation = snapshot.connector_telemetry.get_mut(&identity).unwrap();
        observation
            .tool_contracts
            .insert(hidden.operation_id.clone(), [2; 32]);
        let pool = |id: &str, scope: &str| {
            json!({
                "id": id, "description": id,
                "config": {"requests": 100, "window": {"secs": 60, "nanos": 0},
                    "burst": null, "unit": "requests"},
                "enforcement": "hard", "scope": scope,
            })
        };
        observation.rate_limits = Some(serde_json::from_value(json!({
            "limits": [pool("read", "credential"), pool("write", "instance"), pool("shared", "global")],
            "tool_pool_map": {"list_issues": ["read"], "delete_repo": ["write"]},
        })).unwrap());
        snapshot.tools.push(hidden);
        let state = state_from_live_snapshot(snapshot, McpServerConfig::new().with_risk_max("low"))
            .unwrap();
        let payload = resource_payload(&handle_request(&state, &request));
        assert_eq!(payload["declarations_authoritative"], true);
        assert_eq!(payload["usage_status"], "unknown");
        let limits = payload["declarations"]["limits"].as_array().unwrap();
        assert_eq!(limits.len(), 2);
        assert_eq!(limits[0]["id"], "read");
        assert_eq!(limits[0]["scope"], "credential");
        assert_eq!(limits[1]["scope"], "global");
        assert!(
            payload["declarations"]["tool_pool_map"]
                .get("delete_repo")
                .is_none()
        );
        for field in ["pools", "used", "remaining", "reset_at"] {
            assert!(payload.get(field).is_none());
        }
    }

    #[test]
    fn handle_resources_read_rate_limits_omit_unknown_pool_data_without_live_telemetry() {
        let state = state_from_tools([sample_live_tool()], McpServerConfig::default());
        let req = make_request(
            "resources/read",
            Some(json!({"uri": "resource://connector/github/rate-limits"})),
        );
        let resp = handle_request(&state, &req);
        let text = resp.result().unwrap()["contents"][0]["text"]
            .as_str()
            .expect("resource text should exist");
        let payload: Value =
            serde_json::from_str(text).expect("rate-limit payload should be valid");

        assert_eq!(payload["status"], "unknown");
        assert_eq!(payload["inventory"]["source"], "live_host_inventory");
        assert_eq!(payload["inventory"]["surface_state"], "live_serving");
        assert!(
            payload.get("pools").is_none(),
            "unknown rate-limit state must not fabricate an empty pools list"
        );
    }

    fn history_resource_payload(state: &McpServerState) -> Value {
        let request = make_request(
            "resources/read",
            Some(json!({"uri": "resource://connector/github/history"})),
        );
        let response = handle_request(state, &request);
        serde_json::from_str(
            response.result().unwrap()["contents"][0]["text"]
                .as_str()
                .unwrap(),
        )
        .unwrap()
    }

    fn append_mcp_history(
        store: &HistoryStore,
        id: &str,
        connector: &str,
        operation: &str,
        zone: Option<&str>,
    ) {
        let entry = serde_json::from_value(json!({
            "entry_id": id,
            "timestamp": "2026-11-24T20:00:00Z",
            "connector_id": connector,
            "operation_id": operation,
            "zone": zone,
            "input_hash": "input-hash",
            "input_summary": format!("input-{id}"),
            "output_summary": format!("output-{id}"),
            "status": "success",
            "latency_ms": 1,
        }))
        .unwrap();
        store.append(&entry).unwrap();
    }

    fn history_tool(operation: &str, risk: &str) -> McpToolDefinition {
        let mut tool = risk_annotated_tool(operation, risk)
            .with_runtime_connector_id("fcp.github")
            .with_live_contract_digest([1; 32]);
        tool.operation_id = operation.to_owned();
        tool
    }

    #[test]
    fn handle_resources_read_history_scopes_zone_identity_and_visible_operations() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("history.jsonl");
        let _history = crate::install_test_history_path(path.clone());
        let store = HistoryStore::new(path);
        append_mcp_history(
            &store,
            "allowed",
            "fcp.github",
            "github.list_issues",
            Some("z:work"),
        );
        for (id, connector, operation, zone) in [
            (
                "private",
                "fcp.github",
                "github.list_issues",
                Some("z:private"),
            ),
            ("unknown-zone", "fcp.github", "github.list_issues", None),
            (
                "high-risk",
                "fcp.github",
                "github.delete_repo",
                Some("z:work"),
            ),
            (
                "removed",
                "fcp.github",
                "github.old_operation",
                Some("z:work"),
            ),
            ("op-alias", "fcp.github", "list_issues", Some("z:work")),
            (
                "op-prefix",
                "fcp.github",
                "github.list_issues_extra",
                Some("z:work"),
            ),
            (
                "connector-alias",
                "github",
                "github.list_issues",
                Some("z:work"),
            ),
            (
                "connector-prefix",
                "fcp.github.v10",
                "github.list_issues",
                Some("z:work"),
            ),
        ] {
            append_mcp_history(&store, id, connector, operation, zone);
        }
        let state = state_from_tools(
            [
                history_tool("github.list_issues", "low"),
                history_tool("github.delete_repo", "high"),
            ],
            McpServerConfig::new()
                .with_zone_filter("z:work")
                .with_history_zone("z:work")
                .with_risk_max("low"),
        );
        let payload = history_resource_payload(&state);
        assert_eq!(payload["source"], "local-history-log");
        assert_eq!(payload["zone"], "z:work");
        assert_eq!(payload["entry_count"], 1);
        assert_eq!(payload["entries"][0]["entry_id"], "allowed");
        assert_eq!(payload["entries"][0]["input_summary"], "input-allowed");
        let encoded = payload.to_string();
        for excluded in [
            "private",
            "unknown-zone",
            "high-risk",
            "removed",
            "op-alias",
            "op-prefix",
            "connector-alias",
            "connector-prefix",
        ] {
            assert!(!encoded.contains(&format!("input-{excluded}")));
            assert!(!encoded.contains(&format!("output-{excluded}")));
        }
    }

    #[test]
    fn handle_resources_read_history_uses_effective_zone_without_inventory_filter() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("history.jsonl");
        let _history = crate::install_test_history_path(path.clone());
        let store = HistoryStore::new(path);
        for (id, zone) in [("work", "z:work"), ("private", "z:private")] {
            append_mcp_history(&store, id, "fcp.github", "github.list_issues", Some(zone));
        }
        let state = state_from_tools(
            [history_tool("github.list_issues", "low")],
            McpServerConfig::new().with_history_zone("z:private"),
        );
        assert!(state.config.zone_filter.is_none());
        let payload = history_resource_payload(&state);
        assert_eq!(payload["zone"], "z:private");
        assert_eq!(payload["entry_count"], 1);
        assert_eq!(payload["entries"][0]["entry_id"], "private");
    }

    #[test]
    fn handle_resources_read_history_refuses_unknown_or_conflicting_zone() {
        for config in [
            McpServerConfig::new(),
            McpServerConfig::new().with_history_zone("not-a-zone"),
            McpServerConfig::new()
                .with_zone_filter("z:work")
                .with_history_zone("z:private"),
        ] {
            let state = state_from_tools([history_tool("github.list_issues", "low")], config);
            let payload = history_resource_payload(&state);
            assert_eq!(payload["status"], "unavailable");
            assert!(payload.get("entries").is_none());
            assert!(payload.get("history_path").is_none());
        }
    }

    #[test]
    fn handle_resources_read_history_does_not_infer_runtime_identity_from_slug() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("history.jsonl");
        let _history = crate::install_test_history_path(path.clone());
        let store = HistoryStore::new(path);
        append_mcp_history(&store, "live", "fcp.github", "list_issues", Some("z:work"));
        let state = state_from_tools(
            [sample_tool()],
            McpServerConfig::new().with_zone_filter("z:work"),
        );
        let payload = history_resource_payload(&state);
        assert_eq!(payload["entry_count"], 0);
    }

    #[test]
    fn handle_resources_read_operations_include_tool_provenance() {
        let state = state_from_tools([sample_live_tool()], McpServerConfig::default());
        let req = make_request(
            "resources/read",
            Some(json!({"uri": "resource://connector/github/operations"})),
        );
        let resp = handle_request(&state, &req);
        let text = resp.result().unwrap()["contents"][0]["text"]
            .as_str()
            .expect("resource text should exist");
        let payload: Value =
            serde_json::from_str(text).expect("operations payload should be valid");

        assert_eq!(
            payload["operations"][0]["provenance"]["source"],
            "live_host_inventory"
        );
        assert_eq!(
            payload["operations"][0]["annotations"]["capability"],
            "github.read"
        );
        assert_eq!(payload["operations"][0]["supported_zones"][0], "z:work");
    }

    #[test]
    fn handle_resources_read_operations_from_derived_state() {
        let state = from_operations(&[DiscoveredOperationEntry::new(
            "github",
            "list_issues",
            "List issues",
            json!({"type": "object"}),
        )]);
        let req = make_request(
            "resources/read",
            Some(json!({"uri": "resource://connector/github/operations"})),
        );
        let resp = handle_request(&state, &req);
        assert!(!resp.is_error());
        let result = resp.result().unwrap();
        let rendered = result["contents"][0]["text"].as_str().unwrap();
        assert!(rendered.contains("\"operation_id\": \"list_issues\""));
    }

    #[test]
    fn handle_resources_read_missing_params() {
        let state = sample_state();
        let req = make_request("resources/read", None);
        let resp = handle_request(&state, &req);
        assert!(resp.is_error());
        assert_eq!(resp.error.as_ref().unwrap().code(), INVALID_PARAMS);
    }

    #[test]
    fn handle_resources_read_missing_uri() {
        let state = sample_state();
        let req = make_request("resources/read", Some(json!({})));
        let resp = handle_request(&state, &req);
        assert!(resp.is_error());
    }

    #[test]
    fn handle_resources_read_not_found() {
        let state = sample_state();
        let req = make_request("resources/read", Some(json!({"uri": "resource://missing"})));
        let resp = handle_request(&state, &req);
        assert!(resp.is_error());
        assert!(
            resp.error
                .as_ref()
                .unwrap()
                .message()
                .contains("Resource not found")
        );
    }

    #[test]
    fn handle_resources_read_honors_active_filters() {
        let state = state_from_tools(
            [sample_tool(), sample_private_tool()],
            McpServerConfig::new().with_zone_filter("z:work"),
        );
        let req = make_request(
            "resources/read",
            Some(json!({"uri": "resource://connector/vault/health"})),
        );
        let resp = handle_request(&state, &req);
        assert!(resp.is_error());
        assert!(
            resp.error
                .as_ref()
                .unwrap()
                .message()
                .contains("Resource not found")
        );
    }

    #[test]
    fn handle_resources_read_global_status_respects_connector_filter() {
        let state = state_from_tools(
            [sample_tool(), sample_private_tool()],
            McpServerConfig::new().with_connector_filter("github"),
        );
        let req = make_request(
            "resources/read",
            Some(json!({"uri": "resource://connectors/status"})),
        );
        let resp = handle_request(&state, &req);
        let text = resp.result().unwrap()["contents"][0]["text"]
            .as_str()
            .expect("resource text should exist");
        let payload: Value = serde_json::from_str(text).expect("status payload should be valid");

        assert_eq!(payload["connector_count"], 1);
        assert_eq!(payload["connectors"][0]["connector_id"], "github");
    }

    #[test]
    fn handle_resources_read_disabled() {
        let config = McpServerConfig::new().without_resources();
        let state = McpServerState::builder()
            .with_config(config)
            .with_resource(sample_resource())
            .build();
        let req = make_request(
            "resources/read",
            Some(json!({"uri": "resource://connector/github/health"})),
        );
        let resp = handle_request(&state, &req);
        assert!(resp.is_error());
        assert!(resp.error.as_ref().unwrap().message().contains("disabled"));
    }

    // ── handle_request: prompts/list ────────────────────────────────

    #[test]
    fn handle_prompts_list() {
        let state = sample_state();
        let req = make_request("prompts/list", None);
        let resp = handle_request(&state, &req);
        assert!(!resp.is_error());
        let result = resp.result().unwrap();
        let prompts = result["prompts"].as_array().unwrap();
        assert_eq!(prompts.len(), 1);
        assert_eq!(prompts[0]["name"], "how-to-use-github");
    }

    #[test]
    fn handle_prompts_list_includes_arguments() {
        let state = sample_state();
        let req = make_request("prompts/list", None);
        let resp = handle_request(&state, &req);
        let result = resp.result().unwrap();
        let args = result["prompts"][0]["arguments"].as_array().unwrap();
        assert_eq!(args.len(), 2);
        assert_eq!(args[0]["name"], "task");
        assert!(args[0]["required"].as_bool().unwrap());
        assert_eq!(args[1]["name"], "style");
        assert!(!args[1]["required"].as_bool().unwrap());
    }

    #[test]
    fn handle_prompts_list_respects_connector_filter_for_derived_state() {
        let state = state_from_tools(
            [sample_tool(), sample_private_tool()],
            McpServerConfig::new().with_connector_filter("github"),
        );
        let req = make_request("prompts/list", None);
        let resp = handle_request(&state, &req);
        let prompts = resp.result().unwrap()["prompts"].as_array().unwrap();
        let names = prompts
            .iter()
            .filter_map(|prompt| prompt["name"].as_str())
            .collect::<Vec<_>>();

        assert!(names.contains(&"prompt://connector/github/how-to-use"));
        assert!(names.iter().all(|name| !name.contains("/vault/")));
    }

    #[test]
    fn handle_prompts_list_empty_when_disabled() {
        let config = McpServerConfig::new().without_prompts();
        let state = McpServerState::builder()
            .with_config(config)
            .with_prompt(sample_prompt())
            .build();
        let req = make_request("prompts/list", None);
        let resp = handle_request(&state, &req);
        let result = resp.result().unwrap();
        let prompts = result["prompts"].as_array().unwrap();
        assert!(prompts.is_empty());
    }

    // ── handle_request: prompts/get ─────────────────────────────────

    #[test]
    fn handle_prompts_get_success() {
        let state = sample_state();
        let req = make_request("prompts/get", Some(json!({"name": "how-to-use-github"})));
        let resp = handle_request(&state, &req);
        assert!(!resp.is_error());
        let result = resp.result().unwrap();
        assert!(result["messages"].is_array());
        assert_eq!(result["messages"][0]["role"], "user");
    }

    #[test]
    fn handle_prompts_get_usage_guide_from_derived_state() {
        let state = from_operations(&[DiscoveredOperationEntry::new(
            "github",
            "list_issues",
            "List issues",
            json!({"type": "object"}),
        )]);
        let req = make_request(
            "prompts/get",
            Some(json!({"name": "prompt://connector/github/how-to-use"})),
        );
        let resp = handle_request(&state, &req);
        assert!(!resp.is_error());
        let result = resp.result().unwrap();
        let assistant = result["messages"][1]["content"]["text"].as_str().unwrap();
        assert!(assistant.contains("list_issues"));
        assert!(assistant.contains("fwc invoke github <operation>"));
    }

    #[test]
    fn handle_prompts_get_operation_example_from_derived_state() {
        let state = from_operations(&[DiscoveredOperationEntry::new(
            "github",
            "list_issues",
            "List issues",
            json!({
                "type": "object",
                "properties": {
                    "owner": { "type": "string" },
                    "repo": { "type": "string" }
                }
            }),
        )]);
        let req = make_request(
            "prompts/get",
            Some(json!({
                "name": "prompt://connector/github/op/list_issues/example",
                "arguments": { "format": "cli" }
            })),
        );
        let resp = handle_request(&state, &req);
        assert!(!resp.is_error());
        let result = resp.result().unwrap();
        let assistant = result["messages"][1]["content"]["text"].as_str().unwrap();
        assert!(assistant.contains("fwc invoke github list_issues"));
        assert!(assistant.contains("\"owner\": \"<string>\""));
    }

    #[test]
    fn handle_prompts_get_missing_params() {
        let state = sample_state();
        let req = make_request("prompts/get", None);
        let resp = handle_request(&state, &req);
        assert!(resp.is_error());
        assert_eq!(resp.error.as_ref().unwrap().code(), INVALID_PARAMS);
    }

    #[test]
    fn handle_prompts_get_missing_name() {
        let state = sample_state();
        let req = make_request("prompts/get", Some(json!({})));
        let resp = handle_request(&state, &req);
        assert!(resp.is_error());
    }

    #[test]
    fn handle_prompts_get_not_found() {
        let state = sample_state();
        let req = make_request("prompts/get", Some(json!({"name": "nonexistent"})));
        let resp = handle_request(&state, &req);
        assert!(resp.is_error());
        assert!(
            resp.error
                .as_ref()
                .unwrap()
                .message()
                .contains("Prompt not found")
        );
    }

    #[test]
    fn handle_prompts_get_honors_active_filters() {
        let state = state_from_tools(
            [sample_tool(), sample_private_tool()],
            McpServerConfig::new().with_zone_filter("z:work"),
        );
        let req = make_request(
            "prompts/get",
            Some(json!({"name": "prompt://connector/vault/how-to-use"})),
        );
        let resp = handle_request(&state, &req);
        assert!(resp.is_error());
        assert!(
            resp.error
                .as_ref()
                .unwrap()
                .message()
                .contains("Prompt not found")
        );
    }

    #[test]
    fn handle_prompts_get_disabled() {
        let config = McpServerConfig::new().without_prompts();
        let state = McpServerState::builder()
            .with_config(config)
            .with_prompt(sample_prompt())
            .build();
        let req = make_request("prompts/get", Some(json!({"name": "how-to-use-github"})));
        let resp = handle_request(&state, &req);
        assert!(resp.is_error());
        assert!(resp.error.as_ref().unwrap().message().contains("disabled"));
    }

    // ── handle_request: unknown method ──────────────────────────────

    #[test]
    fn handle_unknown_method() {
        let state = sample_state();
        let req = make_request("bogus/method", None);
        let resp = handle_request(&state, &req);
        assert!(resp.is_error());
        let err = resp.error.as_ref().unwrap();
        assert_eq!(err.code(), METHOD_NOT_FOUND);
        assert!(err.message().contains("bogus/method"));
    }

    #[test]
    fn handle_empty_method() {
        let state = sample_state();
        let req = make_request("", None);
        let resp = handle_request(&state, &req);
        assert!(resp.is_error());
        assert_eq!(resp.error.as_ref().unwrap().code(), METHOD_NOT_FOUND);
    }

    // ── handle_raw ──────────────────────────────────────────────────

    #[test]
    fn handle_raw_valid_request() {
        let state = sample_state();
        let raw = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
        let resp = handle_raw(&state, raw);
        assert!(!resp.is_error());
    }

    #[test]
    fn handle_raw_invalid_json() {
        let state = sample_state();
        let resp = handle_raw(&state, "not valid json");
        assert!(resp.is_error());
        assert_eq!(resp.error.as_ref().unwrap().code(), PARSE_ERROR);
    }

    #[test]
    fn handle_raw_missing_method() {
        let state = sample_state();
        let raw = r#"{"jsonrpc":"2.0","id":1}"#;
        let resp = handle_raw(&state, raw);
        assert!(resp.is_error());
        assert_eq!(resp.error.as_ref().unwrap().code(), INVALID_REQUEST);
    }

    #[test]
    fn handle_raw_invalid_jsonrpc_version() {
        let state = sample_state();
        let raw = r#"{"jsonrpc":"1.0","id":1,"method":"tools/list"}"#;
        let resp = handle_raw(&state, raw);
        assert!(resp.is_error());
        assert_eq!(resp.error.as_ref().unwrap().code(), INVALID_REQUEST);
    }

    #[test]
    fn handle_raw_rejects_structured_id() {
        let state = sample_state();
        let raw = r#"{"jsonrpc":"2.0","id":{"nested":true},"method":"tools/list"}"#;
        let resp = handle_raw(&state, raw);
        assert!(resp.is_error());
        assert_eq!(resp.id(), &Value::Null);
        assert_eq!(resp.error.as_ref().unwrap().code(), INVALID_REQUEST);
    }

    #[test]
    fn handle_raw_rejects_scalar_params() {
        let state = sample_state();
        let raw = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":"bad"}"#;
        let resp = handle_raw(&state, raw);
        assert!(resp.is_error());
        assert_eq!(resp.error.as_ref().unwrap().code(), INVALID_REQUEST);
    }

    // ── Request ID propagation ──────────────────────────────────────

    #[test]
    fn response_preserves_numeric_id() {
        let state = sample_state();
        let req = make_request("tools/list", None);
        let resp = handle_request(&state, &req);
        assert_eq!(resp.id, json!(1));
    }

    #[test]
    fn response_preserves_string_id() {
        let state = sample_state();
        let mut req = make_request("tools/list", None);
        req.id = Some(json!("abc-123"));
        let resp = handle_request(&state, &req);
        assert_eq!(resp.id, json!("abc-123"));
    }

    #[test]
    fn response_null_id_for_notification() {
        let state = sample_state();
        let mut req = make_request("notifications/initialized", None);
        req.id = None;
        let resp = handle_request(&state, &req);
        assert_eq!(resp.id, Value::Null);
    }

    // ── McpServerState default ──────────────────────────────────────

    #[test]
    fn server_state_default_is_empty() {
        let state = McpServerState::default();
        assert_eq!(state.tool_count(), 0);
        assert_eq!(state.resource_count(), 0);
        assert_eq!(state.prompt_count(), 0);
    }

    // ── Edge cases ──────────────────────────────────────────────────

    #[test]
    fn tools_call_with_null_arguments() {
        let state = sample_state();
        let req = make_request(
            "tools/call",
            Some(json!({"name": "github.list_issues", "arguments": null})),
        );
        let resp = handle_request(&state, &req);
        assert!(resp.is_error());
        let error = resp.error.as_ref().unwrap();
        assert_eq!(error.code(), INTERNAL_ERROR);
        let data = error.data.as_ref().unwrap();
        assert_eq!(data["tool"], "github.list_issues");
        assert!(data["arguments"].is_null());
    }

    #[test]
    fn multiple_tools_in_list() {
        let state = McpServerState::builder()
            .with_tool(McpToolDefinition::new("a.op1", "d1", json!({}), "a", "op1"))
            .with_tool(McpToolDefinition::new("b.op2", "d2", json!({}), "b", "op2"))
            .build();
        let req = make_request("tools/list", None);
        let resp = handle_request(&state, &req);
        let tools = resp.result().unwrap()["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 2);
    }

    #[test]
    fn multiple_resources_in_list() {
        let state = McpServerState::builder()
            .with_resource(McpResourceEntry::new(
                "resource://a",
                "A",
                "desc a",
                "application/json",
            ))
            .with_resource(McpResourceEntry::new(
                "resource://b",
                "B",
                "desc b",
                "text/plain",
            ))
            .build();
        let req = make_request("resources/list", None);
        let resp = handle_request(&state, &req);
        let resources = resp.result().unwrap()["resources"].as_array().unwrap();
        assert_eq!(resources.len(), 2);
    }

    #[test]
    fn multiple_prompts_in_list() {
        let state = McpServerState::builder()
            .with_prompt(McpPromptEntry::new("p1", "prompt 1"))
            .with_prompt(McpPromptEntry::new("p2", "prompt 2"))
            .build();
        let req = make_request("prompts/list", None);
        let resp = handle_request(&state, &req);
        let prompts = resp.result().unwrap()["prompts"].as_array().unwrap();
        assert_eq!(prompts.len(), 2);
    }

    #[test]
    fn response_jsonrpc_version() {
        let state = sample_state();
        let req = make_request("tools/list", None);
        let resp = handle_request(&state, &req);
        assert_eq!(resp.jsonrpc, "2.0");
    }

    #[test]
    fn error_response_jsonrpc_version() {
        let state = sample_state();
        let req = make_request("bogus", None);
        let resp = handle_request(&state, &req);
        assert_eq!(resp.jsonrpc, "2.0");
    }

    #[test]
    fn handle_raw_with_params() {
        let state = sample_state();
        let raw = r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"github.list_issues","arguments":{"owner":"x"}}}"#;
        let resp = handle_raw(&state, raw);
        assert!(resp.is_error());
        assert_eq!(resp.id, json!(5));
        let error = resp.error.as_ref().unwrap();
        assert_eq!(error.code(), INTERNAL_ERROR);
        let data = error.data.as_ref().unwrap();
        assert_eq!(data["tool"], "github.list_issues");
        assert_eq!(data["arguments"]["owner"], "x");
    }

    #[fcp_async_core::runtime::test]
    async fn stdio_transport_handles_initialize() {
        let output = drive_stdio_transport(
            sample_state(),
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\"}\n",
            |tool, id, _arguments| {
                JsonRpcResponse::success(
                    id,
                    json!({
                        "content": [{
                            "type": "text",
                            "text": format!("unexpected tool call: {}", tool.name()),
                        }],
                        "isError": true,
                    }),
                )
            },
        )
        .await;

        let response: JsonRpcResponse = serde_json::from_str(output.trim()).unwrap();
        assert_eq!(response.id(), &json!(1));
        assert_eq!(
            response.result().unwrap()["serverInfo"]["name"],
            Value::String("fwc".to_string())
        );
    }

    #[fcp_async_core::runtime::test]
    async fn stdio_transport_initialize_advertises_resources_and_prompts() {
        let output = drive_stdio_transport(
            derived_connector_state(),
            "{\"jsonrpc\":\"2.0\",\"id\":11,\"method\":\"initialize\"}\n",
            |tool, id, _arguments| {
                JsonRpcResponse::success(
                    id,
                    json!({
                        "content": [{
                            "type": "text",
                            "text": format!("unexpected tool call: {}", tool.name()),
                        }],
                        "isError": true,
                    }),
                )
            },
        )
        .await;

        let response: JsonRpcResponse = serde_json::from_str(output.trim()).unwrap();
        assert!(!response.is_error());
        let capabilities = &response.result().unwrap()["capabilities"];
        assert!(capabilities.get("tools").is_some());
        assert!(capabilities.get("resources").is_some());
        assert!(capabilities.get("prompts").is_some());
    }

    #[fcp_async_core::runtime::test]
    async fn stdio_transport_handles_tools_list() {
        let output = drive_stdio_transport(
            sample_state(),
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n",
            |tool, id, _arguments| {
                JsonRpcResponse::success(
                    id,
                    json!({
                        "content": [{
                            "type": "text",
                            "text": format!("unexpected tool call: {}", tool.name()),
                        }],
                        "isError": true,
                    }),
                )
            },
        )
        .await;

        let response: JsonRpcResponse = serde_json::from_str(output.trim()).unwrap();
        let tools = response.result().unwrap()["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0]["name"], "github.list_issues");
        assert!(tools[0]["inputSchema"].is_object());
    }

    #[fcp_async_core::runtime::test]
    async fn stdio_transport_handles_resources_list_from_derived_state() {
        let output = drive_stdio_transport(
            derived_connector_state(),
            "{\"jsonrpc\":\"2.0\",\"id\":12,\"method\":\"resources/list\"}\n",
            |tool, id, _arguments| {
                JsonRpcResponse::success(
                    id,
                    json!({
                        "content": [{
                            "type": "text",
                            "text": format!("unexpected tool call: {}", tool.name()),
                        }],
                        "isError": true,
                    }),
                )
            },
        )
        .await;

        let response: JsonRpcResponse = serde_json::from_str(output.trim()).unwrap();
        assert!(!response.is_error());
        let resources = response.result().unwrap()["resources"].as_array().unwrap();
        assert_eq!(resources.len(), 5);
        let uris = resources
            .iter()
            .filter_map(|resource| resource["uri"].as_str())
            .collect::<Vec<_>>();
        assert!(uris.contains(&"resource://connector/github/health"));
        assert!(uris.contains(&"resource://connector/github/rate-limits"));
        assert!(uris.contains(&"resource://connector/github/operations"));
        assert!(uris.contains(&"resource://connector/github/history"));
        assert!(uris.contains(&"resource://connectors/status"));
    }

    #[fcp_async_core::runtime::test]
    async fn stdio_transport_handles_resources_read_from_derived_state() {
        let output = drive_stdio_transport(
            derived_connector_state(),
            "{\"jsonrpc\":\"2.0\",\"id\":13,\"method\":\"resources/read\",\"params\":{\"uri\":\"resource://connector/github/operations\"}}\n",
            |tool, id, _arguments| {
                JsonRpcResponse::success(
                    id,
                    json!({
                        "content": [{
                            "type": "text",
                            "text": format!("unexpected tool call: {}", tool.name()),
                        }],
                        "isError": true,
                    }),
                )
            },
        )
        .await;

        let response: JsonRpcResponse = serde_json::from_str(output.trim()).unwrap();
        assert!(!response.is_error());
        let text = response.result().unwrap()["contents"][0]["text"]
            .as_str()
            .expect("resource contents should include rendered text");
        let payload: Value = serde_json::from_str(text).expect("resource payload should be JSON");
        assert_eq!(payload["connector_id"], "github");
        assert_eq!(payload["operation_count"], 2);
        let operations = payload["operations"]
            .as_array()
            .expect("operations resource should render an operations array");
        assert_eq!(operations.len(), 2);
        assert!(
            operations
                .iter()
                .all(|operation| operation["connector_id"] == "github")
        );
        assert!(
            operations
                .iter()
                .any(|operation| operation["operation_id"] == "list_issues")
        );
        assert!(
            operations
                .iter()
                .any(|operation| operation["operation_id"] == "create_issue")
        );
    }

    #[fcp_async_core::runtime::test]
    async fn stdio_transport_handles_prompts_list_from_derived_state() {
        let output = drive_stdio_transport(
            derived_connector_state(),
            "{\"jsonrpc\":\"2.0\",\"id\":14,\"method\":\"prompts/list\"}\n",
            |tool, id, _arguments| {
                JsonRpcResponse::success(
                    id,
                    json!({
                        "content": [{
                            "type": "text",
                            "text": format!("unexpected tool call: {}", tool.name()),
                        }],
                        "isError": true,
                    }),
                )
            },
        )
        .await;

        let response: JsonRpcResponse = serde_json::from_str(output.trim()).unwrap();
        assert!(!response.is_error());
        let prompts = response.result().unwrap()["prompts"].as_array().unwrap();
        assert_eq!(prompts.len(), 4);
        let names = prompts
            .iter()
            .filter_map(|prompt| prompt["name"].as_str())
            .collect::<Vec<_>>();
        assert!(names.contains(&"prompt://connector/github/how-to-use"));
        assert!(names.contains(&"prompt://connector/github/troubleshoot"));
        assert!(names.contains(&"prompt://connector/github/op/list_issues/example"));
        assert!(names.contains(&"prompt://connector/github/op/create_issue/example"));
    }

    #[fcp_async_core::runtime::test]
    async fn stdio_transport_handles_prompts_get_from_derived_state() {
        let output = drive_stdio_transport(
            derived_connector_state(),
            "{\"jsonrpc\":\"2.0\",\"id\":15,\"method\":\"prompts/get\",\"params\":{\"name\":\"prompt://connector/github/op/create_issue/example\",\"arguments\":{\"format\":\"cli\"}}}\n",
            |tool, id, _arguments| {
                JsonRpcResponse::success(
                    id,
                    json!({
                        "content": [{
                            "type": "text",
                            "text": format!("unexpected tool call: {}", tool.name()),
                        }],
                        "isError": true,
                    }),
                )
            },
        )
        .await;

        let response: JsonRpcResponse = serde_json::from_str(output.trim()).unwrap();
        assert!(!response.is_error());
        let messages = response.result().unwrap()["messages"]
            .as_array()
            .expect("prompt response should include messages");
        assert_eq!(messages.len(), 2);
        assert_eq!(messages[0]["role"], "user");
        let assistant = messages[1]["content"]["text"]
            .as_str()
            .expect("assistant message should contain rendered text");
        assert!(assistant.contains("fwc invoke github create_issue"));
        assert!(assistant.contains("\"title\": \"<string>\""));
    }

    #[fcp_async_core::runtime::test]
    async fn stdio_transport_routes_tools_call_through_callback() {
        let output = drive_stdio_transport(
            sample_state(),
            "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"github.list_issues\",\"arguments\":{\"owner\":\"openai\",\"repo\":\"gpt\"}}}\n",
            |tool, id, arguments| {
                assert_eq!(tool.connector_id(), "github");
                assert_eq!(tool.operation_id(), "list_issues");
                assert_eq!(arguments["owner"], "openai");
                JsonRpcResponse::success(
                    id,
                    json!({
                        "content": [{
                            "type": "text",
                            "text": format!("planned {} {}", tool.connector_id(), tool.operation_id()),
                        }],
                        "isError": false,
                    }),
                )
            },
        )
        .await;

        let response: JsonRpcResponse = serde_json::from_str(output.trim()).unwrap();
        assert_eq!(
            response.result().unwrap()["content"][0]["text"],
            "planned github list_issues"
        );
    }

    #[fcp_async_core::runtime::test]
    async fn stdio_transport_ignores_idless_non_notification_requests() {
        let output = drive_stdio_transport(
            sample_state(),
            "{\"jsonrpc\":\"2.0\",\"method\":\"tools/list\"}\n",
            |tool, id, _arguments| {
                JsonRpcResponse::success(
                    id,
                    json!({
                        "content": [{
                            "type": "text",
                            "text": format!("unexpected tool call: {}", tool.name()),
                        }],
                        "isError": true,
                    }),
                )
            },
        )
        .await;

        assert!(output.is_empty());
    }

    #[fcp_async_core::runtime::test]
    async fn stdio_transport_does_not_invoke_tools_for_idless_calls() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };

        let calls = Arc::new(AtomicUsize::new(0));
        let seen_calls = Arc::clone(&calls);
        let output = drive_stdio_transport(
            sample_state(),
            "{\"jsonrpc\":\"2.0\",\"method\":\"tools/call\",\"params\":{\"name\":\"github.list_issues\",\"arguments\":{\"owner\":\"openai\",\"repo\":\"gpt\"}}}\n",
            move |_tool, id, _arguments| {
                seen_calls.fetch_add(1, Ordering::SeqCst);
                JsonRpcResponse::success(
                    id,
                    json!({
                        "content": [{
                            "type": "text",
                            "text": "unexpected tool execution",
                        }],
                        "isError": false,
                    }),
                )
            },
        )
        .await;

        assert!(output.is_empty());
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[fcp_async_core::runtime::test]
    async fn stdio_transport_rejects_zone_scoped_call_without_capability_token() {
        let output = drive_stdio_transport(
            McpServerState::builder()
                .with_config(McpServerConfig::new().with_zone_filter("z:work"))
                .with_tool(sample_tool())
                .build(),
            "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"github.list_issues\",\"arguments\":{\"owner\":\"openai\",\"repo\":\"gpt\"}}}\n",
            |tool, id, _arguments| {
                JsonRpcResponse::success(
                    id,
                    json!({
                        "content": [{
                            "type": "text",
                            "text": format!("unexpected tool call: {}", tool.name()),
                        }],
                        "isError": true,
                    }),
                )
            },
        )
        .await;

        let response: JsonRpcResponse = serde_json::from_str(output.trim()).unwrap();
        let error = response.error.as_ref().unwrap();
        assert_eq!(error.code(), INVALID_PARAMS);
        let data = error.data.as_ref().unwrap();
        assert_eq!(data["type"], "zone-violation");
        assert_eq!(data["reason"], "no_token");
        assert_eq!(data["zone_id"], "z:work");
    }

    #[fcp_async_core::runtime::test]
    async fn stdio_transport_allows_zone_scoped_call_with_valid_capability_token() {
        let output = drive_stdio_transport(
            McpServerState::builder()
                .with_config(McpServerConfig::new().with_zone_filter("z:work"))
                .with_tool(sample_tool())
                .build(),
            &format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"tools/call\",\"params\":{{\"name\":\"github.list_issues\",\"arguments\":{{\"owner\":\"openai\",\"repo\":\"gpt\"}},\"capabilityToken\":{}}}}}\n",
                sample_token("z:work")
            ),
            |tool, id, arguments| {
                assert_eq!(tool.connector_id(), "github");
                assert_eq!(tool.operation_id(), "list_issues");
                assert_eq!(arguments["repo"], "gpt");
                JsonRpcResponse::success(
                    id,
                    json!({
                        "content": [{
                            "type": "text",
                            "text": format!("zone-ok {}", tool.name()),
                        }],
                        "isError": false,
                    }),
                )
            },
        )
        .await;

        let response: JsonRpcResponse = serde_json::from_str(output.trim()).unwrap();
        assert_eq!(
            response.result().unwrap()["content"][0]["text"],
            "zone-ok github.list_issues"
        );
    }

    #[fcp_async_core::runtime::test]
    async fn stdio_transport_returns_parse_errors() {
        let output = drive_stdio_transport(sample_state(), "not valid json\n", |tool, id, _| {
            JsonRpcResponse::success(
                id,
                json!({
                    "content": [{
                        "type": "text",
                        "text": format!("unexpected tool call: {}", tool.name()),
                    }],
                    "isError": true,
                }),
            )
        })
        .await;

        let response: JsonRpcResponse = serde_json::from_str(output.trim()).unwrap();
        let error = response.error.unwrap();
        assert_eq!(error.code(), PARSE_ERROR);
        assert!(error.message().contains("Failed to parse request"));
    }

    #[fcp_async_core::runtime::test]
    async fn stdio_transport_exits_cleanly_on_eof() {
        let output = drive_stdio_transport(sample_state(), "", |tool, id, _| {
            JsonRpcResponse::success(
                id,
                json!({
                    "content": [{
                        "type": "text",
                        "text": format!("unexpected tool call: {}", tool.name()),
                    }],
                    "isError": true,
                }),
            )
        })
        .await;

        assert!(output.is_empty());
    }
}
