//! Notion REST API client.

use std::time::Duration;

use fcp_async_core::ExecutionContext;
use fcp_manifest::{Base64Bytes, HostEgressContext, HostEgressHttpHeader, HostEgressHttpRequest};
use fcp_prelude::{CredentialId, FcpError, FcpResult, InvokeRequest};
use fcp_sdk::migration::{
    AttemptOutcome, HostEgressProxyClient, HttpRetryConfig, RetryLoop, host_egress_context,
    transport_error_reached_service,
};
use fcp_sdk::{ConnectorRuntime, ConnectorRuntimeConfig};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use reqwest::{Client, StatusCode, header};
use tracing::debug;

use crate::{
    error::{NotionError, NotionResult},
    types::{ApiErrorResponse, Page, PageMarkdown, PaginatedResponse},
};

/// Default Notion API base URL.
pub const DEFAULT_API_URL: &str = "https://api.notion.com/v1";

/// Default Notion API version. Notion uses a date-based version header.
/// This can be overridden via the `config_override` parameter or
/// the `FCP_NOTION_API_VERSION` environment variable.
///
/// Verified against Notion's changes-by-version reference (latest version
/// `2026-03-11` as of March 25, 2026).
pub const DEFAULT_NOTION_VERSION: &str = "2026-03-11";
const MAX_PAGINATION_CURSOR_BYTES: usize = 512;

/// Upstream body limits from the Notion operation network constraints.
fn response_limit(operation: &str) -> usize {
    match operation {
        "notion.search" | "notion.query_database" | "notion.query_data_source" => 10 * 1024 * 1024,
        "notion.get_page_markdown" | "notion.append_page_markdown" => 10 * 1024 * 1024,
        "notion.get_block_children" | "notion.list_comments" => 5 * 1024 * 1024,
        _ => 1024 * 1024,
    }
}

/// Truncate a response body string to `max` characters at a safe UTF-8 boundary.
fn truncate_body(body: String, max: usize) -> String {
    if body.len() <= max {
        return body;
    }
    // Find the last char boundary at or before `max` bytes
    let end = body
        .char_indices()
        .map(|(i, _)| i)
        .take_while(|&i| i <= max)
        .last()
        .unwrap_or(0);
    format!("{}...[truncated]", &body[..end])
}

fn is_valid_notion_version(version: &str) -> bool {
    if version.len() != 10 {
        return false;
    }

    let bytes = version.as_bytes();
    if bytes[4] != b'-' || bytes[7] != b'-' {
        return false;
    }

    let year = version[0..4].parse::<u16>().ok();
    let month = version[5..7].parse::<u8>().ok();
    let day = version[8..10].parse::<u8>().ok();

    matches!((year, month, day), (Some(_), Some(1..=12), Some(1..=31)))
}

pub(crate) fn normalize_notion_version(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if !is_valid_notion_version(trimmed) {
        return None;
    }
    Some(trimmed.to_string())
}

/// Resolve the Notion API version to use: config override > env var > compiled default.
fn resolve_notion_version(config_override: Option<&str>) -> String {
    if let Some(version) = config_override.and_then(normalize_notion_version) {
        return version;
    }
    if let Ok(version) = std::env::var("FCP_NOTION_API_VERSION")
        && let Some(version) = normalize_notion_version(&version)
    {
        return version;
    }
    DEFAULT_NOTION_VERSION.to_string()
}

/// Characters that are NOT percent-encoded in a path segment.
const PATH_SEGMENT_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

/// Characters that are dangerous in URLs: path separators, query string
/// markers, fragment markers, percent signs (double-encoding), ampersands,
/// equals signs, and whitespace.
const FORBIDDEN_ID_CHARS: &[char] = &[
    '/', '\\', '?', '#', '&', '=', '%', ' ', '\t', '\n', '\r', '\0',
];

/// Validate a Notion object ID. Rejects empty strings and strings containing
/// URL-active characters (slashes, query markers, fragments, ampersands,
/// percent signs) that could allow URL injection or path traversal.
pub(crate) fn validate_notion_id(id: &str, label: &str) -> NotionResult<()> {
    if id.is_empty() {
        return Err(NotionError::Validation {
            message: format!("{label} must not be empty"),
        });
    }
    if matches!(id, "." | "..") || id.chars().any(|c| FORBIDDEN_ID_CHARS.contains(&c)) {
        return Err(NotionError::Validation {
            message: format!("{label} contains URL-unsafe characters: {id:?}"),
        });
    }
    Ok(())
}

pub(crate) fn validate_block_content(input: &serde_json::Value) -> NotionResult<()> {
    if input.get("archived").is_some() || input.get("in_trash").is_some() {
        return Err(NotionError::Validation {
            message: "update_block accepts block content only; use delete_block to trash a block"
                .into(),
        });
    }
    Ok(())
}

fn validate_pagination_cursor(cursor: &str, label: &str) -> NotionResult<()> {
    if cursor.is_empty() {
        return Err(NotionError::Validation {
            message: format!("{label} must not be empty"),
        });
    }
    if cursor.len() > MAX_PAGINATION_CURSOR_BYTES {
        return Err(NotionError::Validation {
            message: format!(
                "{label} exceeds maximum length of {MAX_PAGINATION_CURSOR_BYTES} bytes"
            ),
        });
    }
    if cursor.chars().any(char::is_control) {
        return Err(NotionError::Validation {
            message: format!("{label} contains control characters"),
        });
    }
    Ok(())
}

fn validate_page_size(page_size: Option<u64>) -> NotionResult<()> {
    if page_size.is_some_and(|size| !(1..=100).contains(&size)) {
        return Err(NotionError::Validation {
            message: "page_size must be between 1 and 100".into(),
        });
    }
    Ok(())
}

fn add_body_pagination(
    body: &mut serde_json::Value,
    start_cursor: Option<&str>,
    page_size: Option<u64>,
) -> NotionResult<()> {
    validate_page_size(page_size)?;
    if let Some(size) = page_size {
        body["page_size"] = size.into();
    }
    if let Some(cursor) = start_cursor {
        validate_pagination_cursor(cursor, "start_cursor")?;
        body["start_cursor"] = cursor.into();
    }
    Ok(())
}

fn parse_page(
    data: serde_json::Value,
    start_cursor: Option<&str>,
) -> NotionResult<PaginatedResponse> {
    let result: PaginatedResponse = serde_json::from_value(data)?;
    let valid_continuation = match result.next_cursor.as_deref() {
        Some(cursor) => {
            result.has_more
                && Some(cursor) != start_cursor
                && validate_pagination_cursor(cursor, "next_cursor").is_ok()
        }
        None => !result.has_more,
    };
    if result.object != "list" || !valid_continuation {
        return Err(NotionError::Api {
            message: "Notion returned an invalid result page or continuation cursor".into(),
            status_code: None,
        });
    }
    Ok(result)
}

fn confirmed_page_markdown(page_id: &str, data: serde_json::Value) -> NotionResult<PageMarkdown> {
    let page: PageMarkdown = serde_json::from_value(data)?;
    let same_id = page.id == page_id
        || uuid::Uuid::parse_str(page_id)
            .is_ok_and(|id| uuid::Uuid::parse_str(&page.id).ok() == Some(id));
    if page.object != "page_markdown" || !same_id {
        return Err(NotionError::Api {
            message: "Notion did not confirm the requested Markdown target".into(),
            status_code: None,
        });
    }
    Ok(page)
}

/// Percent-encode a value for safe inclusion in a URL path segment.
pub(crate) fn encode_path_segment(value: &str) -> String {
    utf8_percent_encode(value, PATH_SEGMENT_ENCODE_SET).to_string()
}

/// Authentication mode for the Notion connector.
#[derive(Clone)]
pub enum NotionAuth {
    /// Direct integration/OAuth token (Bearer auth).
    Token(String),
    /// Secretless mode – egress proxy injects credentials at runtime.
    CredentialId(CredentialId),
}

impl std::fmt::Debug for NotionAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NotionAuth").finish_non_exhaustive()
    }
}

impl NotionAuth {
    /// Human-readable label with secrets redacted.
    #[must_use]
    pub fn redacted_label(&self) -> &'static str {
        match self {
            Self::Token(_) => "token:****",
            Self::CredentialId(_) => "credential_id",
        }
    }

    /// Whether this auth mode is secretless (egress proxy).
    #[must_use]
    pub const fn is_secretless(&self) -> bool {
        matches!(self, Self::CredentialId(_))
    }
}

/// Notion REST API client.
#[derive(Clone)]
pub struct NotionClient {
    http: Client,
    api_url: String,
    notion_version: String,
    runtime: ConnectorRuntime,
    retry_config: HttpRetryConfig,
    credential_id: Option<CredentialId>,
    proxy: Option<HostEgressProxyClient>,
    authority: Option<HostEgressContext>,
    invocation_context: Option<ExecutionContext>,
}

impl std::fmt::Debug for NotionClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NotionClient").finish_non_exhaustive()
    }
}

impl NotionClient {
    /// Create a new Notion client with a direct integration token.
    pub fn new(token: &str) -> NotionResult<Self> {
        Self::new_with_auth(NotionAuth::Token(token.to_string()))
    }

    /// Create a new Notion client with specified auth and optional API version override.
    pub fn new_with_version(
        auth: NotionAuth,
        version_override: Option<&str>,
    ) -> NotionResult<Self> {
        Self::build(auth, version_override)
    }

    /// Create a new Notion client with the specified auth mode.
    pub fn new_with_auth(auth: NotionAuth) -> NotionResult<Self> {
        Self::build(auth, None)
    }

    fn build(auth: NotionAuth, version_override: Option<&str>) -> NotionResult<Self> {
        let notion_version = resolve_notion_version(version_override);
        let mut headers = header::HeaderMap::new();
        headers.insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
        headers.insert("Notion-Version", notion_version.parse().unwrap());

        let credential_id = match auth {
            NotionAuth::Token(token) => {
                headers.insert(
                    header::AUTHORIZATION,
                    format!("Bearer {token}")
                        .parse()
                        .map_err(|_| NotionError::Api {
                            message: "Invalid token value for header".into(),
                            status_code: None,
                        })?,
                );
                None
            }
            NotionAuth::CredentialId(id) => Some(id),
        };

        let http = Client::builder()
            .default_headers(headers)
            .user_agent("fcp-notion/0.1.0")
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(NotionError::Http)?;

        Ok(Self {
            http,
            api_url: DEFAULT_API_URL.to_string(),
            notion_version,
            runtime: ConnectorRuntime::new(
                ConnectorRuntimeConfig::default().with_request_timeout(Duration::from_secs(30)),
            ),
            retry_config: HttpRetryConfig {
                max_retries: 2,
                ..HttpRetryConfig::default()
            },
            credential_id,
            proxy: None,
            authority: None,
            invocation_context: None,
        })
    }

    pub(crate) fn configure_host_egress(&mut self, endpoint: Option<String>) -> FcpResult<()> {
        let mut config = ConnectorRuntimeConfig::default();
        if self.credential_id.is_some() {
            config = config.with_host_egress_proxy_url_from_env();
        }
        if let Some(endpoint) = endpoint {
            if self.credential_id.is_none() {
                return Err(FcpError::InvalidRequest {
                    code: 1003,
                    message: "Host credential injection requires credential_id authentication"
                        .into(),
                });
            }
            config = config.with_host_egress_proxy_url(endpoint);
        }
        self.proxy = config
            .host_egress_proxy_url
            .map(HostEgressProxyClient::new)
            .transpose()
            .map_err(|_| FcpError::InvalidRequest {
                code: 1003,
                message: "Invalid host egress proxy endpoint".into(),
            })?;
        Ok(())
    }

    pub(crate) fn has_proxy(&self) -> bool {
        self.proxy.is_some()
    }

    pub(crate) fn for_invocation(&self, request: &InvokeRequest) -> FcpResult<Self> {
        let mut client = self.clone();
        let timeout = Duration::from_millis(request.deadline_ms.unwrap_or(30_000).min(30_000));
        client.invocation_context = Some(self.runtime.request_context_with_timeout(timeout));
        if self.credential_id.is_some() {
            let proxy = self.proxy.clone().ok_or(FcpError::NotConfigured)?;
            let body_limit = response_limit(request.operation.as_str());
            // The bounded host envelope includes a base64 body and decision metadata.
            client.proxy = Some(
                proxy
                    .with_timeout(timeout)
                    .and_then(|proxy| proxy.with_max_response_bytes(body_limit * 4 / 3 + 64 * 1024))
                    .map_err(|_| FcpError::InvalidRequest {
                        code: 1003,
                        message: "Invalid Notion host egress limits".into(),
                    })?,
            );
            client.authority = Some(host_egress_context(request)?);
        }
        Ok(client)
    }

    /// Lightweight connectivity probe – search with no query.
    pub async fn health_check(&self) -> NotionResult<()> {
        let url = format!("{}/search", self.api_url);
        let body = serde_json::json!({ "page_size": 1 });
        // `/search` with no query — read-only POST.
        self.post(&url, Some(body), true).await?;
        Ok(())
    }

    /// Set a custom API URL (for testing).
    #[must_use]
    pub fn with_api_url(mut self, url: &str) -> Self {
        self.api_url = url.to_string();
        self
    }

    /// Set the maximum number of retries.
    #[must_use]
    pub fn with_retry_config(mut self, max_retries: u32) -> Self {
        self.retry_config.max_retries = max_retries;
        self
    }

    /// Trigger graceful shutdown of request contexts.
    pub fn shutdown(&self) {
        self.runtime.shutdown();
    }

    /// Get the Notion API version header used for requests.
    #[must_use]
    pub fn notion_version(&self) -> &str {
        &self.notion_version
    }

    // ── Page operations ───────────────────────────────────────────

    /// Create a page.
    pub async fn create_page(&self, body: serde_json::Value) -> NotionResult<Page> {
        // Public connections may omit the parent when calling the provider directly.
        if body.get("parent").is_some() {
            fcp_manifest::notion_parent::creation_parent("notion.create_page", &body)
                .map_err(|message| NotionError::Validation { message: message.into() })?;
        }
        let url = format!("{}/pages", self.api_url);
        // NOT replay-safe: POST /pages creates a page.
        let data = self.post(&url, Some(body), false).await?;
        Ok(serde_json::from_value(data)?)
    }

    /// Get a page by ID.
    pub async fn get_page(&self, page_id: &str) -> NotionResult<Page> {
        validate_notion_id(page_id, "page_id")?;
        let seg = encode_path_segment(page_id);
        let url = format!("{}/pages/{seg}", self.api_url);
        let data = self.get(&url).await?;
        Ok(serde_json::from_value(data)?)
    }

    /// Retrieve the block tree rooted at this ID as Notion-flavored Markdown (v2).
    pub async fn get_page_markdown(&self, page_id: &str) -> NotionResult<PageMarkdown> {
        validate_notion_id(page_id, "page_id")?;
        let segment = encode_path_segment(page_id);
        let url = format!(
            "{}/pages/{segment}/markdown?markdown_version=v2",
            self.api_url
        );
        confirmed_page_markdown(page_id, self.get(&url).await?)
    }

    /// Append Markdown to a page. Release only the receipt to the writer.
    pub async fn append_page_markdown(
        &self,
        page_id: &str,
        markdown: &str,
    ) -> NotionResult<serde_json::Value> {
        validate_notion_id(page_id, "page_id")?;
        if markdown.trim().is_empty() {
            return Err(NotionError::Validation {
                message: "markdown must contain text".into(),
            });
        }
        let segment = encode_path_segment(page_id);
        let url = format!("{}/pages/{segment}/markdown", self.api_url);
        let body = serde_json::json!({
            "type": "insert_content",
            "insert_content": { "content": markdown },
            "markdown_version": "v2",
        });
        let data = self.patch(&url, body, false).await.map_err(|error| match error {
            NotionError::HostEgress => NotionError::UnconfirmedWrite { status_code: None },
            NotionError::Api { status_code: status @ (None | Some(408)), .. } =>
                NotionError::UnconfirmedWrite { status_code: status },
            other => other.for_replay_safety(false),
        })?;
        let page = confirmed_page_markdown(page_id, data)
            .map_err(|_| NotionError::UnconfirmedWrite { status_code: None })?;
        Ok(serde_json::json!({ "page_id": page.id, "warnings": page.warnings }))
    }

    /// Update a page (PATCH properties).
    pub async fn update_page(&self, page_id: &str, body: serde_json::Value) -> NotionResult<Page> {
        validate_notion_id(page_id, "page_id")?;
        let seg = encode_path_segment(page_id);
        let url = format!("{}/pages/{seg}", self.api_url);
        let data = self.patch(&url, body, true).await?;
        Ok(serde_json::from_value(data)?)
    }

    fn trash_body(&self) -> serde_json::Value {
        if self.notion_version.as_str() >= "2026-03-11" {
            serde_json::json!({ "in_trash": true })
        } else {
            serde_json::json!({ "archived": true })
        }
    }

    /// Archive (soft-delete) a page.
    pub async fn delete_page(&self, page_id: &str) -> NotionResult<Page> {
        validate_notion_id(page_id, "page_id")?;
        let seg = encode_path_segment(page_id);
        let url = format!("{}/pages/{seg}", self.api_url);
        let body = self.trash_body();
        let data = self.patch(&url, body, true).await?;
        Ok(serde_json::from_value(data)?)
    }

    // ── Database operations ───────────────────────────────────────

    /// Query a database with optional filter and sorts.
    pub async fn query_database(
        &self,
        database_id: &str,
        filter: Option<serde_json::Value>,
        start_cursor: Option<&str>,
    ) -> NotionResult<PaginatedResponse> {
        self.query_database_page(database_id, filter, start_cursor, None)
            .await
    }

    pub async fn query_database_page(
        &self,
        database_id: &str,
        filter: Option<serde_json::Value>,
        start_cursor: Option<&str>,
        page_size: Option<u64>,
    ) -> NotionResult<PaginatedResponse> {
        validate_notion_id(database_id, "database_id")?;
        let seg = encode_path_segment(database_id);
        let url = format!("{}/databases/{seg}/query", self.api_url);
        let mut body = serde_json::json!({});
        if let Some(f) = filter {
            body["filter"] = f;
        }
        add_body_pagination(&mut body, start_cursor, page_size)?;
        // Read-only POST: Notion models database query this way.
        let data = self.post(&url, Some(body), true).await?;
        parse_page(data, start_cursor)
    }

    /// Data source endpoints were introduced by the 2025-09-03 API version.
    pub(crate) fn require_data_source_version(&self) -> NotionResult<()> {
        if self.notion_version.as_str() < "2025-09-03" {
            return Err(NotionError::Validation {
                message: "Data source operations require Notion-Version 2025-09-03 or newer".into(),
            });
        }
        Ok(())
    }

    /// Retrieve one explicitly selected data source, including its property schema.
    pub async fn get_data_source(&self, data_source_id: &str) -> NotionResult<serde_json::Value> {
        self.require_data_source_version()?;
        validate_notion_id(data_source_id, "data_source_id")?;
        let seg = encode_path_segment(data_source_id);
        let url = format!("{}/data_sources/{seg}", self.api_url);
        let data = self.get(&url).await?;
        if data["object"] != "data_source" || !data["id"].is_string() {
            return Err(NotionError::Api {
                message: "Notion returned an invalid data source".into(),
                status_code: None,
            });
        }
        Ok(data)
    }

    /// Patch a data source's property schema. A null entry removes a column.
    pub async fn update_data_source(
        &self,
        data_source_id: &str,
        properties: serde_json::Value,
    ) -> NotionResult<serde_json::Value> {
        validate_notion_id(data_source_id, "data_source_id")?;
        fcp_manifest::notion_database::validate_data_source_update(
            &properties,
            self.notion_version(),
        )
        .map_err(|message| NotionError::Validation {
            message: message.into(),
        })?;
        let segment = encode_path_segment(data_source_id);
        let url = format!("{}/data_sources/{segment}", self.api_url);
        // A rename addressed by property name may refer to a different column on replay.
        let source = self
            .patch(&url, serde_json::json!({"properties":properties}), false)
            .await?;
        let same_id = source["id"].as_str().is_some_and(|returned| {
            returned == data_source_id
                || uuid::Uuid::parse_str(returned)
                    .is_ok_and(|id| uuid::Uuid::parse_str(data_source_id).ok() == Some(id))
        });
        if source["object"] != "data_source" || !same_id {
            return Err(NotionError::UnconfirmedWrite { status_code: None });
        }
        Ok(source)
    }

    /// Query one page without following the provider's cursor implicitly.
    pub async fn query_data_source(
        &self,
        data_source_id: &str,
        filter: Option<&serde_json::Value>,
        sorts: Option<&[serde_json::Value]>,
        page_size: Option<u64>,
        start_cursor: Option<&str>,
    ) -> NotionResult<PaginatedResponse> {
        self.require_data_source_version()?;
        validate_notion_id(data_source_id, "data_source_id")?;
        let mut body = serde_json::json!({});
        if let Some(filter) = filter {
            if !filter.is_object() {
                return Err(NotionError::Validation {
                    message: "filter must be an object".into(),
                });
            }
            body["filter"] = filter.clone();
        }
        if let Some(sorts) = sorts {
            if !sorts.iter().all(serde_json::Value::is_object) {
                return Err(NotionError::Validation {
                    message: "sorts must contain objects".into(),
                });
            }
            body["sorts"] = serde_json::Value::Array(sorts.to_vec());
        }
        add_body_pagination(&mut body, start_cursor, page_size)?;
        let seg = encode_path_segment(data_source_id);
        let url = format!("{}/data_sources/{seg}/query", self.api_url);
        parse_page(self.post(&url, Some(body), true).await?, start_cursor)
    }

    /// Get a database by ID.
    pub async fn get_database(&self, database_id: &str) -> NotionResult<serde_json::Value> {
        validate_notion_id(database_id, "database_id")?;
        let seg = encode_path_segment(database_id);
        let url = format!("{}/databases/{seg}", self.api_url);
        self.get(&url).await
    }

    /// Create a database.
    pub async fn create_database(
        &self,
        body: serde_json::Value,
    ) -> NotionResult<serde_json::Value> {
        let url = format!("{}/databases", self.api_url);
        let body =
            fcp_manifest::notion_database::database_creation_body(body, self.notion_version())
                .map_err(|message| NotionError::Validation {
                    message: message.into(),
                })?;
        // NOT replay-safe: POST /databases creates a database.
        self.post(&url, Some(body), false).await
    }

    /// Update a database (PATCH title/properties/description).
    pub async fn update_database(
        &self,
        database_id: &str,
        body: serde_json::Value,
    ) -> NotionResult<serde_json::Value> {
        validate_notion_id(database_id, "database_id")?;
        fcp_manifest::notion_database::validate_database_update(&body, self.notion_version())
            .map_err(|message| NotionError::Validation {
                message: message.into(),
            })?;
        let seg = encode_path_segment(database_id);
        let url = format!("{}/databases/{seg}", self.api_url);
        self.patch(&url, body, true).await
    }

    // ── Search ────────────────────────────────────────────────────

    /// Search pages and databases.
    pub async fn search(
        &self,
        query: Option<&str>,
        filter: Option<serde_json::Value>,
    ) -> NotionResult<PaginatedResponse> {
        self.search_page(query, filter, None).await
    }

    /// Search from an optional continuation cursor returned by Notion.
    pub async fn search_page(
        &self,
        query: Option<&str>,
        filter: Option<serde_json::Value>,
        start_cursor: Option<&str>,
    ) -> NotionResult<PaginatedResponse> {
        self.search_page_with_size(query, filter, start_cursor, None)
            .await
    }

    pub async fn search_page_with_size(
        &self,
        query: Option<&str>,
        filter: Option<serde_json::Value>,
        start_cursor: Option<&str>,
        page_size: Option<u64>,
    ) -> NotionResult<PaginatedResponse> {
        let url = format!("{}/search", self.api_url);
        let mut body = serde_json::json!({});
        if let Some(q) = query {
            body["query"] = serde_json::Value::String(q.into());
        }
        if let Some(f) = filter {
            body["filter"] = f;
        }
        add_body_pagination(&mut body, start_cursor, page_size)?;
        // `/search` is a read-only POST.
        let data = self.post(&url, Some(body), true).await?;
        parse_page(data, start_cursor)
    }

    // ── Block operations ──────────────────────────────────────────

    /// Get child blocks of a block or page.
    pub async fn get_block_children(&self, block_id: &str) -> NotionResult<PaginatedResponse> {
        self.get_block_children_page(block_id, None).await
    }

    /// Get a page of children following an optional continuation cursor.
    pub async fn get_block_children_page(
        &self,
        block_id: &str,
        start_cursor: Option<&str>,
    ) -> NotionResult<PaginatedResponse> {
        self.get_block_children_page_with_size(block_id, start_cursor, None)
            .await
    }

    pub async fn get_block_children_page_with_size(
        &self,
        block_id: &str,
        start_cursor: Option<&str>,
        page_size: Option<u64>,
    ) -> NotionResult<PaginatedResponse> {
        validate_notion_id(block_id, "block_id")?;
        let seg = encode_path_segment(block_id);
        let url = format!("{}/blocks/{seg}/children", self.api_url);
        self.get_page_of_results(url, start_cursor, page_size).await
    }

    /// Get a single block by ID.
    pub async fn get_block(&self, block_id: &str) -> NotionResult<serde_json::Value> {
        validate_notion_id(block_id, "block_id")?;
        let seg = encode_path_segment(block_id);
        let url = format!("{}/blocks/{seg}", self.api_url);
        self.get(&url).await
    }

    /// Update a block's content.
    pub async fn update_block(
        &self,
        block_id: &str,
        body: serde_json::Value,
    ) -> NotionResult<serde_json::Value> {
        validate_notion_id(block_id, "block_id")?;
        let seg = encode_path_segment(block_id);
        let url = format!("{}/blocks/{seg}", self.api_url);
        validate_block_content(&body)?;
        self.patch(&url, body, true).await
    }

    /// Archive (soft-delete) a block.
    pub async fn delete_block(&self, block_id: &str) -> NotionResult<serde_json::Value> {
        validate_notion_id(block_id, "block_id")?;
        let seg = encode_path_segment(block_id);
        let url = format!("{}/blocks/{seg}", self.api_url);
        let body = self.trash_body();
        self.patch(&url, body, true).await
    }

    /// Append child blocks to a page or block.
    pub async fn append_blocks(
        &self,
        block_id: &str,
        children: serde_json::Value,
    ) -> NotionResult<PaginatedResponse> {
        validate_notion_id(block_id, "block_id")?;
        let seg = encode_path_segment(block_id);
        let url = format!("{}/blocks/{seg}/children", self.api_url);
        let body = serde_json::json!({ "children": children });
        // NOT replay-safe: PATCH /blocks/{id}/children APPENDS —
        // a PATCH that is not idempotent. Replaying adds the blocks twice.
        let data = self.patch(&url, body, false).await?;
        Ok(serde_json::from_value(data)?)
    }

    // ── Comment operations ────────────────────────────────────────

    /// Add a comment to a page.
    pub async fn add_comment(&self, body: serde_json::Value) -> NotionResult<serde_json::Value> {
        let url = format!("{}/comments", self.api_url);
        // NOT replay-safe: POST /comments creates a comment.
        self.post(&url, Some(body), false).await
    }

    /// List comments on a block or page.
    pub async fn list_comments(&self, block_id: &str) -> NotionResult<PaginatedResponse> {
        self.list_comments_page(block_id, None).await
    }

    /// List a page of comments following an optional continuation cursor.
    pub async fn list_comments_page(
        &self,
        block_id: &str,
        start_cursor: Option<&str>,
    ) -> NotionResult<PaginatedResponse> {
        self.list_comments_page_with_size(block_id, start_cursor, None)
            .await
    }

    pub async fn list_comments_page_with_size(
        &self,
        block_id: &str,
        start_cursor: Option<&str>,
        page_size: Option<u64>,
    ) -> NotionResult<PaginatedResponse> {
        validate_notion_id(block_id, "block_id")?;
        let encoded_id = utf8_percent_encode(block_id, PATH_SEGMENT_ENCODE_SET).to_string();
        let url = format!("{}/comments?block_id={encoded_id}", self.api_url);
        self.get_page_of_results(url, start_cursor, page_size).await
    }

    // ── HTTP helpers ──────────────────────────────────────────────

    async fn get_page_of_results(
        &self,
        mut url: String,
        cursor: Option<&str>,
        page_size: Option<u64>,
    ) -> NotionResult<PaginatedResponse> {
        validate_page_size(page_size)?;
        if let Some(cursor) = cursor {
            validate_pagination_cursor(cursor, "start_cursor")?;
            url.push(if url.contains('?') { '&' } else { '?' });
            url.push_str("start_cursor=");
            url.push_str(&encode_path_segment(cursor));
        }
        if let Some(size) = page_size {
            url.push(if url.contains('?') { '&' } else { '?' });
            url.push_str(&format!("page_size={size}"));
        }
        parse_page(self.get(&url).await?, cursor)
    }

    async fn get(&self, url: &str) -> NotionResult<serde_json::Value> {
        self.execute(|| self.http.get(url), true).await
    }

    /// POST with retry.
    ///
    /// `replay_safe` states whether repeating this request can duplicate a
    /// side effect (br-kxd3e). Notion has no idempotency key, and it models
    /// several READ-ONLY operations as POSTs (`/search`, `/databases/{id}/
    /// query`), so the verb decides nothing here in either direction.
    async fn post(
        &self,
        url: &str,
        body: Option<serde_json::Value>,
        replay_safe: bool,
    ) -> NotionResult<serde_json::Value> {
        self.execute(
            || {
                let mut req = self.http.post(url);
                if let Some(b) = &body {
                    req = req.json(b);
                }
                req
            },
            replay_safe,
        )
        .await
    }

    /// PATCH with retry.
    ///
    /// `replay_safe` is required rather than assumed: most Notion PATCHes set
    /// named properties and converge, but `PATCH /blocks/{id}/children`
    /// APPENDS, so replaying it adds the blocks a second time.
    async fn patch(
        &self,
        url: &str,
        body: serde_json::Value,
        replay_safe: bool,
    ) -> NotionResult<serde_json::Value> {
        self.execute(|| self.http.patch(url).json(&body), replay_safe)
            .await
    }

    async fn execute(
        &self,
        build_request: impl Fn() -> reqwest::RequestBuilder,
        replay_safe: bool,
    ) -> NotionResult<serde_json::Value> {
        if let Some(credential_id) = &self.credential_id {
            return self
                .host_request(credential_id, build_request().build()?, replay_safe)
                .await
                .map_err(|error| error.for_replay_safety(replay_safe));
        }
        let ctx = self
            .invocation_context
            .clone()
            .unwrap_or_else(|| self.runtime.request_context());
        let policy = self.retry_config.to_retry_policy();

        RetryLoop::execute(&ctx, &policy, |attempt| {
            let request = build_request();
            async move {
                debug!(attempt, "Notion API request");

                match request.send().await {
                    Ok(response) => {
                        let status = response.status();

                        if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
                            return AttemptOutcome::Terminal(NotionError::Unauthorized);
                        }

                        if status == StatusCode::NOT_FOUND {
                            let body = response.text().await.unwrap_or_default();
                            let body = truncate_body(body, 500);
                            return AttemptOutcome::Terminal(NotionError::NotFound {
                                resource: body,
                            });
                        }

                        if status == StatusCode::TOO_MANY_REQUESTS {
                            let retry_after_secs = response
                                .headers()
                                .get("retry-after")
                                .and_then(|v| v.to_str().ok())
                                .and_then(|v| v.parse::<u64>().ok());
                            let retry_after = retry_after_secs
                                .map_or(Duration::from_secs(60), Duration::from_secs);

                            return AttemptOutcome::Retryable {
                                error: NotionError::RateLimited {
                                    retry_after_ms: retry_after.as_millis() as u64,
                                },
                                retry_after: Some(retry_after),
                            };
                        }

                        if status.is_server_error() {
                            let body = response.text().await.unwrap_or_default();
                            let body = truncate_body(body, 500);
                            // br-kxd3e: a 5xx means Notion RECEIVED the
                            // request and may already have created the page,
                            // database, comment, or appended the blocks. The
                            // 429 arm above stays ahead of this one because a
                            // rate limit was refused WITHOUT executing.
                            return AttemptOutcome::retryable_if_replayable(
                                NotionError::Api {
                                    message: format!("Server error {status}: {body}"),
                                    status_code: Some(status.as_u16()),
                                },
                                None,
                                replay_safe,
                            );
                        }

                        if !status.is_success() {
                            let body = response.text().await.unwrap_or_default();
                            let body = truncate_body(body, 500);
                            let api_err: Option<ApiErrorResponse> =
                                serde_json::from_str(&body).ok();
                            let message = api_err
                                .as_ref()
                                .and_then(|e| e.message.clone())
                                .unwrap_or(format!("HTTP {status}: {body}"));
                            return AttemptOutcome::Terminal(NotionError::Api {
                                message,
                                status_code: Some(status.as_u16()),
                            });
                        }

                        match response.text().await {
                            Ok(body) => match serde_json::from_str::<serde_json::Value>(&body) {
                                Ok(data) => AttemptOutcome::Success(data),
                                Err(error) => AttemptOutcome::Terminal(NotionError::Json(error)),
                            },
                            // A body-read failure lands after the request was
                            // fully sent, so it is never proof of non-delivery.
                            Err(error) => AttemptOutcome::retryable_if_replayable(
                                NotionError::Http(error),
                                None,
                                replay_safe,
                            ),
                        }
                    }
                    // br-kxd3e: `is_timeout()` is the TOTAL request timeout and
                    // fires after the body was written; only a connect-phase
                    // failure proves Notion never saw the request.
                    Err(error) => {
                        let replayable = replay_safe || !transport_error_reached_service(&error);
                        AttemptOutcome::retryable_if_replayable(
                            NotionError::Http(error),
                            None,
                            replayable,
                        )
                    }
                }
            }
        })
        .await
        .map_err(|error| error.for_replay_safety(replay_safe))
    }

    async fn host_request(
        &self,
        credential_id: &CredentialId,
        request: reqwest::Request,
        replay_safe: bool,
    ) -> NotionResult<serde_json::Value> {
        let (Some(proxy), Some(authority), Some(ctx)) =
            (&self.proxy, &self.authority, &self.invocation_context)
        else {
            return Err(NotionError::Validation {
                message: "Credential-backed requests require an admitted host invocation".into(),
            });
        };
        let body = request
            .body()
            .map(|body| {
                body.as_bytes()
                    .map(|bytes| Base64Bytes::from_vec(bytes.to_vec()))
                    .ok_or_else(|| NotionError::Validation {
                        message: "Notion egress requires a buffered JSON body".into(),
                    })
            })
            .transpose()?;
        let envelope = HostEgressHttpRequest {
            context: authority.clone(),
            url: request.url().to_string(),
            method: request.method().to_string(),
            headers: vec![
                HostEgressHttpHeader {
                    name: "notion-version".into(),
                    value: self.notion_version.clone(),
                },
                HostEgressHttpHeader {
                    name: "content-type".into(),
                    value: "application/json".into(),
                },
                HostEgressHttpHeader {
                    name: "user-agent".into(),
                    value: "fcp-notion/0.1.0".into(),
                },
            ],
            body,
            credential_id: Some(credential_id.to_string()),
        };
        let retry_server_errors = replay_safe
            && (request.method() == reqwest::Method::GET
                || matches!(
                    authority.operation_id.as_str(),
                    "notion.search" | "notion.query_database" | "notion.query_data_source"
                ));
        let policy = self.retry_config.to_retry_policy();
        let envelope = &envelope;
        RetryLoop::execute(ctx, &policy, |_attempt| async move {
            let Ok(response) = proxy.http(envelope).await else {
                // The callback may have already submitted a write. Do not expose
                // an untrusted response body or retry an ambiguous transport failure.
                return AttemptOutcome::Terminal(NotionError::HostEgress);
            };
            let bytes = response.body.as_bytes();
            if bytes.len() > response_limit(&authority.operation_id) {
                return AttemptOutcome::Terminal(NotionError::HostEgress);
            }
            match response.status {
                200..=299 => match serde_json::from_slice(bytes) {
                    Ok(value) => AttemptOutcome::Success(value),
                    Err(error) => AttemptOutcome::Terminal(NotionError::Json(error)),
                },
                401 | 403 => AttemptOutcome::Terminal(NotionError::Unauthorized),
                404 => AttemptOutcome::Terminal(NotionError::NotFound {
                    resource: "Notion resource".into(),
                }),
                429 => {
                    let seconds = response
                        .headers
                        .iter()
                        .find(|header| header.name.eq_ignore_ascii_case("retry-after"))
                        .and_then(|header| header.value.parse::<u64>().ok())
                        .unwrap_or(60);
                    if !retry_server_errors {
                        // The host spent this dispatch's mutation permit. Preserve
                        // the provider's delay for the caller's next decision.
                        return AttemptOutcome::Terminal(NotionError::HostWriteRateLimited {
                            retry_after_ms: seconds.saturating_mul(1000),
                        });
                    }
                    AttemptOutcome::Retryable {
                        error: NotionError::RateLimited {
                            retry_after_ms: seconds.saturating_mul(1000),
                        },
                        retry_after: Some(Duration::from_secs(seconds)),
                    }
                }
                500..=599 if !retry_server_errors => {
                    AttemptOutcome::Terminal(NotionError::HostEgress)
                }
                status => AttemptOutcome::retryable_if_replayable(
                    NotionError::Api {
                        message: format!("Notion returned HTTP {status}"),
                        status_code: Some(status),
                    },
                    None,
                    retry_server_errors && (500..600).contains(&status),
                ),
            }
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn result_pages_reject_invalid_or_stalled_continuations() {
        use serde_json::json;

        for (has_more, next) in [
            (true, json!(null)),
            (true, json!("")),
            (true, json!("sent")),
            (true, json!("bad\ncursor")),
            (true, json!("x".repeat(513))),
            (false, json!("unexpected")),
        ] {
            assert!(
                parse_page(
                    json!({
                        "object":"list", "results":[], "has_more":has_more, "next_cursor":next
                    }),
                    Some("sent")
                )
                .is_err()
            );
        }
        assert!(
            parse_page(
                json!({
                    "object":"page", "results":[], "has_more":false, "next_cursor":null
                }),
                None
            )
            .is_err()
        );
        let legacy = parse_page(
            json!({"object":"list", "results":[], "has_more":false}),
            None,
        )
        .unwrap()
        .into_output();
        assert_eq!(
            legacy,
            json!({"results":[], "has_more":false, "next_cursor":null})
        );
        let complete = parse_page(json!({
            "object":"list", "results":[], "has_more":false, "request_status":{"type":"complete"}
        }), None).unwrap().into_output();
        assert_eq!(complete["request_status"], json!({"type":"complete"}));
    }

    #[fcp_async_core::runtime::test]
    async fn standalone_credential_reference_cannot_probe_the_provider() {
        let provider = wiremock::MockServer::start().await;
        let id = CredentialId::parse("550e8400-e29b-41d4-a716-446655440000").unwrap();
        let client = NotionClient::new_with_auth(NotionAuth::CredentialId(id))
            .unwrap()
            .with_api_url(&provider.uri());
        assert!(matches!(
            client.health_check().await,
            Err(NotionError::Validation { .. })
        ));
        assert!(provider.received_requests().await.unwrap().is_empty());
    }

    #[test]
    fn host_body_limits_match_the_operation_manifest() {
        let manifest =
            fcp_manifest::ConnectorManifest::parse_str(include_str!("../manifest.toml")).unwrap();
        for (operation, spec) in manifest.provides.operations {
            let declared = spec.network_constraints.unwrap().max_response_bytes;
            assert_eq!(
                response_limit(operation.as_str()) as u64,
                declared,
                "{operation}"
            );
        }
    }

    #[test]
    fn test_default_notion_version_value() {
        assert_eq!(DEFAULT_NOTION_VERSION, "2026-03-11");
    }

    #[test]
    fn test_normalize_notion_version_rejects_malformed_values() {
        assert_eq!(normalize_notion_version("2026-3-11"), None);
        assert_eq!(normalize_notion_version("2026/03/11"), None);
        assert_eq!(normalize_notion_version("2026-13-11"), None);
    }

    #[test]
    fn test_new_with_version_override() {
        let client = NotionClient::new_with_version(
            NotionAuth::Token("test-token".into()),
            Some("2025-09-03"),
        )
        .unwrap();
        assert_eq!(client.notion_version(), "2025-09-03");
    }

    // ─── URL injection prevention tests ──────────────────────────────

    #[test]
    fn test_validate_notion_id_valid_uuid() {
        assert!(validate_notion_id("a1b2c3d4-e5f6-7890-abcd-ef1234567890", "page_id").is_ok());
    }

    #[test]
    fn test_validate_notion_id_no_hyphens() {
        assert!(validate_notion_id("a1b2c3d4e5f67890abcdef1234567890", "page_id").is_ok());
    }

    #[test]
    fn test_validate_notion_id_short_name() {
        // Notion test IDs like "page-1", "block-1", "db-1" are valid
        assert!(validate_notion_id("page-1", "page_id").is_ok());
        assert!(validate_notion_id("block-1", "block_id").is_ok());
        assert!(validate_notion_id("db-1", "database_id").is_ok());
    }

    #[test]
    fn test_validate_notion_id_rejects_empty() {
        let result = validate_notion_id("", "page_id");
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            NotionError::Validation { .. }
        ));
    }

    #[test]
    fn test_validate_notion_id_rejects_slashes() {
        assert!(validate_notion_id(".", "block_id").is_err());
        assert!(validate_notion_id("..", "block_id").is_err());
        let result = validate_notion_id("../../etc/passwd", "block_id");
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            NotionError::Validation { .. }
        ));
    }

    #[test]
    fn test_validate_notion_id_rejects_query_injection() {
        let result = validate_notion_id("abc?admin=true", "block_id");
        assert!(result.is_err());
    }

    #[test]
    fn test_validate_notion_id_rejects_spaces() {
        let result = validate_notion_id("abc def", "block_id");
        assert!(result.is_err());
    }

    #[test]
    fn test_validate_notion_id_rejects_hash_fragment() {
        let result = validate_notion_id("abc#fragment", "block_id");
        assert!(result.is_err());
    }

    #[test]
    fn test_validate_notion_id_rejects_ampersand() {
        let result = validate_notion_id("abc&other=1", "block_id");
        assert!(result.is_err());
    }

    #[test]
    fn test_validate_notion_id_rejects_percent_encoding() {
        let result = validate_notion_id("abc%2F..%2Fetc", "page_id");
        assert!(result.is_err());
    }

    #[test]
    fn test_validate_notion_id_rejects_backslash() {
        let result = validate_notion_id("abc\\def", "page_id");
        assert!(result.is_err());
    }

    #[test]
    fn test_validate_notion_id_rejects_null_byte() {
        let result = validate_notion_id("abc\0def", "page_id");
        assert!(result.is_err());
    }

    #[test]
    fn test_encode_path_segment_safe_chars() {
        let encoded = encode_path_segment("a1b2c3d4-e5f6-7890");
        assert_eq!(encoded, "a1b2c3d4-e5f6-7890");
    }

    #[test]
    fn test_encode_path_segment_special_chars() {
        let encoded = encode_path_segment("abc?foo=bar&x=1");
        assert!(encoded.contains("%3F"));
        assert!(encoded.contains("%3D"));
        assert!(encoded.contains("%26"));
    }

    #[test]
    fn test_encode_path_segment_slash() {
        let encoded = encode_path_segment("../../etc");
        assert!(encoded.contains("%2F"));
        assert!(!encoded.contains('/'));
    }

    #[fcp_async_core::runtime::test]
    async fn test_get_page_rejects_path_traversal() {
        let client = NotionClient::new("test-token")
            .unwrap()
            .with_api_url("http://localhost:1234/v1");

        let result = client.get_page("../../admin").await;
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            NotionError::Validation { .. }
        ));
    }

    #[fcp_async_core::runtime::test]
    async fn test_get_block_rejects_query_injection() {
        let client = NotionClient::new("test-token")
            .unwrap()
            .with_api_url("http://localhost:1234/v1");

        let result = client.get_block("abc?admin=true").await;
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            NotionError::Validation { .. }
        ));
    }

    #[fcp_async_core::runtime::test]
    async fn test_list_comments_rejects_injection() {
        let client = NotionClient::new("test-token")
            .unwrap()
            .with_api_url("http://localhost:1234/v1");

        let result = client.list_comments("abc&admin=true").await;
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            NotionError::Validation { .. }
        ));
    }

    #[fcp_async_core::runtime::test]
    async fn test_query_database_rejects_empty_id() {
        let client = NotionClient::new("test-token")
            .unwrap()
            .with_api_url("http://localhost:1234/v1");

        let result = client.query_database("", None, None).await;
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            NotionError::Validation { .. }
        ));
    }

    #[fcp_async_core::runtime::test]
    async fn test_query_database_rejects_control_chars_in_cursor() {
        let client = NotionClient::new("test-token")
            .unwrap()
            .with_api_url("http://localhost:1234/v1");

        let result = client
            .query_database("db-1", None, Some("cursor\nnext"))
            .await;
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            NotionError::Validation { .. }
        ));
    }

    #[fcp_async_core::runtime::test]
    async fn test_query_database_rejects_oversized_cursor() {
        let client = NotionClient::new("test-token")
            .unwrap()
            .with_api_url("http://localhost:1234/v1");
        let cursor = "a".repeat(MAX_PAGINATION_CURSOR_BYTES + 1);

        let result = client
            .query_database("db-1", None, Some(cursor.as_str()))
            .await;
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            NotionError::Validation { .. }
        ));
    }

    #[test]
    fn test_error_is_retryable() {
        let err = NotionError::RateLimited {
            retry_after_ms: 1000,
        };
        assert!(err.is_retryable());

        let err = NotionError::Unauthorized;
        assert!(!err.is_retryable());

        let err = NotionError::Api {
            message: "Server error".into(),
            status_code: Some(500),
        };
        assert!(err.is_retryable());
    }
}
