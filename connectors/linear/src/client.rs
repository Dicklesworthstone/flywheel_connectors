//! Linear GraphQL API client.

use std::fmt;
use std::time::Duration;

pub use fcp_manifest::linear_graphql::PageRequest;

use fcp_async_core::ExecutionContext;
use fcp_core::{FcpError, FcpResult, InvokeRequest};
use fcp_manifest::{
    Base64Bytes, HostEgressContext, HostEgressHttpHeader, HostEgressHttpRequest,
    NetworkConstraints, linear_graphql,
};
use fcp_prelude::CredentialId;
use fcp_prelude::log_redaction::redact_url;
use fcp_sdk::migration::{
    AttemptOutcome, HostEgressProxyClient, HttpRetryConfig, RetryLoop, host_egress_context,
    transport_error_reached_service,
};
use fcp_sdk::{ConnectorRuntime, ConnectorRuntimeConfig};
use reqwest::{Client, StatusCode, header};
use tracing::debug;

use crate::{
    error::{LinearError, LinearResult},
    types::{
        CommentCreatePayload, Cycle, GraphQLRequest, GraphQLResponse, Issue, IssueCreatePayload,
        IssueUpdatePayload, Project, Team,
    },
};

/// Default Linear GraphQL API URL.
pub const DEFAULT_API_URL: &str = "https://api.linear.app/graphql";

/// Authentication mode for the Linear API.
#[derive(Clone)]
pub enum LinearAuth {
    /// Direct API key.
    ApiKey(String),
    /// Secretless credential reference (egress proxy injection).
    CredentialId(CredentialId),
}

impl LinearAuth {
    /// Render a redacted label suitable for logs/diagnostics.
    #[must_use]
    pub fn redacted_label(&self) -> String {
        match self {
            Self::ApiKey(_) => "api_key:redacted".to_string(),
            Self::CredentialId(id) => format!("credential_id:{id}"),
        }
    }

    /// Whether this auth mode requires egress proxy credential injection.
    #[must_use]
    pub const fn is_secretless(&self) -> bool {
        matches!(self, Self::CredentialId(_))
    }
}

impl fmt::Debug for LinearAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ApiKey(_) => f.debug_tuple("ApiKey").field(&"<redacted>").finish(),
            Self::CredentialId(id) => f.debug_tuple("CredentialId").field(id).finish(),
        }
    }
}

/// Linear GraphQL API client.
#[derive(Clone)]
pub struct LinearClient {
    http: Client,
    auth: LinearAuth,
    api_url: String,
    runtime: ConnectorRuntime,
    retry_config: HttpRetryConfig,
    proxy: Option<HostEgressProxyClient>,
    invocation: Option<HostInvocation>,
}

#[derive(Clone)]
struct HostInvocation {
    authority: HostEgressContext,
    deadline: ExecutionContext,
    response_limit: usize,
}

impl LinearClient {
    /// Create a new Linear client with a direct API key.
    pub fn new(api_key: &str) -> LinearResult<Self> {
        Self::new_with_auth(LinearAuth::ApiKey(api_key.to_string()))
    }

    /// Create a new Linear client with explicit auth mode.
    pub fn new_with_auth(auth: LinearAuth) -> LinearResult<Self> {
        let http = Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .user_agent("fcp-linear/0.1.0")
            .build()
            .map_err(LinearError::Http)?;

        Ok(Self {
            http,
            auth,
            api_url: DEFAULT_API_URL.to_string(),
            runtime: ConnectorRuntime::new(
                ConnectorRuntimeConfig::default().with_request_timeout(Duration::from_secs(30)),
            ),
            proxy: None,
            invocation: None,
            retry_config: HttpRetryConfig {
                max_retries: 2,
                ..HttpRetryConfig::default()
            },
        })
    }

    pub(crate) fn with_host_proxy(mut self, proxy: HostEgressProxyClient) -> Self {
        self.proxy = Some(proxy);
        self
    }

    pub(crate) fn has_host_proxy(&self) -> bool {
        self.proxy.is_some()
    }

    /// Only this private clone carries the admitted request's authority.
    pub(crate) fn for_host_invocation(
        &self,
        request: &InvokeRequest,
        constraints: &NetworkConstraints,
    ) -> FcpResult<Self> {
        let authority = host_egress_context(request)?;
        let proxy = self
            .proxy
            .as_ref()
            .ok_or_else(|| FcpError::InvalidRequest {
                code: 1003,
                message: "Linear credential_id requires a configured host egress callback".into(),
            })?;
        let timeout_ms = u64::from(constraints.total_timeout_ms);
        let timeout =
            Duration::from_millis(request.deadline_ms.unwrap_or(timeout_ms).min(timeout_ms));
        let response_limit =
            usize::try_from(constraints.max_response_bytes).map_err(|_| FcpError::Internal {
                message: "Linear manifest response limit cannot be represented".into(),
            })?;
        let mut client = self.clone();
        client.proxy = Some(
            proxy
                .clone()
                .with_timeout(timeout)
                .and_then(|proxy| {
                    proxy.with_max_response_bytes(response_limit.div_ceil(3) * 4 + 64 * 1024)
                })
                .map_err(|_| FcpError::InvalidRequest {
                    code: 1003,
                    message: "Invalid Linear host egress bounds".into(),
                })?,
        );
        client.invocation = Some(HostInvocation {
            authority,
            deadline: self.runtime.request_context_with_timeout(timeout),
            response_limit,
        });
        Ok(client)
    }

    fn new_entity_id(&self) -> String {
        self.invocation
            .as_ref()
            .and_then(|invoke| invoke.authority.invocation_permit.as_deref())
            .map_or_else(
                || uuid::Uuid::new_v4().to_string(),
                linear_graphql::mutation_id,
            )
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

    /// Get the auth mode.
    #[must_use]
    pub const fn auth(&self) -> &LinearAuth {
        &self.auth
    }

    /// Get the API URL.
    #[must_use]
    pub fn api_url(&self) -> &str {
        &self.api_url
    }

    /// Perform a safe, read-only health check by querying the viewer.
    ///
    /// Validates that the API key is valid and the Linear API is reachable
    /// without any side effects.
    pub async fn health_check(&self) -> LinearResult<()> {
        let query = r"query { viewer { id } }";
        let _data = self.execute_graphql(query, None, true).await?;
        Ok(())
    }

    fn parse_retry_after(headers: &header::HeaderMap) -> Option<Duration> {
        headers
            .get(header::RETRY_AFTER)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<u64>().ok())
            .map(Duration::from_secs)
    }

    // ── API Methods ──────────────────────────────────────────────

    /// Create a new issue.
    ///
    /// Supplies a stable client-generated UUID v4 `id` in `IssueCreateInput`
    /// before entering the retry loop (br-d018i). If a retry after a transient
    /// 5xx or dropped response hits Linear's duplicate-ID conflict because an
    /// earlier attempt already committed the issue, falls back to
    /// [`Self::get_issue`] with that UUID.
    pub async fn create_issue(
        &self,
        title: &str,
        team_id: &str,
        description: Option<&str>,
    ) -> LinearResult<Issue> {
        let issue_id = self.new_entity_id();
        let mut variables = serde_json::json!({
            "id": issue_id,
            "title": title,
            "teamId": team_id,
        });
        if let Some(desc) = description {
            variables.as_object_mut().unwrap().insert(
                "description".to_string(),
                serde_json::Value::String(desc.into()),
            );
        }

        let query = fcp_manifest::linear_graphql::CREATE_ISSUE;

        match self.execute_graphql(query, Some(variables), true).await {
            Ok(data) => {
                let payload: IssueCreatePayload =
                    serde_json::from_value(data["issueCreate"].clone())?;
                mutation_result(payload.success, payload.issue, "issueCreate")
            }
            Err(err) if !self.auth.is_secretless() && is_duplicate_entity_conflict(&err) => {
                self.get_issue(&issue_id).await
            }
            Err(err) => Err(err),
        }
    }

    /// Get an issue by ID.
    pub async fn get_issue(&self, issue_id: &str) -> LinearResult<Issue> {
        let query = fcp_manifest::linear_graphql::GET_ISSUE;

        let variables = serde_json::json!({ "id": issue_id });
        let data = self.execute_graphql(query, Some(variables), true).await?;

        if data.get("issue").is_some_and(serde_json::Value::is_null) {
            return Err(LinearError::NotFound {
                resource: format!("issue:{issue_id}"),
            });
        }

        Ok(serde_json::from_value(data["issue"].clone())?)
    }

    /// Update an issue.
    pub async fn update_issue(
        &self,
        issue_id: &str,
        title: Option<&str>,
        state_id: Option<&str>,
        description: Option<&str>,
    ) -> LinearResult<Issue> {
        let mut input = serde_json::Map::new();
        if let Some(t) = title {
            input.insert("title".into(), serde_json::Value::String(t.into()));
        }
        if let Some(s) = state_id {
            input.insert("stateId".into(), serde_json::Value::String(s.into()));
        }
        if let Some(d) = description {
            input.insert("description".into(), serde_json::Value::String(d.into()));
        }

        let query = fcp_manifest::linear_graphql::UPDATE_ISSUE;

        let variables = serde_json::json!({
            "id": issue_id,
            "input": serde_json::Value::Object(input),
        });

        // Replay-safe: `issueUpdate` sets named fields to named values, so
        // applying it twice converges on the same issue.
        let data = self.execute_graphql(query, Some(variables), true).await?;
        let payload: IssueUpdatePayload = serde_json::from_value(data["issueUpdate"].clone())?;

        mutation_result(payload.success, payload.issue, "issueUpdate")
    }

    /// Search issues by text query.
    pub async fn search_issues(&self, query_text: &str) -> LinearResult<Vec<Issue>> {
        Ok(self
            .search_issues_page(query_text, PageRequest::default())
            .await?
            .nodes)
    }

    /// Fetch one page and return the cursor for the next invocation.
    pub async fn search_issues_page(
        &self,
        query_text: &str,
        page: PageRequest<'_>,
    ) -> LinearResult<CollectionPage<Issue>> {
        let variables = page.variables(Some(("query", query_text)));
        let data = self
            .execute_graphql(linear_graphql::SEARCH_ISSUES, variables, true)
            .await?;
        connection_page(&data["searchIssues"], page)
    }

    /// List all teams.
    pub async fn list_teams(&self) -> LinearResult<Vec<Team>> {
        Ok(self.list_teams_page(PageRequest::default()).await?.nodes)
    }

    /// Fetch one page and return the cursor for the next invocation.
    pub async fn list_teams_page(
        &self,
        page: PageRequest<'_>,
    ) -> LinearResult<CollectionPage<Team>> {
        let variables = page.variables(None);
        let data = self
            .execute_graphql(linear_graphql::LIST_TEAMS, variables, true)
            .await?;
        connection_page(&data["teams"], page)
    }

    /// List cycles for a team.
    pub async fn list_cycles(&self, team_id: &str) -> LinearResult<Vec<Cycle>> {
        Ok(self
            .list_cycles_page(team_id, PageRequest::default())
            .await?
            .nodes)
    }

    /// Fetch one page and return the cursor for the next invocation.
    pub async fn list_cycles_page(
        &self,
        team_id: &str,
        page: PageRequest<'_>,
    ) -> LinearResult<CollectionPage<Cycle>> {
        let variables = page.variables(Some(("teamId", team_id)));
        let data = self
            .execute_graphql(linear_graphql::LIST_CYCLES, variables, true)
            .await?;
        if data.get("team").is_some_and(serde_json::Value::is_null) {
            return Err(LinearError::NotFound {
                resource: format!("team:{team_id}"),
            });
        }

        connection_page(&data["team"]["cycles"], page)
    }

    /// Add a comment to an issue.
    ///
    /// Supplies a stable client-generated UUID v4 `id` in `CommentCreateInput`
    /// before entering the retry loop so retries cannot create a second comment
    /// with a distinct UUID (br-d018i).
    pub async fn add_comment(
        &self,
        issue_id: &str,
        body: &str,
    ) -> LinearResult<crate::types::IssueComment> {
        let comment_id = self.new_entity_id();
        let query = fcp_manifest::linear_graphql::ADD_COMMENT;

        let variables = serde_json::json!({
            "id": comment_id,
            "issueId": issue_id,
            "body": body,
        });

        let data = self.execute_graphql(query, Some(variables), true).await?;
        let payload: CommentCreatePayload = serde_json::from_value(data["commentCreate"].clone())?;

        mutation_result(payload.success, payload.comment, "commentCreate")
    }

    /// List projects.
    pub async fn list_projects(&self) -> LinearResult<Vec<Project>> {
        Ok(self.list_projects_page(PageRequest::default()).await?.nodes)
    }

    /// Fetch one page and return the cursor for the next invocation.
    pub async fn list_projects_page(
        &self,
        page: PageRequest<'_>,
    ) -> LinearResult<CollectionPage<Project>> {
        let variables = page.variables(None);
        let data = self
            .execute_graphql(linear_graphql::LIST_PROJECTS, variables, true)
            .await?;
        connection_page(&data["projects"], page)
    }

    // ── Internal GraphQL helpers ─────────────────────────────────

    /// Execute a GraphQL document against Linear's single endpoint.
    ///
    /// `replay_safe` states whether repeating this document can duplicate a
    /// side effect (br-kxd3e / br-d018i). It is supplied per call because
    /// Linear speaks GraphQL over `POST /graphql`. `issueCreate` and
    /// `commentCreate` pass a client-generated UUID `id` in their GraphQL
    /// input before entering `RetryLoop`, making their retries idempotent.
    async fn execute_graphql(
        &self,
        query: &str,
        variables: Option<serde_json::Value>,
        replay_safe: bool,
    ) -> LinearResult<serde_json::Value> {
        let request = GraphQLRequest {
            query: query.to_string(),
            variables,
        };
        let LinearAuth::ApiKey(api_key) = &self.auth else {
            return self.host_graphql(&request).await;
        };
        let ctx = self.runtime.request_context();
        let retry_ctx = ctx.clone();
        let policy = self.retry_config.to_retry_policy();

        RetryLoop::execute(&ctx, &policy, |attempt| {
            let request = &request;
            let retry_ctx = retry_ctx.clone();
            async move {
                debug!(attempt, api_url = %redact_url(&self.api_url), "GraphQL request");

                let builder = self
                    .http
                    .post(&self.api_url)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, api_key);

                match builder.json(request).send().await {
                    Ok(response) => {
                        let status = response.status();

                        if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
                            return AttemptOutcome::Terminal(LinearError::Unauthorized);
                        }

                        if status == StatusCode::TOO_MANY_REQUESTS {
                            let retry_after = Self::parse_retry_after(response.headers())
                                .unwrap_or_else(|| {
                                    Duration::from_millis(self.retry_config.max_delay_ms)
                                });
                            let error = LinearError::RateLimited {
                                retry_after_ms: u64::try_from(retry_after.as_millis())
                                    .unwrap_or(u64::MAX),
                            };
                            let within_retry_budget = attempt < self.retry_config.max_retries;
                            let within_time_budget = match retry_ctx.remaining_budget() {
                                Some(budget) => retry_after <= budget,
                                None => true,
                            };

                            return if within_retry_budget && within_time_budget {
                                AttemptOutcome::Retryable {
                                    error,
                                    retry_after: Some(retry_after),
                                }
                            } else {
                                AttemptOutcome::Terminal(error)
                            };
                        }

                        if status.is_server_error() {
                            // br-kxd3e: a 5xx means Linear RECEIVED the
                            // document. For a mutation that means the issue or
                            // comment may already exist. The 429 arm above is
                            // deliberately ahead of this one: a rate limit was
                            // refused WITHOUT executing, so it stays retryable
                            // for mutations too.
                            return AttemptOutcome::retryable_if_replayable(
                                LinearError::Api {
                                    message: format!("Server error: {status}"),
                                    status_code: Some(status.as_u16()),
                                },
                                None,
                                replay_safe,
                            );
                        }

                        match response.text().await {
                            Ok(body) if !status.is_success() => {
                                AttemptOutcome::Terminal(LinearError::Api {
                                    message: format!("HTTP {status}: {body}"),
                                    status_code: Some(status.as_u16()),
                                })
                            }
                            Ok(body) => match graphql_data(body.as_bytes()) {
                                Ok(data) => AttemptOutcome::Success(data),
                                Err(error) => AttemptOutcome::Terminal(error),
                            },
                            // A body-read failure happens AFTER the request was
                            // fully sent, so it can never be proof of
                            // non-delivery.
                            Err(error) => AttemptOutcome::retryable_if_replayable(
                                LinearError::Http(error),
                                None,
                                replay_safe,
                            ),
                        }
                    }
                    // br-kxd3e: `is_timeout()` is the TOTAL request timeout and
                    // fires after the body was written; only a connect-phase
                    // failure proves Linear never saw the document.
                    Err(error) => {
                        let replayable = replay_safe || !transport_error_reached_service(&error);
                        AttemptOutcome::retryable_if_replayable(
                            LinearError::Http(error),
                            None,
                            replayable,
                        )
                    }
                }
            }
        })
        .await
    }

    async fn host_graphql(&self, document: &GraphQLRequest) -> LinearResult<serde_json::Value> {
        let (Some(proxy), Some(invocation), LinearAuth::CredentialId(id)) =
            (&self.proxy, &self.invocation, &self.auth)
        else {
            return Err(LinearError::HostEgress(
                "Linear requires an admitted host egress invocation",
            ));
        };
        let mutation = matches!(
            invocation.authority.operation_id.as_str(),
            "linear.create_issue" | "linear.update_issue" | "linear.add_comment"
        );
        let uncertain = || {
            if mutation {
                LinearError::HostEgress("Linear mutation outcome is unknown")
            } else {
                LinearError::HostEgress("Linear host egress response could not be verified")
            }
        };
        let request = HostEgressHttpRequest {
            context: invocation.authority.clone(),
            method: "POST".into(),
            url: self.api_url.clone(),
            headers: vec![HostEgressHttpHeader {
                name: "content-type".into(),
                value: "application/json".into(),
            }],
            body: Some(Base64Bytes::from_vec(serde_json::to_vec(document)?)),
            credential_id: Some(id.to_string()),
        };
        // A failed callback can conceal a completed mutation. Send exactly
        // once, discard untrusted host error text, and never fall back to HTTP.
        let response = invocation
            .deadline
            .run(proxy.http(&request))
            .await
            .map_err(|_| uncertain())?
            .map_err(|_| uncertain())?;
        let body = response.body.as_bytes();
        if body.len() > invocation.response_limit {
            return Err(uncertain());
        }
        match response.status {
            200..=299 => {
                graphql_data(body).map_err(|error| if mutation { uncertain() } else { error })
            }
            401 | 403 => Err(LinearError::Unauthorized),
            429 if !mutation => {
                let mut retry_after_ms = None;
                for header in &response.headers {
                    if header.name.eq_ignore_ascii_case("retry-after") {
                        let delay = header
                            .value
                            .trim()
                            .parse::<u64>()
                            .map_err(|_| {
                                LinearError::HostEgress("Unusable Linear Retry-After header")
                            })?
                            .saturating_mul(1000);
                        retry_after_ms = Some(delay.max(retry_after_ms.unwrap_or(0)));
                    }
                }
                Err(LinearError::RateLimited {
                    retry_after_ms: retry_after_ms.unwrap_or(60_000),
                })
            }
            _ if mutation => Err(uncertain()),
            status => Err(LinearError::Api {
                message: format!("Linear returned HTTP {status}"),
                status_code: Some(status),
            }),
        }
    }
}

/// One Linear connection page. A continuation is present only when Linear has
/// more results and returned a usable cursor for them.
#[derive(Debug)]
pub struct CollectionPage<T> {
    pub nodes: Vec<T>,
    pub next_cursor: Option<String>,
}

fn connection_page<T: serde::de::DeserializeOwned>(
    connection: &serde_json::Value,
    request: PageRequest<'_>,
) -> LinearResult<CollectionPage<T>> {
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Connection<T> {
        nodes: Vec<T>,
        page_info: PageInfo,
    }
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct PageInfo {
        has_next_page: bool,
        end_cursor: Option<String>,
    }
    let invalid = || LinearError::Api {
        message: "Linear returned an invalid connection page".into(),
        status_code: None,
    };
    let Connection { nodes, page_info }: Connection<T> =
        serde::Deserialize::deserialize(connection).map_err(|_| invalid())?;
    if request
        .page_size()
        .is_some_and(|max| nodes.len() as u64 > max)
    {
        return Err(invalid());
    }
    let next_cursor = if page_info.has_next_page {
        let cursor = page_info.end_cursor.ok_or_else(invalid)?;
        if !PageRequest::valid_cursor(&cursor) || Some(cursor.as_str()) == request.start_cursor() {
            return Err(invalid());
        }
        Some(cursor)
    } else {
        None
    };
    Ok(CollectionPage { nodes, next_cursor })
}

fn mutation_result<T>(success: bool, entity: Option<T>, operation: &str) -> LinearResult<T> {
    if !success {
        return Err(LinearError::Api {
            message: format!("Linear reported {operation} failed"),
            status_code: None,
        });
    }
    entity.ok_or_else(|| LinearError::Api {
        message: format!("Linear {operation} returned no entity"),
        status_code: None,
    })
}

fn graphql_data(body: &[u8]) -> LinearResult<serde_json::Value> {
    let response: GraphQLResponse = serde_json::from_slice(body)?;
    if let Some(errors) = response.errors.filter(|errors| !errors.is_empty()) {
        return Err(LinearError::Api {
            message: errors
                .iter()
                .map(|error| error.message.as_str())
                .collect::<Vec<_>>()
                .join("; "),
            status_code: None,
        });
    }
    response.data.ok_or_else(|| LinearError::Api {
        message: "Empty response data".into(),
        status_code: None,
    })
}

fn is_duplicate_entity_conflict(err: &LinearError) -> bool {
    match err {
        LinearError::Api {
            message,
            status_code,
        } => {
            if *status_code == Some(409) {
                return true;
            }
            let lower = message.to_ascii_lowercase();
            lower.contains("already exists") || lower.contains("duplicate")
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_error_is_retryable() {
        let err = LinearError::RateLimited {
            retry_after_ms: 1000,
        };
        assert!(err.is_retryable());

        let err = LinearError::Unauthorized;
        assert!(!err.is_retryable());

        let err = LinearError::Api {
            message: "Server error".into(),
            status_code: Some(500),
        };
        assert!(err.is_retryable());
    }
}
