//! GitHub API client.

use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use std::time::Duration;

use bytes::Bytes;
use fcp_async_core::ExecutionContext;
use fcp_manifest::{Base64Bytes, HostEgressContext, HostEgressHttpHeader, HostEgressHttpRequest};
use fcp_prelude::{CredentialId, InvokeRequest};
use fcp_sdk::migration::{
    AttemptOutcome, HostEgressProxyClient, HttpRetryConfig, RetryLoop,
    transport_error_reached_service,
};
use fcp_sdk::{ConnectorRuntime, ConnectorRuntimeConfig};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use reqwest::{Client, RequestBuilder, Response, StatusCode};
use tracing::{debug, instrument};

use crate::{
    error::{GitHubError, GitHubResult},
    types::{
        ApiErrorResponse, CodeSearchItem, ConversationComment, CreateIssueRequest,
        CreatePullRequestRequest, Issue, IssueComment, IssueStateReceipt, MergePullRequestRequest,
        MergeResult, PageRequest, PullRequest, PullRequestFilters, Repository, RepositoryContent,
        RepositoryIssue, RepositoryPullRequest, SearchResults, WorkflowsResponse,
    },
};

/// Default API base URL.
pub const DEFAULT_BASE_URL: &str = "https://api.github.com";

const SET_ISSUE_STATE_MUTATION: &str =
    "mutation SetIssueState($id: ID!, $state: IssueState!) { updateIssue(input: {id: $id, state: $state}) { issue { id number state } } }";

// Keep these budgets aligned with manifest.toml. The host independently checks
// the manifest before dispatch; the connector also bounds decoded response data.
fn response_limit(operation: &str) -> usize {
    match operation {
        "github.search_issues"
        | "github.list_issues"
        | "github.list_issue_comments"
        | "github.list_pull_requests"
        | "github.search_repos"
        | "github.search_code"
        | "github.get_file_content" => 10 * 1024 * 1024,
        "github.list_workflows" => 5 * 1024 * 1024,
        _ => 1024 * 1024,
    }
}

fn operation_timeout(operation: &str) -> Duration {
    match operation {
        "github.search_issues" | "github.search_repos" | "github.search_code" => {
            Duration::from_secs(60)
        }
        _ => Duration::from_secs(30),
    }
}

fn build_github_http_transport(builder: reqwest::ClientBuilder) -> GitHubResult<Client> {
    // Only the SDK may decide whether an operation is safe to replay.
    // Redirects can forward credentials or repeat a mutation
    // under a repository that was never authorized. Apply these restrictions
    // last, after all other transport settings.
    builder
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .no_proxy()
        .build()
        .map_err(GitHubError::Http)
}

/// Characters that are NOT percent-encoded when encoding a single path segment.
/// We keep alphanumerics, hyphens, underscores, dots, and tildes (RFC 3986 unreserved).
/// Slashes are NOT included — they delimit path segments.
const PATH_SEGMENT_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

/// Validate that a GitHub owner or repo name contains only safe characters
/// (alphanumeric, hyphens, dots, underscores). Returns an error on invalid input.
pub(crate) fn validate_owner_repo(value: &str, label: &str) -> GitHubResult<()> {
    if value.is_empty() || matches!(value, "." | "..") {
        return Err(GitHubError::ValidationError {
            message: format!("{label} must not be empty or a dot path segment"),
        });
    }
    if !value
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.' || c == '_')
    {
        return Err(GitHubError::ValidationError {
            message: format!(
                "{label} contains invalid characters (only alphanumeric, hyphens, dots, underscores allowed): {value:?}"
            ),
        });
    }
    Ok(())
}

/// Require a repository-relative path whose URL and capability namespaces agree.
/// The empty path selects the repository root. Percent signs are literal filename
/// bytes and are escaped again by `encode_path`, never decoded as input escapes.
pub(crate) fn validate_content_path(path: &str) -> GitHubResult<()> {
    if !path.is_empty()
        && (path
            .split('/')
            .any(|segment| segment.is_empty() || matches!(segment, "." | ".."))
            || path.contains('\\')
            || path.chars().any(char::is_control))
    {
        return Err(GitHubError::ValidationError {
            message: "path must be repository-relative without empty, dot, or parent segments, backslashes, or control characters".into(),
        });
    }
    Ok(())
}

/// A workflow selector is one ID or filename, never a relative URL path.
pub(crate) fn validate_workflow_id(workflow_id: &str) -> GitHubResult<()> {
    if workflow_id.is_empty()
        || matches!(workflow_id, "." | "..")
        || workflow_id.contains(['/', '\\'])
        || workflow_id.chars().any(char::is_control)
    {
        return Err(GitHubError::ValidationError {
            message: "workflow_id must be one nonempty workflow ID or filename".into(),
        });
    }
    Ok(())
}

/// Percent-encode a file path for use in a GitHub API URL.
/// Each segment between `/` separators is encoded individually, preserving the
/// path hierarchy. E.g. `"src/my file.rs"` → `"src/my%20file.rs"`.
fn encode_path(path: &str) -> String {
    path.split('/')
        .map(|segment| utf8_percent_encode(segment, PATH_SEGMENT_ENCODE_SET).to_string())
        .collect::<Vec<_>>()
        .join("/")
}

/// Authentication mode for the GitHub client.
#[derive(Clone)]
pub enum GitHubAuth {
    /// Direct credentials: personal access token or app token (Bearer auth).
    Token(String),
    /// Secretless credential injection via egress proxy.
    CredentialId(CredentialId),
}

impl std::fmt::Debug for GitHubAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Token(_) => f.debug_tuple("Token").field(&"[REDACTED]").finish(),
            Self::CredentialId(id) => f.debug_tuple("CredentialId").field(id).finish(),
        }
    }
}

impl GitHubAuth {
    /// Human-readable label with secrets redacted.
    #[must_use]
    pub const fn redacted_label(&self) -> &'static str {
        match self {
            Self::Token(_) => "token",
            Self::CredentialId(_) => "credential_id",
        }
    }

    /// Whether this auth mode is secretless (no raw credentials held).
    #[must_use]
    pub const fn is_secretless(&self) -> bool {
        matches!(self, Self::CredentialId(_))
    }
}

/// GitHub API client with retry logic and rate limit awareness.
#[derive(Clone)]
pub struct GitHubClient {
    client: Client,
    auth: GitHubAuth,
    base_url: String,
    runtime: ConnectorRuntime,
    retry_config: HttpRetryConfig,
    total_requests: Arc<AtomicU64>,
    proxy: Option<HostEgressProxyClient>,
    // Authority is bound to this invocation clone, never shared mutable state.
    invocation: Option<HostEgressContext>,
    invocation_context: Option<ExecutionContext>,
}

impl std::fmt::Debug for GitHubClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GitHubClient")
            .field("auth", &self.auth)
            .field("base_url", &self.base_url)
            .field("retry_config", &self.retry_config)
            .field("host_egress_proxy", &self.proxy.is_some())
            .finish_non_exhaustive()
    }
}

impl GitHubClient {
    /// Create a new GitHub client with a personal access token or app token.
    ///
    /// # Errors
    /// Returns [`GitHubError`] if the HTTP client cannot be constructed.
    pub fn new(token: impl Into<String>) -> GitHubResult<Self> {
        Self::new_with_auth(GitHubAuth::Token(token.into()))
    }

    /// Create a new GitHub client with the given auth mode.
    ///
    /// # Errors
    /// Returns [`GitHubError`] if the HTTP client cannot be constructed.
    pub fn new_with_auth(auth: GitHubAuth) -> GitHubResult<Self> {
        let client = build_github_http_transport(
            Client::builder()
                .timeout(Duration::from_secs(30))
                .user_agent("fcp-github/0.1.0"),
        )?;

        Ok(Self {
            client,
            auth,
            base_url: DEFAULT_BASE_URL.into(),
            runtime: ConnectorRuntime::new(
                ConnectorRuntimeConfig::default().with_request_timeout(Duration::from_secs(30)),
            ),
            retry_config: HttpRetryConfig {
                max_retries: 3,
                initial_delay_ms: 1000,
                max_delay_ms: 60_000,
                ..HttpRetryConfig::default()
            },
            total_requests: Arc::new(AtomicU64::new(0)),
            proxy: None,
            invocation: None,
            invocation_context: None,
        })
    }

    /// Authenticate an explicit direct-token client. Credential references can
    /// only travel in a host RPC envelope, never an unauthenticated fallback.
    fn apply_auth(&self, builder: RequestBuilder) -> GitHubResult<RequestBuilder> {
        match &self.auth {
            GitHubAuth::Token(token) => Ok(builder.bearer_auth(token)),
            GitHubAuth::CredentialId(_) => Err(GitHubError::ValidationError {
                message: "credential_id requires host-mediated HTTP transport".into(),
            }),
        }
    }

    /// Install the host callback used for secretless provider requests.
    ///
    /// # Errors
    /// Rejects mixing direct tokens and host credential injection.
    pub fn with_host_egress_proxy(mut self, proxy: HostEgressProxyClient) -> GitHubResult<Self> {
        if !self.auth.is_secretless() {
            return Err(GitHubError::ValidationError {
                message: "host egress requires credential_id authentication".into(),
            });
        }
        self.proxy = Some(proxy);
        self.invocation = None;
        self.invocation_context = None;
        Ok(self)
    }

    /// Whether secretless HTTP has a configured host callback. Connectivity and
    /// authorization are established only by a subsequent admitted invocation.
    #[must_use]
    pub fn has_host_egress_proxy(&self) -> bool {
        self.proxy.is_some()
    }

    /// Bind the original signed request and opaque host dispatch permit to one
    /// invocation. Cloning cannot replace authority on any concurrent request.
    ///
    /// # Errors
    /// Rejects missing callback/permit, malformed envelopes, or zero deadlines.
    pub fn for_invocation(&self, request: &InvokeRequest) -> GitHubResult<Self> {
        if request.r#type != "invoke" || request.id.0.is_empty() {
            return Err(GitHubError::ValidationError {
                message: "host egress requires a canonical invoke envelope".into(),
            });
        }
        request
            .validate_idempotency_key()
            .map_err(|_| GitHubError::ValidationError {
                message: "invalid invocation idempotency key".into(),
            })?;
        if request.deadline_ms == Some(0) {
            return Err(GitHubError::ValidationError {
                message: "invocation deadline must be positive".into(),
            });
        }
        let timeout = request.deadline_ms.map_or_else(
            || operation_timeout(request.operation.as_str()),
            |millis| {
                Duration::from_millis(millis).min(operation_timeout(request.operation.as_str()))
            },
        );
        let mut client = self.clone();
        client.invocation_context = Some(self.runtime.request_context_with_timeout(timeout));
        if self.auth.is_secretless() {
            let proxy = self
                .proxy
                .as_ref()
                .ok_or_else(|| GitHubError::ValidationError {
                    message: "credential_id requires a configured host egress proxy".into(),
                })?;
            // Base64 expansion plus the bounded attribution/header envelope.
            let proxy_limit = response_limit(request.operation.as_str()) * 4 / 3 + 64 * 1024;
            client.proxy = Some(
                proxy
                    .clone()
                    .with_timeout(timeout)
                    .and_then(|proxy| proxy.with_max_response_bytes(proxy_limit))
                    .map_err(|_| GitHubError::ValidationError {
                        message: "invalid host egress proxy bounds".into(),
                    })?,
            );
            client.invocation = Some(fcp_sdk::migration::host_egress_context(request).map_err(
                |error| GitHubError::ValidationError {
                    message: error.to_string(),
                },
            )?);
        }
        Ok(client)
    }

    /// Perform a health check by fetching the authenticated user.
    pub async fn health_check(&self) -> GitHubResult<serde_json::Value> {
        self.get("github.health", "/user").await
    }

    /// Set the base URL (for testing).
    #[must_use]
    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into();
        self
    }

    /// Set retry configuration.
    #[must_use]
    pub const fn with_retry_config(
        mut self,
        max_retries: u32,
        initial_delay_ms: u64,
        max_delay_ms: u64,
    ) -> Self {
        self.retry_config.max_retries = max_retries;
        self.retry_config.initial_delay_ms = initial_delay_ms;
        self.retry_config.max_delay_ms = max_delay_ms;
        self
    }

    /// Gracefully shut down the client, cancelling background contexts.
    pub fn shutdown(&self) {
        self.runtime.shutdown();
    }

    /// Get total requests made.
    #[must_use]
    pub fn total_requests(&self) -> u64 {
        self.total_requests.load(Ordering::Relaxed)
    }

    fn request_context(&self) -> ExecutionContext {
        self.invocation_context
            .as_ref()
            .map_or_else(|| self.runtime.request_context(), ExecutionContext::child)
    }

    // ── Issue operations ──────────────────────────────────────────

    /// Create an issue.
    ///
    /// # Errors
    /// Returns [`GitHubError`] if the API request fails or owner/repo are invalid.
    #[instrument(skip(self, req))]
    pub async fn create_issue(
        &self,
        owner: &str,
        repo: &str,
        req: &CreateIssueRequest,
    ) -> GitHubResult<Issue> {
        validate_owner_repo(owner, "owner")?;
        validate_owner_repo(repo, "repo")?;
        let collection = format!("/repos/{owner}/{repo}/issues");
        let created: CreatedResource<Issue> = self
            .post("github.create_issue", &collection, req)
            .await
            .map_err(unconfirmed_mutation)?;
        let issue = created.item;
        if created.pull_request.is_some()
            || !created_target_matches(
                &self.base_url,
                &collection,
                &created.url,
                issue.id,
                issue.number,
            )
            || !created_web_target_matches(
                &self.base_url,
                owner,
                repo,
                "issues",
                issue.number,
                &issue.html_url,
            )
            || issue.state != "open"
            || issue.title != req.title
            || req
                .body
                .as_deref()
                .is_some_and(|body| body != issue.body.as_deref().unwrap_or(""))
        {
            return Err(GitHubError::MutationOutcomeUnknown { status: None });
        }
        Ok(issue)
    }

    /// Post one conversation comment on an issue or pull request.
    ///
    /// # Errors
    /// Rejects invalid arguments before dispatch. An unconfirmed write is not replayable.
    pub async fn add_issue_comment(
        &self,
        owner: &str,
        repo: &str,
        issue_number: u32,
        body: &str,
    ) -> GitHubResult<IssueComment> {
        validate_owner_repo(owner, "owner")?;
        validate_owner_repo(repo, "repo")?;
        validate_comment_input(issue_number, body)?;
        let target = format!("/repos/{owner}/{repo}/issues/{issue_number}");
        let result = self
            .post::<_, IssueComment>(
                "github.add_issue_comment",
                &format!("{target}/comments"),
                &serde_json::json!({"body": body}),
            )
            .await;
        let comment = result.map_err(unconfirmed_mutation)?;
        let expected = format!("{}{target}", self.base_url);
        if comment.id == 0
            || comment.body != body
            || !comment.issue_url.eq_ignore_ascii_case(&expected)
        {
            return Err(GitHubError::MutationOutcomeUnknown { status: None });
        }
        Ok(comment)
    }

    /// Read one page of conversation comments for an issue or pull request.
    ///
    /// # Errors
    /// Rejects invalid selectors, unusable continuation metadata, and comments
    /// that do not belong to the requested conversation.
    pub async fn list_issue_comments(
        &self,
        owner: &str,
        repo: &str,
        issue_number: u32,
        pagination: PageRequest,
        after: Option<&str>,
    ) -> GitHubResult<(Vec<ConversationComment>, Option<u32>, Option<String>)> {
        validate_owner_repo(owner, "owner")?;
        validate_owner_repo(repo, "repo")?;
        validate_issue_number(issue_number)?;
        let PageRequest { page, per_page } = pagination.validate(false)?;
        let target = format!("/repos/{owner}/{repo}/issues/{issue_number}");
        let mut endpoint = format!("{target}/comments?page={page}&per_page={per_page}");
        append_issue_cursor(&mut endpoint, after)?;
        let (comments, links): (Vec<ConversationComment>, _) = self
            .get_with_links("github.list_issue_comments", &endpoint)
            .await?;
        let expected = format!("{}{target}", self.base_url);
        if comments.len() > per_page as usize
            || comments.iter().any(|entry| {
                entry.comment.id == 0 || !entry.comment.issue_url.eq_ignore_ascii_case(&expected)
            })
        {
            return Err(GitHubError::ValidationError {
                message: "GitHub returned an invalid comment page for this conversation".into(),
            });
        }
        let (next_page, next_after) = issue_continuation(&links, page, after)?;
        Ok((comments, next_page, next_after))
    }

    /// Close or reopen the specific Issue node named by the caller.
    ///
    /// # Errors
    /// Rejects malformed input or an unconfirmed provider receipt.
    pub async fn set_issue_state(
        &self,
        node_id: &str,
        state: &str,
    ) -> GitHubResult<IssueStateReceipt> {
        validate_issue_state_input(node_id, state)?;
        let expected = state.to_ascii_uppercase();
        let body = serde_json::json!({
            "query": SET_ISSUE_STATE_MUTATION,
            "variables": { "id": node_id, "state": expected },
        });
        let reply: serde_json::Value = self
            .post("github.set_issue_state", "/graphql", &body)
            .await
            .map_err(unconfirmed_mutation)?;
        let unknown = || GitHubError::MutationOutcomeUnknown { status: None };
        if reply.get("errors").is_some_and(|value| !value.as_array().is_some_and(Vec::is_empty)) {
            return Err(unknown());
        }
        let issue = reply.pointer("/data/updateIssue/issue").ok_or_else(unknown)?;
        if issue["id"].as_str() != Some(node_id) || issue["state"].as_str() != Some(expected.as_str()) {
            return Err(unknown());
        }
        let number = issue["number"]
            .as_u64()
            .and_then(|number| u32::try_from(number).ok())
            .filter(|number| *number != 0)
            .ok_or_else(unknown)?;
        Ok(IssueStateReceipt { node_id: node_id.to_owned(), number, state: state.to_owned() })
    }

    /// Get a single issue.
    ///
    /// # Errors
    /// Returns [`GitHubError`] if the API request fails or owner/repo are invalid.
    #[instrument(skip(self))]
    pub async fn get_issue(
        &self,
        owner: &str,
        repo: &str,
        issue_number: u32,
    ) -> GitHubResult<Issue> {
        validate_owner_repo(owner, "owner")?;
        validate_owner_repo(repo, "repo")?;
        self.get(
            "github.get_issue",
            &format!("/repos/{owner}/{repo}/issues/{issue_number}"),
        )
        .await
    }

    /// Fetch one repository page, excluding pull requests from the issue results.
    ///
    /// # Errors
    /// Rejects invalid selectors, responses and unusable continuation metadata.
    pub async fn list_issues(
        &self,
        owner: &str,
        repo: &str,
        state: &str,
        pagination: PageRequest,
        after: Option<&str>,
    ) -> GitHubResult<(Vec<RepositoryIssue>, Option<u32>, Option<String>)> {
        validate_owner_repo(owner, "owner")?;
        validate_owner_repo(repo, "repo")?;
        let PageRequest { page, per_page } = pagination.validate(false)?;
        validate_issue_state_filter(state)?;
        let mut endpoint =
            format!("/repos/{owner}/{repo}/issues?state={state}&page={page}&per_page={per_page}");
        append_issue_cursor(&mut endpoint, after)?;

        let (entries, links): (Vec<RepositoryIssue>, _) =
            self.get_with_links("github.list_issues", &endpoint).await?;
        let (next_page, next_after) = issue_continuation(&links, page, after)?;
        let issues = entries
            .into_iter()
            .filter(|entry| entry.pull_request.is_none())
            .collect();
        Ok((issues, next_page, next_after))
    }

    /// Search issues and pull requests.
    ///
    /// # Errors
    /// Returns [`GitHubError`] if the API request fails.
    #[instrument(skip(self))]
    pub async fn search_issues(
        &self,
        query: &str,
        pagination: PageRequest,
    ) -> GitHubResult<SearchResults<Issue>> {
        let PageRequest { page, per_page } = pagination.validate(true)?;
        let encoded = urlencoding::encode(query);
        self.get(
            "github.search_issues",
            &format!("/search/issues?q={encoded}&page={page}&per_page={per_page}"),
        )
        .await
    }

    // ── Pull Request operations ───────────────────────────────────

    /// Fetch a bounded page of repository pull requests, retaining head SHAs.
    ///
    /// # Errors
    /// Rejects invalid selectors, malformed entries and unusable continuations.
    pub async fn list_pull_requests(
        &self,
        owner: &str,
        repo: &str,
        filters: PullRequestFilters<'_>,
        pagination: PageRequest,
    ) -> GitHubResult<(Vec<RepositoryPullRequest>, Option<u32>, Option<String>)> {
        validate_owner_repo(owner, "owner")?;
        validate_owner_repo(repo, "repo")?;
        validate_pull_filters(filters)?;
        let PageRequest { page, per_page } = pagination.validate(false)?;
        let mut endpoint = format!(
            "/repos/{owner}/{repo}/pulls?state={}&page={page}&per_page={per_page}",
            filters.state
        );
        for (key, value) in [
            ("head", filters.head),
            ("base", filters.base),
            ("sort", filters.sort),
            ("direction", filters.direction),
        ] {
            if let Some(value) = value {
                endpoint.push('&');
                endpoint.push_str(key);
                endpoint.push('=');
                endpoint.push_str(&urlencoding::encode(value));
            }
        }
        append_issue_cursor(&mut endpoint, filters.after)?;
        let (pulls, links): (Vec<RepositoryPullRequest>, _) =
            self.get_with_links("github.list_pull_requests", &endpoint).await?;
        let repository = format!("{owner}/{repo}");
        if pulls.len() > per_page as usize
            || pulls.iter().any(|pull| {
                pull.id == 0
                    || pull.number == 0
                    || !matches!(pull.state.as_str(), "open" | "closed")
                    || (filters.state != "all" && pull.state != filters.state)
                    || pull.base.get("repo").is_some_and(|base| {
                        !base["full_name"]
                            .as_str()
                            .is_some_and(|name| name.eq_ignore_ascii_case(&repository))
                    })
            })
        {
            return Err(GitHubError::ValidationError {
                message: "GitHub returned an invalid repository pull request page".into(),
            });
        }
        let (next_page, next_after) = issue_continuation(&links, page, filters.after)?;
        Ok((pulls, next_page, next_after))
    }

    /// Create a pull request.
    ///
    /// # Errors
    /// Returns [`GitHubError`] if the API request fails or owner/repo are invalid.
    #[instrument(skip(self, req))]
    pub async fn create_pull_request(
        &self,
        owner: &str,
        repo: &str,
        req: &CreatePullRequestRequest,
    ) -> GitHubResult<PullRequest> {
        validate_owner_repo(owner, "owner")?;
        validate_owner_repo(repo, "repo")?;
        let collection = format!("/repos/{owner}/{repo}/pulls");
        let created: CreatedResource<PullRequest> = self
            .post("github.create_pull_request", &collection, req)
            .await
            .map_err(unconfirmed_mutation)?;
        let pull = created.item;
        let (head_owner, head_branch) = req
            .head
            .split_once(':')
            .unwrap_or((owner, req.head.as_str()));
        if !created_target_matches(
            &self.base_url,
            &collection,
            &created.url,
            pull.id,
            pull.number,
        ) || !created_web_target_matches(
            &self.base_url,
            owner,
            repo,
            "pull",
            pull.number,
            &pull.html_url,
        ) || pull.state != "open"
            || pull.merged
            || pull.title != req.title
            || pull.draft != req.draft.unwrap_or(false)
            || req
                .body
                .as_deref()
                .is_some_and(|body| body != pull.body.as_deref().unwrap_or(""))
            || !created_ref_matches(&pull.head, head_owner, head_branch)
            || !created_ref_matches(&pull.base, owner, &req.base)
        {
            return Err(GitHubError::MutationOutcomeUnknown { status: None });
        }
        Ok(pull)
    }

    /// Get a single pull request.
    ///
    /// # Errors
    /// Returns [`GitHubError`] if the API request fails or owner/repo are invalid.
    #[instrument(skip(self))]
    pub async fn get_pull_request(
        &self,
        owner: &str,
        repo: &str,
        pull_number: u32,
    ) -> GitHubResult<PullRequest> {
        validate_owner_repo(owner, "owner")?;
        validate_owner_repo(repo, "repo")?;
        self.get(
            "github.get_pull_request",
            &format!("/repos/{owner}/{repo}/pulls/{pull_number}"),
        )
        .await
    }

    /// Merge a pull request.
    ///
    /// # Errors
    /// Returns [`GitHubError`] if the API request fails or owner/repo are invalid.
    #[instrument(skip(self, req))]
    pub async fn merge_pull_request(
        &self,
        owner: &str,
        repo: &str,
        pull_number: u32,
        req: &MergePullRequestRequest,
    ) -> GitHubResult<MergeResult> {
        validate_owner_repo(owner, "owner")?;
        validate_owner_repo(repo, "repo")?;
        self.put(
            "github.merge_pull_request",
            &format!("/repos/{owner}/{repo}/pulls/{pull_number}/merge"),
            req,
        )
        .await
    }

    // ── Repository operations ─────────────────────────────────────

    /// Get repository metadata.
    ///
    /// # Errors
    /// Returns [`GitHubError`] if the API request fails or owner/repo are invalid.
    #[instrument(skip(self))]
    pub async fn get_repo(&self, owner: &str, repo: &str) -> GitHubResult<Repository> {
        validate_owner_repo(owner, "owner")?;
        validate_owner_repo(repo, "repo")?;
        self.get("github.get_repo", &format!("/repos/{owner}/{repo}"))
            .await
    }

    /// Search repositories.
    ///
    /// # Errors
    /// Returns [`GitHubError`] if the API request fails.
    #[instrument(skip(self))]
    pub async fn search_repos(
        &self,
        query: &str,
        pagination: PageRequest,
    ) -> GitHubResult<SearchResults<Repository>> {
        let PageRequest { page, per_page } = pagination.validate(true)?;
        let encoded = urlencoding::encode(query);
        self.get(
            "github.search_repos",
            &format!("/search/repositories?q={encoded}&page={page}&per_page={per_page}"),
        )
        .await
    }

    // ── Actions operations ────────────────────────────────────────

    /// List workflows in a repository.
    ///
    /// # Errors
    /// Returns [`GitHubError`] if the API request fails or owner/repo are invalid.
    #[instrument(skip(self))]
    pub async fn list_workflows(
        &self,
        owner: &str,
        repo: &str,
        pagination: PageRequest,
    ) -> GitHubResult<WorkflowsResponse> {
        validate_owner_repo(owner, "owner")?;
        validate_owner_repo(repo, "repo")?;
        let PageRequest { page, per_page } = pagination.validate(false)?;
        self.get(
            "github.list_workflows",
            &format!("/repos/{owner}/{repo}/actions/workflows?page={page}&per_page={per_page}"),
        )
        .await
    }

    /// Trigger a workflow dispatch event.
    ///
    /// # Errors
    /// Returns [`GitHubError`] if the API request fails or owner/repo are invalid.
    #[instrument(skip(self, inputs))]
    pub async fn trigger_workflow(
        &self,
        owner: &str,
        repo: &str,
        workflow_id: &str,
        git_ref: &str,
        inputs: Option<&serde_json::Map<String, serde_json::Value>>,
    ) -> GitHubResult<()> {
        validate_owner_repo(owner, "owner")?;
        validate_owner_repo(repo, "repo")?;
        validate_workflow_id(workflow_id)?;
        let encoded_workflow_id =
            utf8_percent_encode(workflow_id, PATH_SEGMENT_ENCODE_SET).to_string();
        let mut body = serde_json::json!({ "ref": git_ref });
        if let Some(inputs) = inputs {
            if inputs.len() > 25 {
                return Err(GitHubError::ValidationError {
                    message: "workflow inputs must contain at most 25 properties".into(),
                });
            }
            body["inputs"] = serde_json::Value::Object(inputs.clone());
        }
        if self.auth.is_secretless() {
            self.host_request(
                "github.trigger_workflow",
                "POST",
                &format!(
                    "/repos/{owner}/{repo}/actions/workflows/{encoded_workflow_id}/dispatches"
                ),
                Some(serde_json::to_vec(&body)?),
            )
            .await?;
            return Ok(());
        }
        let url = format!(
            "{}/repos/{owner}/{repo}/actions/workflows/{encoded_workflow_id}/dispatches",
            self.base_url
        );

        self.total_requests.fetch_add(1, Ordering::Relaxed);
        let ctx = self.request_context();
        let policy = self.retry_config.to_retry_policy();

        RetryLoop::execute(&ctx, &policy, |attempt| {
            let url = &url;
            let body = &body;
            async move {
                debug!(attempt, "Triggering workflow dispatch");

                let builder = match self.apply_auth(self.client.post(url)) {
                    Ok(builder) => builder,
                    Err(error) => return AttemptOutcome::Terminal(error),
                };
                match builder
                    .header("Accept", "application/vnd.github+json")
                    .header("X-GitHub-Api-Version", "2022-11-28")
                    .json(body)
                    .send()
                    .await
                {
                    Ok(response) => {
                        let status = response.status();
                        // The versioned API returns 204 without a body. GitHub
                        // can also return 200 with run details. Both prove the
                        // dispatch was accepted: do not parse an empty body as
                        // an error or retry a successfully created workflow run.
                        if matches!(
                            status,
                            StatusCode::OK | StatusCode::ACCEPTED | StatusCode::NO_CONTENT
                        ) {
                            return AttemptOutcome::Success(());
                        }
                        let retry_after_secs = response
                            .headers()
                            .get("retry-after")
                            .and_then(|v| v.to_str().ok())
                            .and_then(|v| v.parse::<u64>().ok());
                        let bytes = match response.bytes().await {
                            Ok(b) => b,
                            Err(e) => return AttemptOutcome::Terminal(GitHubError::Http(e)),
                        };
                        // `workflow_dispatch` CREATES a workflow run and takes
                        // no idempotency key. A 5xx means GitHub received the
                        // request — an edge 502 returned after the origin
                        // already accepted the dispatch would, on replay,
                        // produce a second run from one invoke.
                        let err = parse_error_response(status, &bytes, retry_after_secs);
                        if err.is_retryable() {
                            let retry_after = err.retry_after();
                            AttemptOutcome::retryable_if_replayable(err, retry_after, false)
                        } else {
                            AttemptOutcome::Terminal(err)
                        }
                    }
                    // Only a connect-phase failure proves the dispatch never
                    // left the client; a timeout can fire after the body was
                    // fully sent.
                    Err(e) => {
                        let replayable = !transport_error_reached_service(&e);
                        AttemptOutcome::retryable_if_replayable(
                            GitHubError::Http(e),
                            None,
                            replayable,
                        )
                    }
                }
            }
        })
        .await
    }

    // ── Content operations ────────────────────────────────────────

    /// Get file or directory content.
    ///
    /// # Errors
    /// Returns [`GitHubError`] if the API request fails or owner/repo are invalid.
    #[instrument(skip(self))]
    pub async fn get_file_content(
        &self,
        owner: &str,
        repo: &str,
        path: &str,
        git_ref: Option<&str>,
    ) -> GitHubResult<RepositoryContent> {
        validate_owner_repo(owner, "owner")?;
        validate_owner_repo(repo, "repo")?;
        validate_content_path(path)?;
        let encoded_path = encode_path(path);
        let mut endpoint = format!("/repos/{owner}/{repo}/contents/{encoded_path}");
        if let Some(git_ref) = git_ref {
            endpoint.push_str("?ref=");
            endpoint.push_str(&urlencoding::encode(git_ref));
        }
        self.get("github.get_file_content", &endpoint).await
    }

    // ── Code Search ───────────────────────────────────────────────

    /// Search code across repositories.
    ///
    /// # Errors
    /// Returns [`GitHubError`] if the API request fails.
    #[instrument(skip(self))]
    pub async fn search_code(
        &self,
        query: &str,
        pagination: PageRequest,
    ) -> GitHubResult<SearchResults<CodeSearchItem>> {
        let PageRequest { page, per_page } = pagination.validate(true)?;
        let encoded = urlencoding::encode(query);
        self.get(
            "github.search_code",
            &format!("/search/code?q={encoded}&page={page}&per_page={per_page}"),
        )
        .await
    }

    // ── HTTP primitives ───────────────────────────────────────────

    /// Make a GET request with retries via [`RetryLoop`].
    async fn get<R>(&self, operation: &str, endpoint: &str) -> GitHubResult<R>
    where
        R: serde::de::DeserializeOwned + Send,
    {
        self.get_with_links(operation, endpoint)
            .await
            .map(|(data, _)| data)
    }

    async fn get_with_links<R>(
        &self,
        operation: &str,
        endpoint: &str,
    ) -> GitHubResult<(R, Vec<String>)>
    where
        R: serde::de::DeserializeOwned + Send,
    {
        if self.auth.is_secretless() {
            let (bytes, links) = self.host_request_with_links(operation, "GET", endpoint, None).await?;
            return Ok((serde_json::from_slice(&bytes)?, links));
        }
        let url = format!("{}{endpoint}", self.base_url);
        self.total_requests.fetch_add(1, Ordering::Relaxed);
        let ctx = self.request_context();
        let policy = self.retry_config.to_retry_policy();

        RetryLoop::execute(&ctx, &policy, |attempt| {
            let url = &url;
            async move {
                debug!(attempt, endpoint, "GitHub API GET");

                let builder = match self.apply_auth(self.client.get(url)) {
                    Ok(builder) => builder,
                    Err(error) => return AttemptOutcome::Terminal(error),
                };
                match builder
                    .header("Accept", "application/vnd.github+json")
                    .header("X-GitHub-Api-Version", "2022-11-28")
                    .send()
                    .await
                {
                    Ok(response) => {
                        let links = response.headers().get_all("link").iter()
                            .map(|value| String::from_utf8_lossy(value.as_bytes()).into_owned())
                            .collect();
                        match self.handle_response(response).await {
                            Ok(data) => AttemptOutcome::Success((data, links)),
                            Err(e) if e.is_retryable() => AttemptOutcome::Retryable {
                                retry_after: e.retry_after(),
                                error: e,
                            },
                            Err(e) => AttemptOutcome::Terminal(e),
                        }
                    }
                    Err(e) if e.is_timeout() || e.is_connect() => AttemptOutcome::Retryable {
                        error: GitHubError::Http(e),
                        retry_after: None,
                    },
                    Err(e) => AttemptOutcome::Terminal(GitHubError::Http(e)),
                }
            }
        })
        .await
    }

    /// Make a POST request with retries via [`RetryLoop`].
    async fn post<T, R>(&self, operation: &str, endpoint: &str, body: &T) -> GitHubResult<R>
    where
        T: serde::Serialize + Sync,
        R: serde::de::DeserializeOwned + Send,
    {
        if self.auth.is_secretless() {
            return self
                .host_json_mutation(operation, "POST", endpoint, body)
                .await;
        }
        let url = github_operation_url(&self.base_url, operation, endpoint);
        self.total_requests.fetch_add(1, Ordering::Relaxed);
        let ctx = self.request_context();
        let policy = self.retry_config.to_retry_policy();

        RetryLoop::execute(&ctx, &policy, |attempt| {
            let url = &url;
            async move {
                debug!(attempt, endpoint, "GitHub API POST");

                let builder = match self.apply_auth(self.client.post(url)) {
                    Ok(builder) => builder,
                    Err(error) => return AttemptOutcome::Terminal(error),
                };
                match builder
                    .header("Accept", "application/vnd.github+json")
                    .header("X-GitHub-Api-Version", "2022-11-28")
                    .json(body)
                    .send()
                    .await
                {
                    // POST is not idempotent and GitHub's REST API takes no
                    // idempotency key, so a failure that the service may
                    // already have acted on must NOT be replayed — a 5xx means
                    // the request was received, and a total-request timeout
                    // fires after the body was sent. Retrying either one can
                    // create the resource N times from one invoke.
                    Ok(response) => match self.handle_response(response).await {
                        Ok(data) => AttemptOutcome::Success(data),
                        Err(e) if e.is_retryable() => {
                            let retry_after = e.retry_after();
                            AttemptOutcome::retryable_if_replayable(e, retry_after, false)
                        }
                        Err(e) => AttemptOutcome::Terminal(e),
                    },
                    Err(e) => {
                        let replayable = !transport_error_reached_service(&e);
                        AttemptOutcome::retryable_if_replayable(
                            GitHubError::Http(e),
                            None,
                            replayable,
                        )
                    }
                }
            }
        })
        .await
    }

    /// Merge through PUT without replaying a possibly applied mutation.
    async fn put<T, R>(&self, operation: &str, endpoint: &str, body: &T) -> GitHubResult<R>
    where
        T: serde::Serialize + Sync,
        R: serde::de::DeserializeOwned + Send,
    {
        if self.auth.is_secretless() {
            return self
                .host_json_mutation(operation, "PUT", endpoint, body)
                .await;
        }
        let url = format!("{}{endpoint}", self.base_url);
        self.total_requests.fetch_add(1, Ordering::Relaxed);
        let ctx = self.request_context();
        let policy = self.retry_config.to_retry_policy();

        RetryLoop::execute(&ctx, &policy, |attempt| {
            let url = &url;
            async move {
                debug!(attempt, endpoint, "GitHub API PUT");

                let builder = match self.apply_auth(self.client.put(url)) {
                    Ok(builder) => builder,
                    Err(error) => return AttemptOutcome::Terminal(error),
                };
                match builder
                    .header("Accept", "application/vnd.github+json")
                    .header("X-GitHub-Api-Version", "2022-11-28")
                    .json(body)
                    .send()
                    .await
                {
                    Ok(response) => match self.handle_response(response).await {
                        Ok(data) => AttemptOutcome::Success(data),
                        // HTTP PUT does not establish replay safety for the
                        // merge operation. The manifest declares no idempotency
                        // guarantee, and a lost response may follow a merge.
                        Err(e) if e.is_retryable() => {
                            let retry_after = e.retry_after();
                            AttemptOutcome::retryable_if_replayable(e, retry_after, false)
                        }
                        Err(e) => AttemptOutcome::Terminal(e),
                    },
                    Err(e) => {
                        let replayable = !transport_error_reached_service(&e);
                        AttemptOutcome::retryable_if_replayable(
                            GitHubError::Http(e),
                            None,
                            replayable,
                        )
                    }
                }
            }
        })
        .await
    }

    /// Secretless transport can only use an admitted invocation's host callback.
    /// The callback independently authorizes the signed operation, target URL,
    /// credential allow-list and dispatch permit before injecting credentials.
    async fn host_request(
        &self,
        operation: &str,
        method: &str,
        endpoint: &str,
        body: Option<Vec<u8>>,
    ) -> GitHubResult<Bytes> {
        self.host_request_with_links(operation, method, endpoint, body)
            .await
            .map(|(bytes, _)| bytes)
    }

    async fn host_request_with_links(
        &self,
        operation: &str,
        method: &str,
        endpoint: &str,
        body: Option<Vec<u8>>,
    ) -> GitHubResult<(Bytes, Vec<String>)> {
        let proxy = self
            .proxy
            .as_ref()
            .ok_or_else(|| GitHubError::ValidationError {
                message: "credential_id requires a configured host egress proxy".into(),
            })?;
        let context = self
            .invocation
            .as_ref()
            .filter(|context| context.operation_id == operation)
            .ok_or_else(|| GitHubError::ValidationError {
                message: "host egress requires matching admitted invocation authority".into(),
            })?;
        let GitHubAuth::CredentialId(credential_id) = &self.auth else {
            return Err(GitHubError::ValidationError {
                message: "host egress requires credential_id authentication".into(),
            });
        };
        let ctx = self
            .invocation_context
            .as_ref()
            .ok_or_else(|| GitHubError::ValidationError {
                message: "host egress requires an invocation deadline".into(),
            })?;
        let mut headers = vec![
            HostEgressHttpHeader {
                name: "accept".into(),
                value: "application/vnd.github+json".into(),
            },
            HostEgressHttpHeader {
                name: "x-github-api-version".into(),
                value: "2022-11-28".into(),
            },
            HostEgressHttpHeader {
                name: "user-agent".into(),
                value: "fcp-github/0.1.0".into(),
            },
        ];
        if body.is_some() {
            headers.push(HostEgressHttpHeader {
                name: "content-type".into(),
                value: "application/json".into(),
            });
        }
        let request = HostEgressHttpRequest {
            context: context.clone(),
            url: github_operation_url(&self.base_url, operation, endpoint),
            method: method.into(),
            headers,
            body: body.map(Base64Bytes::from_vec),
            credential_id: Some(credential_id.to_string()),
        };
        let mutation = method != "GET";
        let limit = response_limit(operation);
        self.total_requests.fetch_add(1, Ordering::Relaxed);
        let policy = self.retry_config.to_retry_policy();
        let request = &request;
        let result = RetryLoop::execute(ctx, &policy, move |_attempt| async move {
            let response = match proxy.http(request).await {
                Ok(response) => response,
                Err(error) => {
                    // A failed connector-to-host hop cannot prove the host did
                    // not dispatch the write. Never retry or fall back, and do
                    // not retain host error text that may echo signed authority.
                    return AttemptOutcome::Terminal(if mutation {
                        GitHubError::MutationOutcomeUnknown {
                            status: error.status(),
                        }
                    } else {
                        GitHubError::HostProxy {
                            status: error.status(),
                        }
                    });
                }
            };
            if response.body.as_bytes().len() > limit {
                return AttemptOutcome::Terminal(if mutation {
                    GitHubError::MutationOutcomeUnknown {
                        status: Some(response.status),
                    }
                } else {
                    GitHubError::ResponseTooLarge { limit }
                });
            }
            // The SDK checked status range and exact request/operation/zone/
            // correlation attribution plus the host's decision and execution mode.
            let status = match StatusCode::from_u16(response.status) {
                Ok(status) => status,
                Err(_) => return AttemptOutcome::Terminal(GitHubError::HostProxy { status: None }),
            };
            let bytes = Bytes::copy_from_slice(response.body.as_bytes());
            if status.is_success() {
                let links = response.headers.iter()
                    .filter(|header| header.name.eq_ignore_ascii_case("link"))
                    .map(|header| header.value.clone())
                    .collect();
                return AttemptOutcome::Success((bytes, links));
            }
            let header_number = |name: &str| {
                response
                    .headers
                    .iter()
                    .find(|header| header.name.eq_ignore_ascii_case(name))
                    .and_then(|header| header.value.parse::<u64>().ok())
            };
            let retry_after_secs = header_number("retry-after");
            let error = if status == StatusCode::FORBIDDEN
                && header_number("x-ratelimit-remaining") == Some(0)
            {
                GitHubError::RateLimited {
                    retry_after_ms: retry_after_secs.unwrap_or(60).saturating_mul(1000),
                }
            } else {
                parse_error_response(status, &bytes, retry_after_secs)
            };
            if mutation {
                // Retryability must stay false in the returned FCP error too,
                // so the host cannot replay a write after this loop stops.
                AttemptOutcome::Terminal(if status.is_server_error() {
                    GitHubError::MutationOutcomeUnknown {
                        status: Some(response.status),
                    }
                } else if error.is_retryable() {
                    GitHubError::MutationRejected {
                        status: response.status,
                    }
                } else {
                    error
                })
            } else if error.is_retryable() {
                AttemptOutcome::Retryable {
                    retry_after: error.retry_after(),
                    error,
                }
            } else {
                AttemptOutcome::Terminal(error)
            }
        })
        .await;
        if mutation {
            // Cancellation/deadline errors are produced outside the attempt
            // closure; those also leave a submitted write's outcome unknown.
            result.map_err(|error| match error {
                GitHubError::Api {
                    status_code: Some(408 | 499 | 500),
                    ..
                } => GitHubError::MutationOutcomeUnknown { status: None },
                other => other,
            })
        } else {
            result
        }
    }

    async fn host_json_mutation<T, R>(
        &self,
        operation: &str,
        method: &str,
        endpoint: &str,
        body: &T,
    ) -> GitHubResult<R>
    where
        T: serde::Serialize + Sync,
        R: serde::de::DeserializeOwned + Send,
    {
        let bytes = self
            .host_request(operation, method, endpoint, Some(serde_json::to_vec(body)?))
            .await?;
        serde_json::from_slice(&bytes)
            .map_err(|_| GitHubError::MutationOutcomeUnknown { status: None })
    }

    /// Handle a direct-token response, deserializing success or parsing errors.
    async fn handle_response<R>(&self, response: Response) -> GitHubResult<R>
    where
        R: serde::de::DeserializeOwned + Send,
    {
        let status = response.status();

        // Extract rate limit headers before consuming body
        let rate_limit_remaining = response
            .headers()
            .get("x-ratelimit-remaining")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u32>().ok());

        let retry_after_secs = response
            .headers()
            .get("retry-after")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok());

        let bytes = response.bytes().await.map_err(GitHubError::Http)?;

        if status.is_success() {
            serde_json::from_slice(&bytes).map_err(GitHubError::from)
        } else {
            // Check for secondary rate limit (403 with low remaining)
            if status == StatusCode::FORBIDDEN && rate_limit_remaining == Some(0) {
                let retry_ms = retry_after_secs.unwrap_or(60).saturating_mul(1000);
                return Err(GitHubError::RateLimited {
                    retry_after_ms: retry_ms,
                });
            }
            Err(parse_error_response(status, &bytes, retry_after_secs))
        }
    }
}

/// Parse an error response body.
fn parse_error_response(
    status: StatusCode,
    bytes: &Bytes,
    retry_after_secs: Option<u64>,
) -> GitHubError {
    if let Ok(err_resp) = serde_json::from_slice::<ApiErrorResponse>(bytes) {
        if status == StatusCode::TOO_MANY_REQUESTS {
            return GitHubError::RateLimited {
                retry_after_ms: retry_after_secs.unwrap_or(60).saturating_mul(1000),
            };
        }
        if status == StatusCode::UNAUTHORIZED {
            return GitHubError::Unauthorized;
        }
        if status == StatusCode::NOT_FOUND {
            return GitHubError::NotFound {
                resource: err_resp.message,
            };
        }
        if status == StatusCode::UNPROCESSABLE_ENTITY {
            return GitHubError::ValidationError {
                message: err_resp.message,
            };
        }
        if status == StatusCode::METHOD_NOT_ALLOWED || status == StatusCode::CONFLICT {
            return GitHubError::MergeConflict {
                message: err_resp.message,
            };
        }

        return GitHubError::Api {
            message: err_resp.message,
            status_code: Some(status.as_u16()),
            documentation_url: err_resp.documentation_url,
        };
    }

    if status == StatusCode::TOO_MANY_REQUESTS {
        return GitHubError::RateLimited {
            retry_after_ms: retry_after_secs.unwrap_or(60).saturating_mul(1000),
        };
    }

    GitHubError::Api {
        message: String::from_utf8_lossy(bytes).into_owned(),
        status_code: Some(status.as_u16()),
        documentation_url: None,
    }
}

/// Fuzz-only entry points for GitHub client response parsers.
///
/// Exposed for `fuzz_github_api_error_response` so the fuzz crate can drive the
/// private REST error body parser across status-code and retry-after variants.
///
/// Bead flywheel_connectors-65lt5.
#[doc(hidden)]
pub mod __fuzz {
    use bytes::Bytes;
    use reqwest::StatusCode;

    use crate::error::GitHubError;

    use super::parse_error_response;

    /// Parse a raw GitHub API error body with a caller-supplied HTTP status.
    #[must_use]
    pub fn parse_api_error_response(
        status_code: u16,
        body: &[u8],
        retry_after_secs: Option<u64>,
    ) -> GitHubError {
        let status = StatusCode::from_u16(status_code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        parse_error_response(status, &Bytes::copy_from_slice(body), retry_after_secs)
    }
}

/// URL-encode a query string.
mod urlencoding {
    use std::fmt::Write;

    pub fn encode(input: &str) -> String {
        let mut encoded = String::with_capacity(input.len());
        for byte in input.bytes() {
            match byte {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                    encoded.push(byte as char);
                }
                _ => {
                    let _ = write!(encoded, "%{byte:02X}");
                }
            }
        }
        encoded
    }
}

// GitHub's write response carries an API resource URL as well as the public read model.
#[derive(serde::Deserialize)]
struct CreatedResource<T> {
    url: String,
    #[serde(default)]
    pull_request: Option<serde_json::Value>,
    #[serde(flatten)]
    item: T,
}

fn created_target_matches(base: &str, collection: &str, url: &str, id: u64, number: u32) -> bool {
    id != 0
        && number != 0
        && url.eq_ignore_ascii_case(&format!(
            "{}{collection}/{number}",
            base.trim_end_matches('/')
        ))
}

fn created_web_target_matches(
    base: &str,
    owner: &str,
    repo: &str,
    kind: &str,
    number: u32,
    url: &str,
) -> bool {
    let base = base.trim_end_matches('/');
    let web = if base.eq_ignore_ascii_case(DEFAULT_BASE_URL) {
        "https://github.com".to_owned()
    } else if let Some(domain) = base.strip_prefix("https://api.")
        && domain.ends_with(".ghe.com")
        && !domain.contains('/')
    {
        format!("https://{domain}")
    } else {
        base.strip_suffix("/api/v3").unwrap_or(base).to_owned()
    };
    url.eq_ignore_ascii_case(&format!("{web}/{owner}/{repo}/{kind}/{number}"))
}

fn created_ref_matches(
    reference: &crate::types::PullRequestRef,
    owner: &str,
    branch: &str,
) -> bool {
    reference.ref_name == branch
        && reference
            .label
            .split_once(':')
            .is_some_and(|(reported_owner, reported_branch)| {
                owner.eq_ignore_ascii_case(reported_owner) && reported_branch == branch
            })
}

// GHES exposes REST under /api/v3 and GraphQL under /api/graphql.
fn github_operation_url(base: &str, operation: &str, endpoint: &str) -> String {
    if operation == "github.set_issue_state" {
        let base = base.trim_end_matches('/');
        return match base.strip_suffix("/api/v3") {
            Some(server) => format!("{server}/api/graphql"),
            None => format!("{base}/graphql"),
        };
    }
    format!("{base}{endpoint}")
}

fn unconfirmed_mutation(error: GitHubError) -> GitHubError {
    match error {
        GitHubError::Json(_) => GitHubError::MutationOutcomeUnknown { status: None },
        GitHubError::Http(cause) if transport_error_reached_service(&cause) => {
            GitHubError::MutationOutcomeUnknown { status: cause.status().map(|s| s.as_u16()) }
        }
        GitHubError::Api { status_code: Some(status @ (408 | 499 | 500..=599)), .. } => {
            GitHubError::MutationOutcomeUnknown { status: Some(status) }
        }
        other => other,
    }
}

pub(crate) fn issue_node_resource(node: &str) -> String {
    format!("github:issue-node:{}", urlencoding::encode(node))
}

pub(crate) fn validate_issue_state_input(node_id: &str, state: &str) -> GitHubResult<()> {
    if node_id.is_empty() || node_id.len() > 512 || node_id.trim() != node_id
        || node_id.chars().any(char::is_control) || !matches!(state, "open" | "closed")
    {
        return Err(GitHubError::ValidationError {
            message: "issue_node_id must be a nonempty opaque ID of at most 512 bytes and state must be open or closed".into(),
        });
    }
    Ok(())
}

pub(crate) fn validate_comment_input(issue_number: u32, body: &str) -> GitHubResult<()> {
    if issue_number == 0 || body.trim().is_empty() {
        return Err(GitHubError::ValidationError {
            message: "issue_number must be positive and the comment body must contain text".into(),
        });
    }
    Ok(())
}

pub(crate) fn validate_issue_number(issue_number: u32) -> GitHubResult<()> {
    if issue_number == 0 {
        return Err(GitHubError::ValidationError {
            message: "issue_number must be positive".into(),
        });
    }
    Ok(())
}

pub(crate) fn validate_issue_state_filter(state: &str) -> GitHubResult<()> {
    if !matches!(state, "open" | "closed" | "all") {
        return Err(GitHubError::ValidationError {
            message: "issue state must be open, closed or all".into(),
        });
    }
    Ok(())
}

pub(crate) fn validate_pull_filters(filters: PullRequestFilters<'_>) -> GitHubResult<()> {
    validate_issue_state_filter(filters.state)?;
    validate_issue_cursor(filters.after)?;
    let valid_branch = |name: &str| {
        !name.is_empty() && !name.contains([':', ' ']) && !name.chars().any(char::is_control)
    };
    if let Some(head) = filters.head {
        let (owner, _) = head
            .split_once(':')
            .filter(|(_, branch)| valid_branch(branch))
            .ok_or_else(|| GitHubError::ValidationError {
                message: "head must be a source owner and branch in owner:branch form".into(),
            })?;
        validate_owner_repo(owner, "head owner")?;
    }
    if filters.base.is_some_and(|branch| !valid_branch(branch))
        || !matches!(
            filters.sort,
            None | Some("created" | "updated" | "popularity" | "long-running")
        )
        || !matches!(filters.direction, None | Some("asc" | "desc"))
    {
        return Err(GitHubError::ValidationError {
            message: "Invalid pull request base branch, sort field or sort direction".into(),
        });
    }
    Ok(())
}

fn append_issue_cursor(endpoint: &mut String, after: Option<&str>) -> GitHubResult<()> {
    validate_issue_cursor(after)?;
    if let Some(cursor) = after {
        endpoint.push_str("&after=");
        endpoint.push_str(&urlencoding::encode(cursor));
    }
    Ok(())
}

pub(crate) fn validate_issue_cursor(after: Option<&str>) -> GitHubResult<()> {
    if after.is_some_and(|cursor| {
        cursor.is_empty() || cursor.len() > 4096 || cursor.chars().any(char::is_control)
    }) {
        return Err(GitHubError::ValidationError {
            message: "after must contain 1 to 4096 bytes without control characters".into(),
        });
    }
    Ok(())
}

// Only continuation parameters cross the boundary. The next invocation rebuilds
// its own endpoint from the authorized repository, state and page arguments.
fn issue_continuation(
    links: &[String],
    page: u32,
    after: Option<&str>,
) -> GitHubResult<(Option<u32>, Option<String>)> {
    let invalid = || GitHubError::ValidationError {
        message: "GitHub returned an invalid issue pagination link".into(),
    };
    let mut more = None;
    for link in links.iter().flat_map(|value| value.split(',')) {
        let (target, attrs) = link.trim().split_once('>').ok_or_else(invalid)?;
        let next = attrs
            .split(';')
            .filter_map(|part| part.trim().split_once('='))
            .any(|(key, value)| {
                key.eq_ignore_ascii_case("rel")
                    && value
                        .trim()
                        .trim_matches('"')
                        .split_ascii_whitespace()
                        .any(|rel| rel == "next")
            });
        if !next {
            continue;
        }
        if more.is_some() {
            return Err(invalid());
        }
        let url = reqwest::Url::parse(target.strip_prefix('<').ok_or_else(invalid)?)
            .map_err(|_| invalid())?;
        let next_page = page.checked_add(1).ok_or_else(invalid)?;
        let mut seen_page = false;
        let mut cursor = None;
        for (key, value) in url.query_pairs() {
            match key.as_ref() {
                "page" => {
                    if seen_page || value.parse::<u32>().ok() != Some(next_page) {
                        return Err(invalid());
                    }
                    seen_page = true;
                }
                "after" => {
                    if cursor.is_some() || Some(value.as_ref()) == after {
                        return Err(invalid());
                    }
                    validate_issue_cursor(Some(&value)).map_err(|_| invalid())?;
                    cursor = Some(value.into_owned());
                }
                _ => {}
            }
        }
        if !seen_page && cursor.is_none() {
            return Err(invalid());
        }
        more = Some((Some(next_page), cursor));
    }
    Ok(more.unwrap_or((None, None)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use fcp_crypto::cose::CapabilityTokenBuilder;
    use fcp_crypto::ed25519::Ed25519SigningKey;
    use fcp_manifest::{
        HOST_EGRESS_PERMIT_TAG, HostEgressDecisionMetadata, HostEgressHttpResponse,
    };
    use fcp_prelude::{CapabilityConstraints, CapabilityToken, FcpError};
    use fcp_testkit::LogCapture;
    use std::{
        io::{BufRead, BufReader, Read, Write},
        net::{TcpListener, TcpStream},
        thread::{self, JoinHandle},
        time::Duration,
    };

    struct TestHttpResponse {
        method: &'static str,
        path: &'static str,
        status: u16,
        body: serde_json::Value,
        expected_headers: Vec<(&'static str, &'static str)>,
        response_headers: Vec<(&'static str, &'static str)>,
        request_count: usize,
    }

    impl TestHttpResponse {
        fn json(
            method: &'static str,
            path: &'static str,
            status: u16,
            body: serde_json::Value,
        ) -> Self {
            Self {
                method,
                path,
                status,
                body,
                expected_headers: Vec::new(),
                response_headers: Vec::new(),
                request_count: 1,
            }
        }

        fn with_expected_header(mut self, name: &'static str, value: &'static str) -> Self {
            self.expected_headers.push((name, value));
            self
        }

        fn with_response_header(mut self, name: &'static str, value: &'static str) -> Self {
            self.response_headers.push((name, value));
            self
        }

        fn with_request_count(mut self, request_count: usize) -> Self {
            self.request_count = request_count;
            self
        }
    }

    struct TestApiServer {
        base_url: String,
        handle: Option<JoinHandle<()>>,
    }

    impl TestApiServer {
        fn respond(response: TestHttpResponse) -> Self {
            Self::respond_with(|_| response)
        }

        fn respond_with(build: impl FnOnce(&str) -> TestHttpResponse) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind test server");
            let base_url = format!("http://{}", listener.local_addr().expect("local address"));
            let response = build(&base_url);
            listener.set_nonblocking(true).expect("nonblocking fixture");
            let handle = thread::spawn(move || {
                for _ in 0..response.request_count {
                    let deadline = std::time::Instant::now() + Duration::from_secs(5);
                    let stream = loop {
                        match listener.accept() {
                            Ok((stream, _)) => break stream,
                            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                                assert!(
                                    std::time::Instant::now() < deadline,
                                    "request not received"
                                );
                                thread::sleep(Duration::from_millis(1));
                            }
                            Err(error) => panic!("accept GitHub client request: {error}"),
                        }
                    };
                    stream.set_nonblocking(false).expect("blocking test stream");
                    handle_test_request(stream, &response);
                }
            });

            Self {
                base_url,
                handle: Some(handle),
            }
        }

        fn uri(&self) -> String {
            self.base_url.clone()
        }

        fn finish(mut self) {
            if let Some(handle) = self.handle.take() {
                handle.join().expect("test server thread panicked");
            }
        }
    }

    fn handle_test_request(mut stream: TcpStream, response: &TestHttpResponse) {
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("set read timeout");
        let mut reader = BufReader::new(stream.try_clone().expect("clone stream"));

        let mut request_line = String::new();
        reader
            .read_line(&mut request_line)
            .expect("read request line");
        let mut parts = request_line.split_whitespace();
        let request_method = parts.next().expect("request method");
        let raw_path = parts.next().expect("request path");
        let request_path = raw_path.split('?').next().expect("path before query");
        assert_eq!(request_method, response.method);
        assert_eq!(request_path, response.path);

        let mut headers = Vec::new();
        let mut content_length = 0usize;
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).expect("read header line");
            if line == "\r\n" || line.is_empty() {
                break;
            }
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            let value = value.trim().to_owned();
            if name.eq_ignore_ascii_case("content-length") {
                content_length = value.parse().expect("content-length parses");
            }
            headers.push((name.to_owned(), value));
        }

        if content_length > 0 {
            let mut body = vec![0; content_length];
            reader.read_exact(&mut body).expect("read request body");
        }

        for (name, expected) in &response.expected_headers {
            let actual = headers
                .iter()
                .find(|(header_name, _)| header_name.eq_ignore_ascii_case(name))
                .map(|(_, value)| value.as_str());
            assert_eq!(actual, Some(*expected), "unexpected {name} header");
        }

        let body = response.body.to_string();
        let status_text = match response.status {
            200 => "OK",
            201 => "Created",
            401 => "Unauthorized",
            404 => "Not Found",
            429 => "Too Many Requests",
            500 => "Internal Server Error",
            _ => "OK",
        };

        write!(
            stream,
            "HTTP/1.1 {} {}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n",
            response.status,
            status_text,
            body.len()
        )
        .expect("write response headers");
        for (name, value) in &response.response_headers {
            write!(stream, "{name}: {value}\r\n").expect("write response header");
        }
        write!(stream, "\r\n{body}").expect("write response body");
        stream.flush().expect("flush response");
    }

    #[fcp_async_core::runtime::test]
    async fn repository_issue_list_uses_direct_response_links() {
        let server = TestApiServer::respond(
            TestHttpResponse::json(
                "GET",
                "/repos/o/r/issues?state=open&page=1&per_page=100",
                200,
                serde_json::json!([{"id":1,"number":8,"title":"hello","state":"open","user":null}]),
            )
            .with_response_header(
                "Link",
                r#"<https://api.github.com/repositories/1/issues?page=2>; rel="next""#,
            ),
        );
        let client = GitHubClient::new("test_token")
            .unwrap()
            .with_base_url(server.uri());
        let (issues, page, after) = client
            .list_issues("o", "r", "open", PageRequest::default(), None)
            .await
            .unwrap();
        server.finish();
        assert_eq!(issues[0].number, 8);
        assert_eq!(page, Some(2));
        assert_eq!(after, None);
    }

    #[test]
    fn issue_links_preserve_opaque_cursors_and_reject_stalled_pages() {
        let link = |params: &str| {
            format!(r#"<https://api.github.com/repositories/1/issues?{params}>; rel="next""#)
        };
        assert_eq!(
            issue_continuation(&[link("page=2&after=next%2F%2B%3D")], 1, None).unwrap(),
            (Some(2), Some("next/+=".into()))
        );
        assert_eq!(
            issue_continuation(&[], 2, Some("old")).unwrap(),
            (None, None)
        );
        for params in [
            "page=1",
            "page=2&page=3",
            "after=",
            "after=old",
            "after=a&after=b",
            "before=b",
        ] {
            assert!(issue_continuation(&[link(params)], 1, Some("old")).is_err());
        }
        assert!(issue_continuation(&[link("page=2"), link("page=2")], 1, None).is_err());
    }

    #[fcp_async_core::runtime::test]
    async fn test_get_repo_success() {
        let server = TestApiServer::respond(
            TestHttpResponse::json(
                "GET",
                "/repos/octocat/hello-world",
                200,
                serde_json::json!({
                    "id": 1296269,
                    "name": "hello-world",
                    "full_name": "octocat/hello-world",
                    "owner": { "login": "octocat", "id": 1, "avatar_url": "", "type": "User" },
                    "description": "Test repo",
                    "private": false,
                    "fork": false,
                    "html_url": "https://github.com/octocat/hello-world",
                    "default_branch": "main",
                    "language": "Rust",
                    "stargazers_count": 42,
                    "forks_count": 10,
                    "open_issues_count": 5,
                    "created_at": "2024-01-01T00:00:00Z",
                    "updated_at": "2024-06-01T00:00:00Z"
                }),
            )
            .with_expected_header("Authorization", "Bearer test_token"),
        );

        let client = GitHubClient::new("test_token")
            .unwrap()
            .with_base_url(server.uri());

        let repo = client.get_repo("octocat", "hello-world").await.unwrap();
        server.finish();
        assert_eq!(repo.name, "hello-world");
        assert_eq!(repo.full_name, "octocat/hello-world");
        assert_eq!(repo.stargazers_count, 42);
    }

    #[fcp_async_core::runtime::test]
    async fn test_get_issue_success() {
        let server = TestApiServer::respond(TestHttpResponse::json(
            "GET",
            "/repos/octocat/hello-world/issues/42",
            200,
            serde_json::json!({
                "id": 1,
                "number": 42,
                "title": "Found a bug",
                "state": "open",
                "body": "Bug description",
                "user": { "login": "octocat", "id": 1, "avatar_url": "", "type": "User" },
                "labels": [],
                "assignees": [],
                "created_at": "2024-01-01T00:00:00Z",
                "updated_at": "2024-01-01T00:00:00Z",
                "html_url": "https://github.com/octocat/hello-world/issues/42",
                "comments": 3
            }),
        ));

        let client = GitHubClient::new("test_token")
            .unwrap()
            .with_base_url(server.uri());

        let issue = client
            .get_issue("octocat", "hello-world", 42)
            .await
            .unwrap();
        server.finish();
        assert_eq!(issue.number, 42);
        assert_eq!(issue.title, "Found a bug");
        assert_eq!(issue.state, "open");
    }

    #[fcp_async_core::runtime::test]
    async fn test_create_issue_success() {
        let server = TestApiServer::respond_with(|base| {
            TestHttpResponse::json(
                "POST",
                "/repos/octocat/hello-world/issues",
                201,
                serde_json::json!({
                    "id": 2,
                    "number": 43,
                    "title": "New issue",
                    "state": "open",
                    "user": { "login": "octocat", "id": 1, "avatar_url": "", "type": "User" },
                    "labels": [],
                    "assignees": [],
                    "created_at": "2024-01-01T00:00:00Z",
                    "updated_at": "2024-01-01T00:00:00Z",
                    "url": format!("{base}/repos/octocat/hello-world/issues/43"),
                    "html_url": format!("{base}/octocat/hello-world/issues/43"),
                    "body": "Description",
                    "comments": 0
                }),
            )
        });

        let client = GitHubClient::new("test_token")
            .unwrap()
            .with_base_url(server.uri());

        let issue = client
            .create_issue(
                "octocat",
                "hello-world",
                &CreateIssueRequest {
                    title: "New issue".into(),
                    body: Some("Description".into()),
                    assignees: None,
                    labels: None,
                    milestone: None,
                },
            )
            .await
            .unwrap();
        server.finish();
        assert_eq!(issue.number, 43);
        assert_eq!(issue.title, "New issue");
    }

    #[fcp_async_core::runtime::test]
    async fn test_unauthorized() {
        let server = TestApiServer::respond(TestHttpResponse::json(
            "GET",
            "/repos/octocat/hello-world",
            401,
            serde_json::json!({
                "message": "Bad credentials",
                "documentation_url": "https://docs.github.com"
            }),
        ));

        let client = GitHubClient::new("bad_token")
            .unwrap()
            .with_base_url(server.uri())
            .with_retry_config(1, 10, 100);

        let result = client.get_repo("octocat", "hello-world").await;
        server.finish();
        assert!(result.is_err());
        assert!(matches!(result.unwrap_err(), GitHubError::Unauthorized));
    }

    #[fcp_async_core::runtime::test]
    async fn test_not_found() {
        let server = TestApiServer::respond(TestHttpResponse::json(
            "GET",
            "/repos/octocat/nonexistent",
            404,
            serde_json::json!({
                "message": "Not Found"
            }),
        ));

        let client = GitHubClient::new("test_token")
            .unwrap()
            .with_base_url(server.uri())
            .with_retry_config(1, 10, 100);

        let result = client.get_repo("octocat", "nonexistent").await;
        server.finish();
        assert!(result.is_err());
        assert!(matches!(result.unwrap_err(), GitHubError::NotFound { .. }));
    }

    #[fcp_async_core::runtime::test]
    async fn test_rate_limited() {
        let server = TestApiServer::respond(
            TestHttpResponse::json(
                "GET",
                "/repos/octocat/hello-world",
                429,
                serde_json::json!({
                    "message": "API rate limit exceeded"
                }),
            )
            .with_response_header("retry-after", "1")
            .with_request_count(2),
        );

        let client = GitHubClient::new("test_token")
            .unwrap()
            .with_base_url(server.uri())
            .with_retry_config(1, 10, 100);

        let result = client.get_repo("octocat", "hello-world").await;
        server.finish();
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            GitHubError::RateLimited { .. }
        ));
    }

    #[fcp_async_core::runtime::test]
    async fn test_get_pull_request_success() {
        let server = TestApiServer::respond(TestHttpResponse::json(
            "GET",
            "/repos/octocat/hello-world/pulls/1",
            200,
            serde_json::json!({
                "id": 100,
                "number": 1,
                "title": "Fix typo",
                "state": "open",
                "user": { "login": "octocat", "id": 1, "avatar_url": "", "type": "User" },
                "head": { "label": "octocat:fix-typo", "ref": "fix-typo", "sha": "abc123" },
                "base": { "label": "octocat:main", "ref": "main", "sha": "def456" },
                "labels": [],
                "assignees": [],
                "merged": false,
                "created_at": "2024-01-01T00:00:00Z",
                "updated_at": "2024-01-01T00:00:00Z",
                "html_url": "https://github.com/octocat/hello-world/pull/1",
                "draft": false
            }),
        ));

        let client = GitHubClient::new("test_token")
            .unwrap()
            .with_base_url(server.uri());

        let pr = client
            .get_pull_request("octocat", "hello-world", 1)
            .await
            .unwrap();
        server.finish();
        assert_eq!(pr.number, 1);
        assert_eq!(pr.title, "Fix typo");
        assert_eq!(pr.head.ref_name, "fix-typo");
    }

    #[fcp_async_core::runtime::test]
    async fn test_search_issues_success() {
        let server = TestApiServer::respond(TestHttpResponse::json(
            "GET",
            "/search/issues",
            200,
            serde_json::json!({
                "total_count": 1,
                "incomplete_results": false,
                "items": [{
                    "id": 1,
                    "number": 42,
                    "title": "Found a bug",
                    "state": "open",
                    "user": { "login": "octocat", "id": 1, "avatar_url": "", "type": "User" },
                    "labels": [],
                    "assignees": [],
                    "created_at": "2024-01-01T00:00:00Z",
                    "updated_at": "2024-01-01T00:00:00Z",
                    "html_url": "https://github.com/octocat/hello-world/issues/42",
                    "comments": 0
                }]
            }),
        ));

        let client = GitHubClient::new("test_token")
            .unwrap()
            .with_base_url(server.uri());

        let results = client
            .search_issues(
                "is:open is:issue repo:octocat/hello-world",
                PageRequest::default(),
            )
            .await
            .unwrap();
        server.finish();
        assert_eq!(results.total_count, 1);
        assert_eq!(results.items.len(), 1);
        assert_eq!(results.items[0].title, "Found a bug");
    }

    #[fcp_async_core::runtime::test(flavor = "current_thread")]
    async fn test_logs_redact_token() {
        let capture = LogCapture::new();
        let _guard = capture.install_json_with_filter("debug");
        tracing::debug!("log_capture_ready");

        let server = TestApiServer::respond(TestHttpResponse::json(
            "GET",
            "/repos/octocat/hello-world",
            200,
            serde_json::json!({
                "id": 1, "name": "hello-world", "full_name": "octocat/hello-world",
                "owner": { "login": "octocat", "id": 1, "avatar_url": "", "type": "User" },
                "private": false, "fork": false,
                "html_url": "https://github.com/octocat/hello-world",
                "default_branch": "main",
                "created_at": "2024-01-01T00:00:00Z", "updated_at": "2024-01-01T00:00:00Z"
            }),
        ));

        let client = GitHubClient::new("ghp_SECRET_TOKEN_12345")
            .unwrap()
            .with_base_url(server.uri());
        let _ = client.get_repo("octocat", "hello-world").await.unwrap();
        server.finish();

        let logs = capture.jsonl();
        assert!(
            logs.contains("log_capture_ready"),
            "expected debug logs captured"
        );
        assert!(
            !logs.contains("ghp_SECRET_TOKEN_12345"),
            "token should not appear in logs"
        );
    }

    #[test]
    fn test_urlencoding() {
        assert_eq!(urlencoding::encode("hello world"), "hello%20world");
        assert_eq!(
            urlencoding::encode("is:open is:issue"),
            "is%3Aopen%20is%3Aissue"
        );
        assert_eq!(urlencoding::encode("safe-text_here"), "safe-text_here");
    }

    #[test]
    fn test_error_is_retryable() {
        assert!(
            GitHubError::RateLimited {
                retry_after_ms: 1000
            }
            .is_retryable()
        );
        assert!(!GitHubError::Unauthorized.is_retryable());
        assert!(
            !GitHubError::NotFound {
                resource: "test".into()
            }
            .is_retryable()
        );
    }

    // ─── GitHubAuth tests ───────────────────────────────────────────

    #[test]
    fn test_github_auth_token_debug_redacted() {
        let auth = GitHubAuth::Token("ghp_super_secret_token_12345".into());
        let debug = format!("{auth:?}");
        assert!(debug.contains("REDACTED"));
        assert!(!debug.contains("ghp_super_secret_token_12345"));
    }

    #[test]
    fn test_github_auth_credential_id_debug_shows_id() {
        let auth = GitHubAuth::CredentialId(
            CredentialId::parse("11223344-5566-7788-99aa-bbccddeeff00").unwrap(),
        );
        let debug = format!("{auth:?}");
        assert!(debug.contains("CredentialId"));
        assert!(debug.contains("11223344"));
    }

    #[test]
    fn test_github_auth_redacted_label_token() {
        let auth = GitHubAuth::Token("secret".into());
        assert_eq!(auth.redacted_label(), "token");
    }

    #[test]
    fn test_github_auth_redacted_label_credential_id() {
        let auth = GitHubAuth::CredentialId(
            CredentialId::parse("11223344-5566-7788-99aa-bbccddeeff00").unwrap(),
        );
        assert_eq!(auth.redacted_label(), "credential_id");
    }

    #[test]
    fn test_github_auth_is_secretless_token() {
        let auth = GitHubAuth::Token("test".into());
        assert!(!auth.is_secretless());
    }

    #[test]
    fn test_github_auth_is_secretless_credential_id() {
        let auth = GitHubAuth::CredentialId(
            CredentialId::parse("11223344-5566-7788-99aa-bbccddeeff00").unwrap(),
        );
        assert!(auth.is_secretless());
    }

    #[test]
    fn test_github_auth_clone() {
        let original = GitHubAuth::Token("my_token".into());
        let cloned = original.clone();
        drop(original);
        assert_eq!(cloned.redacted_label(), "token");
    }

    // ─── GitHubClient construction tests ────────────────────────────

    #[test]
    fn test_github_client_new() {
        let client = GitHubClient::new("ghp_test_token_123");
        assert!(client.is_ok());
    }

    #[test]
    fn test_github_client_new_with_auth() {
        let auth = GitHubAuth::Token("test_token".into());
        let client = GitHubClient::new_with_auth(auth);
        assert!(client.is_ok());
    }

    const TEST_CREDENTIAL_ID: &str = "11223344-5566-7788-99aa-bbccddeeff00";

    fn credential_client(provider: &TcpListener) -> GitHubClient {
        GitHubClient::new_with_auth(GitHubAuth::CredentialId(
            CredentialId::parse(TEST_CREDENTIAL_ID).unwrap(),
        ))
        .unwrap()
        .with_base_url(format!("http://{}", provider.local_addr().unwrap()))
        .with_retry_config(3, 1, 2)
    }

    fn proxy_invocation(operation: &str) -> InvokeRequest {
        let key = Ed25519SigningKey::generate();
        let now = chrono::Utc::now();
        let capability = match operation {
            "github.trigger_workflow" | "github.merge_pull_request" => "github.admin",
            "github.create_issue" | "github.create_pull_request" => "github.write",
            _ => "github.read",
        };
        let constraints = CapabilityConstraints {
            resource_allow: vec!["*".into()],
            credential_allow: vec![CredentialId::parse(TEST_CREDENTIAL_ID).unwrap()],
            ..Default::default()
        };
        let mut constraints_cbor = Vec::new();
        ciborium::into_writer(&constraints, &mut constraints_cbor).unwrap();
        let token = CapabilityTokenBuilder::new()
            .capability_id(capability)
            .zone_id("z:work")
            .principal("user:test")
            .operations(&[operation])
            .issuer("node:test")
            .validity(now, now + chrono::Duration::hours(1))
            .target_instance("proxy-client-test-instance")
            .try_constraints_cbor(&constraints_cbor)
            .unwrap()
            .sign(&key)
            .unwrap();
        serde_json::from_value(serde_json::json!({
            "type": "invoke",
            "id": "proxy-client-test",
            "connector_id": "fcp.github",
            "zone_id": "z:work",
            "operation": operation,
            "input": {"owner": "octocat", "repo": "hello-world"},
            "capability_token": CapabilityToken::from_raw(token),
            "deadline_ms": 5000,
            "correlation_id": uuid::Uuid::new_v4().to_string(),
            "context": {"request_tags": {(HOST_EGRESS_PERMIT_TAG): "test-host-permit"}}
        }))
        .unwrap()
    }

    fn proxy_response(
        request: &InvokeRequest,
        provider: &TcpListener,
        status: u16,
        body: Vec<u8>,
    ) -> serde_json::Value {
        serde_json::to_value(HostEgressHttpResponse {
            status,
            headers: Vec::new(),
            body: Base64Bytes::from_vec(body),
            egress: HostEgressDecisionMetadata {
                connector_id: request.connector_id.to_string(),
                operation_id: request.operation.to_string(),
                zone_id: request.zone_id.to_string(),
                request_id: request.id.to_string(),
                correlation_id: request.correlation_id.as_ref().map(ToString::to_string),
                execution_mode: "host_egress_proxy".into(),
                constraint_source: "manifest".into(),
                decision: "allow".into(),
                resolved_host: "127.0.0.1".into(),
                resolved_port: provider.local_addr().unwrap().port(),
                credential_injected: true,
                elapsed_ms: 1,
            },
        })
        .unwrap()
    }

    fn assert_no_provider_request(provider: &TcpListener) {
        assert!(
            matches!(provider.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock)
        );
    }

    #[fcp_async_core::runtime::test]
    async fn credential_reference_never_falls_back_to_direct_provider_http() {
        let provider = TcpListener::bind("127.0.0.1:0").unwrap();
        provider.set_nonblocking(true).unwrap();
        let client = credential_client(&provider);
        assert!(matches!(
            client.get_repo("octocat", "hello-world").await.unwrap_err(),
            GitHubError::ValidationError { .. }
        ));
        assert!(matches!(
            client
                .trigger_workflow("octocat", "hello-world", "build.yml", "main", None)
                .await
                .unwrap_err(),
            GitHubError::ValidationError { .. }
        ));
        // The private direct-transport guard also rejects a credential handle,
        // even if a future operation forgets the secretless dispatch branch.
        assert!(
            client
                .apply_auth(client.client.get(&client.base_url))
                .is_err()
        );
        assert_eq!(client.total_requests(), 0);
        assert_no_provider_request(&provider);
    }

    #[fcp_async_core::runtime::test]
    async fn configured_callback_requires_matching_invocation_before_any_http() {
        let provider = TcpListener::bind("127.0.0.1:0").unwrap();
        let host = TcpListener::bind("127.0.0.1:0").unwrap();
        provider.set_nonblocking(true).unwrap();
        host.set_nonblocking(true).unwrap();
        let client = credential_client(&provider)
            .with_host_egress_proxy(
                HostEgressProxyClient::new(format!("http://{}", host.local_addr().unwrap()))
                    .unwrap(),
            )
            .unwrap();
        assert!(matches!(
            client.get_repo("octocat", "hello-world").await.unwrap_err(),
            GitHubError::ValidationError { .. }
        ));
        let scoped = client
            .for_invocation(&proxy_invocation("github.get_repo"))
            .unwrap();
        assert!(matches!(
            scoped
                .trigger_workflow("octocat", "hello-world", "build.yml", "main", None)
                .await
                .unwrap_err(),
            GitHubError::ValidationError { .. }
        ));
        assert_eq!(client.total_requests(), 0);
        assert_no_provider_request(&provider);
        assert_no_provider_request(&host);
    }

    #[fcp_async_core::runtime::test]
    async fn malformed_or_unattributed_host_responses_are_terminal_without_fallback() {
        for defect in [
            "missing_attribution",
            "request_id",
            "correlation_id",
            "credential_injected",
        ] {
            let provider = TcpListener::bind("127.0.0.1:0").unwrap();
            provider.set_nonblocking(true).unwrap();
            let invocation = proxy_invocation("github.get_repo");
            let mut response = proxy_response(&invocation, &provider, 200, b"{}".to_vec());
            match defect {
                "missing_attribution" => {
                    response.as_object_mut().unwrap().remove("egress");
                }
                "request_id" => {
                    response["egress"]["request_id"] = "foreign-authority-sentinel".into()
                }
                "correlation_id" => {
                    response["egress"]["correlation_id"] = "foreign-authority-sentinel".into()
                }
                "credential_injected" => response["egress"]["credential_injected"] = false.into(),
                _ => unreachable!(),
            }
            let host = TestApiServer::respond(TestHttpResponse::json(
                "POST",
                "/rpc/egress/http",
                200,
                response,
            ));
            let client = credential_client(&provider)
                .with_host_egress_proxy(HostEgressProxyClient::new(host.uri()).unwrap())
                .unwrap()
                .for_invocation(&invocation)
                .unwrap();
            let error = client.get_repo("octocat", "hello-world").await.unwrap_err();
            assert!(
                matches!(error, GitHubError::HostProxy { status: None }),
                "{defect}: {error:?}"
            );
            assert!(!error.is_retryable());
            assert!(!format!("{error:?}").contains("foreign-authority-sentinel"));
            assert_no_provider_request(&provider);
            host.finish();
        }
    }

    #[fcp_async_core::runtime::test]
    async fn failed_host_or_provider_mutations_are_redacted_and_never_replayed() {
        for failure in [
            "host_503",
            "provider_503",
            "malformed_success",
            "provider_429",
        ] {
            let provider = TcpListener::bind("127.0.0.1:0").unwrap();
            provider.set_nonblocking(true).unwrap();
            let invocation = proxy_invocation("github.create_issue");
            let secret_marker = "host-authority-sentinel-must-not-leak";
            let (status, response) = match failure {
                "host_503" => (503, serde_json::json!({"error": secret_marker})),
                "provider_503" => (
                    200,
                    proxy_response(
                        &invocation,
                        &provider,
                        503,
                        serde_json::to_vec(&serde_json::json!({"message": secret_marker})).unwrap(),
                    ),
                ),
                "malformed_success" => (
                    200,
                    proxy_response(
                        &invocation,
                        &provider,
                        201,
                        secret_marker.as_bytes().to_vec(),
                    ),
                ),
                "provider_429" => (
                    200,
                    proxy_response(
                        &invocation,
                        &provider,
                        429,
                        serde_json::to_vec(&serde_json::json!({"message": secret_marker})).unwrap(),
                    ),
                ),
                _ => unreachable!(),
            };
            let host = TestApiServer::respond(TestHttpResponse::json(
                "POST",
                "/rpc/egress/http",
                status,
                response,
            ));
            let client = credential_client(&provider)
                .with_host_egress_proxy(HostEgressProxyClient::new(host.uri()).unwrap())
                .unwrap()
                .for_invocation(&invocation)
                .unwrap();
            let error = client
                .create_issue(
                    "octocat",
                    "hello-world",
                    &CreateIssueRequest {
                        title: "fixture issue".into(),
                        body: None,
                        assignees: None,
                        labels: None,
                        milestone: None,
                    },
                )
                .await
                .unwrap_err();
            match failure {
                "host_503" | "provider_503" => assert!(
                    matches!(
                        error,
                        GitHubError::MutationOutcomeUnknown { status: Some(503) }
                    ),
                    "{failure}: {error:?}"
                ),
                "provider_429" => assert!(matches!(
                    error,
                    GitHubError::MutationRejected { status: 429 }
                )),
                _ => assert!(matches!(
                    error,
                    GitHubError::MutationOutcomeUnknown { status: None }
                )),
            }
            assert!(!error.is_retryable());
            let mapped = error.to_fcp_error();
            assert!(matches!(
                mapped,
                FcpError::External {
                    retryable: false,
                    retry_after: None,
                    ..
                }
            ));
            assert!(!format!("{mapped:?}").contains(secret_marker));
            assert_no_provider_request(&provider);
            host.finish();
        }
    }

    #[fcp_async_core::runtime::test]
    async fn attributed_host_workflow_dispatch_accepts_an_empty_provider_response() {
        let provider = TcpListener::bind("127.0.0.1:0").unwrap();
        provider.set_nonblocking(true).unwrap();
        let invocation = proxy_invocation("github.trigger_workflow");
        let response = proxy_response(&invocation, &provider, 204, Vec::new());
        let host = TestApiServer::respond(TestHttpResponse::json(
            "POST",
            "/rpc/egress/http",
            200,
            response,
        ));
        let client = credential_client(&provider)
            .with_host_egress_proxy(HostEgressProxyClient::new(host.uri()).unwrap())
            .unwrap()
            .for_invocation(&invocation)
            .unwrap();
        client
            .trigger_workflow("octocat", "hello-world", "build.yml", "main", None)
            .await
            .unwrap();
        assert_eq!(client.total_requests(), 1);
        assert_no_provider_request(&provider);
        host.finish();
    }

    #[fcp_async_core::runtime::test]
    async fn host_response_decoded_body_obeys_the_operation_budget() {
        let provider = TcpListener::bind("127.0.0.1:0").unwrap();
        provider.set_nonblocking(true).unwrap();
        let invocation = proxy_invocation("github.get_repo");
        let limit = 1024 * 1024;
        // This fits the encoded host envelope allowance, but exceeds the
        // get_repo operation's decoded provider-response budget.
        let response = proxy_response(&invocation, &provider, 200, vec![b'x'; limit + 1]);
        let host = TestApiServer::respond(TestHttpResponse::json(
            "POST",
            "/rpc/egress/http",
            200,
            response,
        ));
        let client = credential_client(&provider)
            .with_host_egress_proxy(HostEgressProxyClient::new(host.uri()).unwrap())
            .unwrap()
            .for_invocation(&invocation)
            .unwrap();
        let error = client.get_repo("octocat", "hello-world").await.unwrap_err();
        assert!(matches!(
            error,
            GitHubError::ResponseTooLarge { limit: 1_048_576 }
        ));
        assert!(!error.is_retryable());
        assert_no_provider_request(&provider);
        host.finish();
    }

    #[fcp_async_core::runtime::test]
    async fn invocation_deadline_stops_a_dispatched_mutation_without_replay() {
        let provider = TcpListener::bind("127.0.0.1:0").unwrap();
        let host = TcpListener::bind("127.0.0.1:0").unwrap();
        provider.set_nonblocking(true).unwrap();
        host.set_nonblocking(true).unwrap();
        let host_url = format!("http://{}", host.local_addr().unwrap());
        let (observed_tx, observed_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let worker = thread::spawn(move || {
            let accept_deadline = std::time::Instant::now() + Duration::from_secs(2);
            let stream = loop {
                match host.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(
                            std::time::Instant::now() < accept_deadline,
                            "host request not received"
                        );
                        thread::sleep(Duration::from_millis(1));
                    }
                    Err(error) => panic!("accept host request: {error}"),
                }
            };
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(1)))
                .unwrap();
            let mut reader = BufReader::new(stream);
            let mut first_line = String::new();
            reader.read_line(&mut first_line).unwrap();
            assert!(first_line.starts_with("POST /rpc/egress/http "));
            let mut content_length = 0;
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if line == "\r\n" || line.is_empty() {
                    break;
                }
                if let Some((name, value)) = line.split_once(':') {
                    if name.eq_ignore_ascii_case("content-length") {
                        content_length = value.trim().parse::<usize>().unwrap();
                    }
                }
            }
            assert!((1..=65_536).contains(&content_length));
            reader.read_exact(&mut vec![0; content_length]).unwrap();
            observed_tx.send(()).unwrap();
            // Hold the connection without a response until the caller returns.
            // An independent outer guard bounds the test if deadline wiring breaks.
            release_rx.recv_timeout(Duration::from_secs(2)).unwrap();
            assert_no_provider_request(&host);
        });
        let mut invocation = proxy_invocation("github.trigger_workflow");
        invocation.deadline_ms = Some(100);
        let client = credential_client(&provider)
            .with_host_egress_proxy(HostEgressProxyClient::new(host_url).unwrap())
            .unwrap()
            .for_invocation(&invocation)
            .unwrap();
        let result = ExecutionContext::request_scoped(Duration::from_secs(1))
            .run(client.trigger_workflow("octocat", "hello-world", "build.yml", "main", None))
            .await;
        let _ = release_tx.send(());
        worker.join().unwrap();
        observed_rx.recv_timeout(Duration::from_secs(1)).unwrap();
        let error = result
            .expect("invocation deadline must expire before the outer test guard")
            .unwrap_err();
        assert!(matches!(
            error,
            GitHubError::MutationOutcomeUnknown { status: None }
        ));
        assert!(!error.is_retryable());
        assert_no_provider_request(&provider);
    }

    #[fcp_async_core::runtime::test]
    async fn shutdown_cancels_invocation_clones_before_host_dispatch() {
        let provider = TcpListener::bind("127.0.0.1:0").unwrap();
        let host = TcpListener::bind("127.0.0.1:0").unwrap();
        provider.set_nonblocking(true).unwrap();
        host.set_nonblocking(true).unwrap();
        let client = credential_client(&provider)
            .with_host_egress_proxy(
                HostEgressProxyClient::new(format!("http://{}", host.local_addr().unwrap()))
                    .unwrap(),
            )
            .unwrap();
        let scoped = client
            .for_invocation(&proxy_invocation("github.trigger_workflow"))
            .unwrap();
        client.shutdown();
        let error = scoped
            .trigger_workflow("octocat", "hello-world", "build.yml", "main", None)
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            GitHubError::MutationOutcomeUnknown { status: None }
        ));
        assert!(!error.is_retryable());
        assert_no_provider_request(&provider);
        assert_no_provider_request(&host);
    }

    #[test]
    fn test_github_client_debug_redacted() {
        let client = GitHubClient::new("ghp_super_secret").unwrap();
        let debug = format!("{client:?}");
        assert!(debug.contains("GitHubClient"));
        assert!(debug.contains("REDACTED"));
        assert!(!debug.contains("ghp_super_secret"));
    }

    #[test]
    fn test_github_client_with_base_url() {
        let client = GitHubClient::new("token")
            .unwrap()
            .with_base_url("https://github.example.com/api/v3");
        let debug = format!("{client:?}");
        assert!(debug.contains("github.example.com"));
    }

    #[test]
    fn test_github_client_with_retry_config() {
        let client = GitHubClient::new("token")
            .unwrap()
            .with_retry_config(5, 500, 30_000);
        let debug = format!("{client:?}");
        assert!(debug.contains("max_retries"));
    }

    #[test]
    fn test_github_client_total_requests_initial() {
        let client = GitHubClient::new("token").unwrap();
        assert_eq!(client.total_requests(), 0);
    }

    #[test]
    fn test_github_client_default_base_url() {
        assert_eq!(DEFAULT_BASE_URL, "https://api.github.com");
    }

    // ─── urlencoding additional tests ───────────────────────────────

    #[test]
    fn test_urlencoding_empty_string() {
        assert_eq!(urlencoding::encode(""), "");
    }

    #[test]
    fn test_urlencoding_only_safe_chars() {
        assert_eq!(
            urlencoding::encode("abc-def_ghi.jkl~mno"),
            "abc-def_ghi.jkl~mno"
        );
    }

    #[test]
    fn test_urlencoding_special_chars() {
        assert_eq!(urlencoding::encode("a&b=c"), "a%26b%3Dc");
    }

    #[test]
    fn test_urlencoding_unicode() {
        let encoded = urlencoding::encode("hello 世界");
        assert!(encoded.contains('%'));
        assert!(encoded.starts_with("hello%20"));
    }

    #[test]
    fn test_urlencoding_percent_encoding() {
        assert_eq!(urlencoding::encode("100%"), "100%25");
    }

    #[test]
    fn test_urlencoding_plus_sign() {
        assert_eq!(urlencoding::encode("a+b"), "a%2Bb");
    }

    #[test]
    fn test_urlencoding_slash() {
        assert_eq!(urlencoding::encode("path/to/file"), "path%2Fto%2Ffile");
    }

    #[test]
    fn test_urlencoding_hash() {
        assert_eq!(urlencoding::encode("a#b"), "a%23b");
    }

    #[test]
    fn test_urlencoding_question_mark() {
        assert_eq!(urlencoding::encode("q?a=1"), "q%3Fa%3D1");
    }

    // ─── parse_error_response tests ─────────────────────────────────

    // ─── URL injection prevention tests ──────────────────────────────

    #[test]
    fn test_validate_owner_repo_valid() {
        assert!(validate_owner_repo("octocat", "owner").is_ok());
        assert!(validate_owner_repo("my-org", "owner").is_ok());
        assert!(validate_owner_repo("my_repo", "repo").is_ok());
        assert!(validate_owner_repo("repo.name", "repo").is_ok());
        assert!(validate_owner_repo("a123", "owner").is_ok());
    }

    #[test]
    fn test_validate_owner_repo_rejects_slashes() {
        let result = validate_owner_repo("evil/../../etc", "owner");
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            GitHubError::ValidationError { .. }
        ));
    }

    #[test]
    fn test_validate_owner_repo_rejects_empty() {
        let result = validate_owner_repo("", "owner");
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            GitHubError::ValidationError { .. }
        ));
    }

    #[test]
    fn test_validate_owner_repo_rejects_spaces() {
        let result = validate_owner_repo("bad name", "owner");
        assert!(result.is_err());
    }

    #[test]
    fn test_validate_owner_repo_rejects_query_injection() {
        let result = validate_owner_repo("repo?admin=true", "repo");
        assert!(result.is_err());
    }

    #[test]
    fn test_validate_owner_repo_rejects_hash_fragment() {
        let result = validate_owner_repo("repo#fragment", "repo");
        assert!(result.is_err());
    }

    #[test]
    fn test_validate_owner_repo_rejects_unicode() {
        let result = validate_owner_repo("repo\u{0000}evil", "repo");
        assert!(result.is_err());
    }

    #[test]
    fn test_encode_path_simple() {
        assert_eq!(encode_path("src/main.rs"), "src/main.rs");
    }

    #[test]
    fn test_encode_path_with_spaces() {
        assert_eq!(encode_path("my dir/my file.rs"), "my%20dir/my%20file.rs");
    }

    #[test]
    fn test_encode_path_preserves_slashes() {
        assert_eq!(encode_path("a/b/c"), "a/b/c");
    }

    #[test]
    fn test_encode_path_special_chars() {
        assert_eq!(encode_path("dir/file#1.txt"), "dir/file%231.txt");
    }

    #[test]
    fn test_repository_selectors_reject_url_normalization_aliases() {
        for value in [".", ".."] {
            assert!(validate_owner_repo(value, "owner").is_err());
            assert!(validate_owner_repo(value, "repo").is_err());
        }
        for path in [
            ".",
            "..",
            "../secret",
            "src/../secret",
            "src/./file",
            "/secret",
            "src//file",
            "src/",
            "src\\file",
            "src/\nfile",
            "src/\0file",
        ] {
            assert!(validate_content_path(path).is_err(), "accepted {path:?}");
        }
        for path in [
            "",
            "src/main.rs",
            ".github/workflows/ci.yml",
            "a b/日本語#?.md",
            "%2e%2e/file",
        ] {
            validate_content_path(path).expect("literal repository path");
        }
        for workflow in [
            "",
            ".",
            "..",
            "../ci.yml",
            ".github/workflows/ci.yml",
            "a\\b.yml",
            "ci\nyml",
        ] {
            assert!(
                validate_workflow_id(workflow).is_err(),
                "accepted {workflow:?}"
            );
        }
        for workflow in ["123", "ci.yml", "ci build.yml"] {
            validate_workflow_id(workflow).expect("one workflow ID or filename");
        }
    }

    #[test]
    fn test_content_path_validation_stops_cross_repository_url_normalization() {
        let input = "../../../other-owner/private-repo/contents/secret";
        // Negative control: encoding segments alone does not stop URL
        // normalization from selecting another repository.
        let unsafe_url = reqwest::Url::parse(&format!(
            "https://api.github.com/repos/octocat/hello-world/contents/{}",
            encode_path(input)
        ))
        .unwrap();
        assert_eq!(
            unsafe_url.path(),
            "/repos/other-owner/private-repo/contents/secret"
        );
        assert!(validate_content_path(input).is_err());

        // Percent-encoded-looking names are ordinary filenames. Escaping the
        // percent signs keeps them from becoming URL dot segments or slashes.
        let literal = "%2e%2e/%2Fsecret";
        validate_content_path(literal).unwrap();
        let safe_url = reqwest::Url::parse(&format!(
            "https://api.github.com/repos/octocat/hello-world/contents/{}",
            encode_path(literal)
        ))
        .unwrap();
        assert_eq!(
            safe_url.path(),
            "/repos/octocat/hello-world/contents/%252e%252e/%252Fsecret"
        );
    }

    #[fcp_async_core::runtime::test]
    async fn github_transport_never_replays_post_below_sdk_admission() {
        let builder = || {
            let retry = reqwest::retry::for_host("127.0.0.1")
                .no_budget()
                .max_retries_per_request(2)
                .classify_fn(|response| {
                    if response.status() == Some(StatusCode::SERVICE_UNAVAILABLE) {
                        response.retryable()
                    } else {
                        response.success()
                    }
                });
            Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(2))
                .retry(retry)
        };

        // Control: reqwest can replay a POST before the application retry
        // loop sees any intermediate provider response.
        let control_server = TestApiServer::respond(
            TestHttpResponse::json(
                "POST",
                "/mutate",
                503,
                serde_json::json!({"message": "busy"}),
            )
            .with_request_count(3),
        );
        let control = builder().build().unwrap();
        let response = control
            .post(format!("{}/mutate", control_server.uri()))
            .body("one mutation")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        control_server.finish();

        let server = TestApiServer::respond(
            TestHttpResponse::json(
                "POST",
                "/mutate",
                503,
                serde_json::json!({"message": "busy"}),
            )
            .with_request_count(1),
        );
        let transport = build_github_http_transport(builder()).unwrap();
        let response = transport
            .post(format!("{}/mutate", server.uri()))
            .body("one mutation")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        server.finish();
    }

    #[test]
    fn test_encode_path_query_injection() {
        let encoded = encode_path("file?admin=true");
        assert!(encoded.contains("%3F"));
        assert!(!encoded.contains('?'));
    }

    #[test]
    fn test_encode_path_unicode() {
        let encoded = encode_path("docs/日本語.md");
        assert!(encoded.starts_with("docs/"));
        assert!(encoded.contains('%'));
    }

    #[fcp_async_core::runtime::test]
    async fn test_get_repo_rejects_path_traversal() {
        let client = GitHubClient::new("test_token")
            .unwrap()
            .with_base_url("http://localhost:1234");

        let result = client.get_repo("../admin", "hello-world").await;
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            GitHubError::ValidationError { .. }
        ));
    }

    #[fcp_async_core::runtime::test]
    async fn test_create_issue_rejects_invalid_owner() {
        let client = GitHubClient::new("test_token")
            .unwrap()
            .with_base_url("http://localhost:1234");

        let result = client
            .create_issue(
                "evil/owner",
                "repo",
                &CreateIssueRequest {
                    title: "test".into(),
                    body: None,
                    assignees: None,
                    labels: None,
                    milestone: None,
                },
            )
            .await;
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            GitHubError::ValidationError { .. }
        ));
    }

    #[fcp_async_core::runtime::test]
    async fn test_server_error_500() {
        let server = TestApiServer::respond(
            TestHttpResponse::json(
                "GET",
                "/repos/octocat/hello-world",
                500,
                serde_json::json!({
                    "message": "Internal Server Error"
                }),
            )
            .with_request_count(2),
        );

        let client = GitHubClient::new("test_token")
            .unwrap()
            .with_base_url(server.uri())
            .with_retry_config(1, 10, 100);

        let result = client.get_repo("octocat", "hello-world").await;
        server.finish();
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(err.is_retryable());
    }
}
