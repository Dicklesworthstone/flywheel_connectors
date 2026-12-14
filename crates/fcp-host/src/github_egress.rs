//! Bind GitHub's logical capability resources to one admitted HTTP request.
//!
//! The callback never supplies its own logical resource. The host retains this
//! projection of the original invocation under its live dispatch permit, checks
//! the exact provider request, then re-verifies the original signed capability.

use fcp_core::InvokeRequest;
use fcp_manifest::HostEgressHttpRequest;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use serde::de::{Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::Value;
use url::Url;

use crate::{HostError, HostResult};

const SET_ISSUE_STATE_MUTATION: &str =
    "mutation SetIssueState($id: ID!, $state: IssueState!) { updateIssue(input: {id: $id, state: $state}) { issue { id number state } } }";

const DEFAULT_API: &str = "https://api.github.com";
const URI_COMPONENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');
const REFUSAL: &str = "GitHub host-egress request does not match the admitted invocation";

fn refused() -> HostError {
    HostError::PreflightFailed(REFUSAL.to_owned())
}

/// A resource projection owned by the host's original admitted invocation.
///
/// This is not an authorization result: callers must still verify the original
/// capability, live permit, inventory policy, credential grant and destination.
/// Request data and mutation payloads are deliberately omitted from Debug.
pub struct GitHubHttpResourceBinding {
    connector: String,
    operation: String,
    method: &'static str,
    endpoint: String,
    resource: Option<String>,
    body: Option<Value>,
}

impl std::fmt::Debug for GitHubHttpResourceBinding {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("GitHubHttpResourceBinding")
            .finish_non_exhaustive()
    }
}

impl GitHubHttpResourceBinding {
    /// Identify the GitHub connector family without accepting lookalike names.
    #[must_use]
    pub fn applies_to(connector: &str) -> bool {
        connector == "fcp.github" || connector.starts_with("fcp.github:")
    }

    /// Project a GitHub HTTP operation from the original admitted request.
    ///
    /// Local GitHub operations and other connectors return `None`; that does
    /// not grant them a GitHub HTTP callback. Never construct this projection
    /// from callback-controlled parameters.
    ///
    /// # Errors
    /// Refuses malformed target, pagination or mutation fields.
    pub fn from_invocation(request: &InvokeRequest) -> HostResult<Option<Self>> {
        Self::from_operation(
            request.connector_id.as_str(),
            request.operation.as_str(),
            &request.input,
        )
    }

    /// Determine the connector's logical resource for a gateway admission check.
    ///
    /// # Errors
    /// Rejects unsupported operations and malformed selectors.
    pub fn invocation_resource(
        connector: &str,
        operation: &str,
        input: &Value,
    ) -> HostResult<Option<String>> {
        if !Self::applies_to(connector) {
            return Err(refused());
        }
        if operation == "github.process_webhook" {
            let payload = &input["payload"];
            let full_name = required_str(&payload["repository"], "full_name")?;
            let (owner, repo) = full_name.split_once('/').ok_or_else(refused)?;
            validate_repo_segment(owner)?;
            validate_repo_segment(repo)?;
            let delivery = required_str(payload, "delivery_id")?;
            validate_repo_segment(delivery)?;
            return Ok(Some(format!(
                "github://{owner}/{repo}/webhooks/deliveries/{delivery}"
            )));
        }
        Ok(Self::from_operation(connector, operation, input)?
            .ok_or_else(refused)?
            .resource)
    }

    fn from_operation(connector: &str, operation: &str, input: &Value) -> HostResult<Option<Self>> {
        if !Self::applies_to(connector) {
            return Ok(None);
        }
        if operation == "github.set_issue_state" {
            let node = required_str(input, "issue_node_id")?;
            let state = required_str(input, "state")?;
            if node.is_empty()
                || node.len() > 512
                || node.trim() != node
                || node.chars().any(char::is_control)
                || !matches!(state, "open" | "closed")
            {
                return Err(refused());
            }
            return Ok(Some(Self {
                connector: connector.to_owned(),
                operation: operation.to_owned(),
                method: "POST",
                endpoint: "/graphql".into(),
                resource: Some(format!("github:issue-node:{}", encode(node))),
                body: Some(serde_json::json!({
                    "query": SET_ISSUE_STATE_MUTATION,
                    "variables": {"id": node, "state": state.to_ascii_uppercase()}
                })),
            }));
        }
        let search = match operation {
            "github.search_issues" => Some("issues"),
            "github.search_repos" => Some("repositories"),
            "github.search_code" => Some("code"),
            _ => None,
        };
        if let Some(collection) = search {
            let query = encode(required_str(input, "query")?);
            let (page, per_page) = pagination(input, true)?;
            return Ok(Some(Self {
                connector: connector.to_owned(),
                operation: operation.to_owned(),
                method: "GET",
                endpoint: format!("/search/{collection}?q={query}&page={page}&per_page={per_page}"),
                // Search has no connector-defined logical repository resource.
                // Retain the host's existing URL-scoped resource verification;
                // a repository-only grant must not silently authorize search.
                resource: None,
                body: None,
            }));
        }
        if !matches!(
            operation,
            "github.get_repo"
                | "github.create_issue"
                | "github.add_issue_comment"
                | "github.list_issue_comments"
                | "github.get_issue"
                | "github.list_issues"
                | "github.list_pull_requests"
                | "github.create_pull_request"
                | "github.get_pull_request"
                | "github.merge_pull_request"
                | "github.list_workflows"
                | "github.trigger_workflow"
                | "github.get_file_content"
        ) {
            return Ok(None);
        }
        let owner = required_str(input, "owner")?;
        let repo = required_str(input, "repo")?;
        validate_repo_segment(owner)?;
        validate_repo_segment(repo)?;
        let repository = format!("github://{owner}/{repo}");
        let prefix = format!("/repos/{owner}/{repo}");
        let (method, suffix, resource_suffix) = match operation {
            "github.list_issues" | "github.list_pull_requests" => {
                let state = input.get("state").map_or(Ok("open"), |value| {
                    value
                        .as_str()
                        .filter(|s| matches!(*s, "open" | "closed" | "all"))
                        .ok_or_else(refused)
                })?;
                let (page, per_page) = pagination(input, false)?;
                let pulls = operation == "github.list_pull_requests";
                let collection = if pulls { "/pulls" } else { "/issues" };
                let mut suffix = format!("{collection}?state={state}&page={page}&per_page={per_page}");
                if pulls {
                    append_pull_filters(&mut suffix, input)?;
                }
                append_issue_cursor(&mut suffix, input)?;
                ("GET", suffix, collection.to_owned())
            }
            "github.add_issue_comment" | "github.list_issue_comments" => {
                let number = required_u32(input, "issue_number")?;
                if number == 0 {
                    return Err(refused());
                }
                let resource = format!("/issues/{number}/comments");
                if operation == "github.add_issue_comment" {
                    if required_str(input, "body")?.trim().is_empty() {
                        return Err(refused());
                    }
                    ("POST", resource.clone(), resource)
                } else {
                    let (page, per_page) = pagination(input, false)?;
                    let mut suffix = format!("{resource}?page={page}&per_page={per_page}");
                    append_issue_cursor(&mut suffix, input)?;
                    ("GET", suffix, resource)
                }
            }
            "github.create_issue" => ("POST", "/issues".to_owned(), "/issues".to_owned()),
            "github.get_issue" => {
                let suffix = format!("/issues/{}", required_u32(input, "issue_number")?);
                ("GET", suffix.clone(), suffix)
            }
            "github.create_pull_request" => ("POST", "/pulls".to_owned(), "/pulls".to_owned()),
            "github.get_pull_request" | "github.merge_pull_request" => {
                let resource = format!("/pulls/{}", required_u32(input, "pull_number")?);
                if operation == "github.merge_pull_request" {
                    ("PUT", format!("{resource}/merge"), resource)
                } else {
                    ("GET", resource.clone(), resource)
                }
            }
            "github.list_workflows" => {
                let (page, per_page) = pagination(input, false)?;
                (
                    "GET",
                    format!("/actions/workflows?page={page}&per_page={per_page}"),
                    "/actions/workflows".to_owned(),
                )
            }
            "github.trigger_workflow" => {
                let workflow = required_str(input, "workflow_id")?;
                if workflow.is_empty()
                    || matches!(workflow, "." | "..")
                    || workflow.contains(['/', '\\'])
                    || workflow.chars().any(char::is_control)
                {
                    return Err(refused());
                }
                (
                    "POST",
                    format!("/actions/workflows/{}/dispatches", encode(workflow)),
                    format!("/actions/workflows/{workflow}"),
                )
            }
            "github.get_file_content" => {
                let path = required_str(input, "path")?;
                if !path.is_empty()
                    && (path
                        .split('/')
                        .any(|part| part.is_empty() || matches!(part, "." | ".."))
                        || path.contains('\\')
                        || path.chars().any(char::is_control))
                {
                    return Err(refused());
                }
                let encoded = path.split('/').map(encode).collect::<Vec<_>>().join("/");
                let mut suffix = format!("/contents/{encoded}");
                if let Some(git_ref) = input.get("ref") {
                    let git_ref = git_ref
                        .as_str()
                        .filter(|value| !value.trim().is_empty())
                        .ok_or_else(refused)?;
                    suffix.push_str("?ref=");
                    suffix.push_str(&encode(git_ref));
                }
                ("GET", suffix, format!("/contents/{path}"))
            }
            _ => ("GET", String::new(), String::new()),
        };
        Ok(Some(Self {
            connector: connector.to_owned(),
            operation: operation.to_owned(),
            method,
            endpoint: format!("{prefix}{suffix}"),
            resource: Some(format!("{repository}{resource_suffix}")),
            body: mutation_body(operation, input)?,
        }))
    }

    /// Check an exact callback against the retained admission and host config.
    ///
    /// Repository operations return the same `github://` resource used by the
    /// connector's capability verifier. Searches retain URL-scoped checks.
    /// GitHub Enterprise API prefixes are preserved; neither a callback URL nor
    /// a caller-supplied logical URI can select a different provider or path.
    ///
    /// # Errors
    /// Refuses a changed operation, method, destination, query or mutation body.
    /// Error text never includes input, URLs or request bodies.
    pub fn resource_uris(
        &self,
        request: &HostEgressHttpRequest,
        connector_config: Option<&Value>,
    ) -> HostResult<Vec<String>> {
        if request.context.connector_id != self.connector
            || request.context.operation_id != self.operation
            || request.method != self.method
        {
            return Err(refused());
        }
        match (&self.body, &request.body) {
            (None, None) => {}
            (Some(expected), Some(body)) => {
                let actual: UniqueJson =
                    serde_json::from_slice(body.as_bytes()).map_err(|_| refused())?;
                if actual.0 != *expected {
                    return Err(refused());
                }
            }
            _ => return Err(refused()),
        }
        let base = connector_config
            .and_then(|config| config.get("base_url"))
            .map_or(Ok(DEFAULT_API), |value| value.as_str().ok_or_else(refused))?;
        let base = Url::parse(base).map_err(|_| refused())?;
        if !matches!(base.scheme(), "http" | "https")
            || base.host_str().is_none()
            || !base.username().is_empty()
            || base.password().is_some()
            || base.query().is_some()
            || base.fragment().is_some()
        {
            return Err(refused());
        }
        // Match the connector's canonical base and RFC 3986 component encoding
        // exactly. Parsing the callback first would erase dot segments and let
        // alternate path/query representations evade this admission check.
        let base = base.as_str().trim_end_matches('/');
        let expected = if self.operation == "github.set_issue_state"
            && let Some(server) = base.strip_suffix("/api/v3")
        {
            format!("{server}/api/graphql")
        } else {
            format!("{base}{}", self.endpoint)
        };
        if request.url != expected {
            return Err(refused());
        }
        Ok(vec![self.resource.clone().unwrap_or(expected)])
    }
}

pub(crate) fn encode(value: &str) -> String {
    utf8_percent_encode(value, URI_COMPONENT).to_string()
}

fn required_str<'a>(input: &'a Value, field: &str) -> HostResult<&'a str> {
    input.get(field).and_then(Value::as_str).ok_or_else(refused)
}

fn required_u32(input: &Value, field: &str) -> HostResult<u32> {
    input
        .get(field)
        .and_then(Value::as_u64)
        .and_then(|value| u32::try_from(value).ok())
        .ok_or_else(refused)
}

fn validate_repo_segment(value: &str) -> HostResult<()> {
    if value.is_empty()
        || matches!(value, "." | "..")
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_'))
    {
        return Err(refused());
    }
    Ok(())
}

fn pagination(input: &Value, search: bool) -> HostResult<(u32, u32)> {
    let page = input
        .get("page")
        .map_or(Ok(1), |_| required_u32(input, "page"))?;
    let per_page = input
        .get("per_page")
        .map_or(Ok(100), |_| required_u32(input, "per_page"))?;
    if page == 0
        || !(1..=100).contains(&per_page)
        || (search && u64::from(page - 1) * u64::from(per_page) >= 1_000)
    {
        return Err(refused());
    }
    Ok((page, per_page))
}

fn append_pull_filters(suffix: &mut String, input: &Value) -> HostResult<()> {
    let valid_branch = |name: &str| {
        !name.is_empty() && !name.contains([':', ' ']) && !name.chars().any(char::is_control)
    };
    for field in ["head", "base", "sort", "direction"] {
        let Some(value) = input.get(field) else {
            continue;
        };
        let value = value.as_str().ok_or_else(refused)?;
        let valid = match field {
            "head" => {
                let (owner, branch) = value.split_once(':').ok_or_else(refused)?;
                validate_repo_segment(owner)?;
                valid_branch(branch)
            }
            "base" => valid_branch(value),
            "sort" => matches!(value, "created" | "updated" | "popularity" | "long-running"),
            "direction" => matches!(value, "asc" | "desc"),
            _ => false,
        };
        if !valid {
            return Err(refused());
        }
        suffix.push('&');
        suffix.push_str(field);
        suffix.push('=');
        suffix.push_str(&encode(value));
    }
    Ok(())
}

fn append_issue_cursor(suffix: &mut String, input: &Value) -> HostResult<()> {
    if let Some(after) = input.get("after") {
        let cursor = after
            .as_str()
            .filter(|s| !s.is_empty() && s.len() <= 4096 && !s.chars().any(char::is_control))
            .ok_or_else(refused)?;
        suffix.push_str("&after=");
        suffix.push_str(&encode(cursor));
    }
    Ok(())
}

fn mutation_body(operation: &str, input: &Value) -> HostResult<Option<Value>> {
    let (required, optional): (&[&'static str], &[&'static str]) = match operation {
        "github.add_issue_comment" => (&["body"], &[]),
        "github.create_issue" => (&["title"], &["body", "assignees", "labels", "milestone"]),
        "github.create_pull_request" => (&["title", "head", "base"], &["body", "draft"]),
        "github.merge_pull_request" => (
            &[],
            &["commit_title", "commit_message", "merge_method", "sha"],
        ),
        "github.trigger_workflow" => {
            let mut body = serde_json::json!({"ref": required_str(input, "ref")?});
            if let Some(inputs) = input.get("inputs") {
                if !inputs.as_object().is_some_and(|object| object.len() <= 25) {
                    return Err(refused());
                }
                body["inputs"] = inputs.clone();
            }
            return Ok(Some(body));
        }
        _ => return Ok(None),
    };
    let mut fields = serde_json::Map::new();
    for &name in required {
        fields.insert(
            name.to_owned(),
            Value::String(required_str(input, name)?.to_owned()),
        );
    }
    for &name in optional {
        if let Some(value) = input.get(name) {
            // Omitting a malformed option can change the approved effect,
            // including turning an expected-head merge into an unguarded one.
            let valid = match name {
                "assignees" | "labels" => value
                    .as_array()
                    .is_some_and(|values| values.iter().all(Value::is_string)),
                "milestone" => value
                    .as_u64()
                    .is_some_and(|number| number != 0 && u32::try_from(number).is_ok()),
                "draft" => value.is_boolean(),
                "merge_method" => matches!(value.as_str(), Some("merge" | "squash" | "rebase")),
                "sha" => value
                    .as_str()
                    .is_some_and(|sha| !sha.is_empty() && !sha.chars().any(char::is_whitespace)),
                _ => value.is_string(),
            };
            if !valid {
                return Err(refused());
            }
            fields.insert(name.to_owned(), value.clone());
        }
    }
    Ok(Some(Value::Object(fields)))
}

// Comparing semantic JSON ignores harmless object ordering, but ordinary Value
// deserialization discards duplicate properties. Refuse them recursively before
// comparing so the host and provider cannot disagree about an approved payload.
pub(crate) struct UniqueJson(pub(crate) Value);

impl<'de> Deserialize<'de> for UniqueJson {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(UniqueJsonVisitor)
    }
}

struct UniqueJsonVisitor;

impl<'de> Visitor<'de> for UniqueJsonVisitor {
    type Value = UniqueJson;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("JSON without duplicate properties")
    }

    fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
        Ok(UniqueJson(Value::Null))
    }

    fn visit_bool<E: serde::de::Error>(self, value: bool) -> Result<Self::Value, E> {
        Ok(UniqueJson(Value::Bool(value)))
    }

    fn visit_i64<E: serde::de::Error>(self, value: i64) -> Result<Self::Value, E> {
        Ok(UniqueJson(value.into()))
    }

    fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<Self::Value, E> {
        Ok(UniqueJson(value.into()))
    }

    fn visit_f64<E: serde::de::Error>(self, value: f64) -> Result<Self::Value, E> {
        serde_json::Number::from_f64(value)
            .map(|number| UniqueJson(Value::Number(number)))
            .ok_or_else(|| E::custom("invalid JSON number"))
    }

    fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
        Ok(UniqueJson(Value::String(value.to_owned())))
    }

    fn visit_string<E: serde::de::Error>(self, value: String) -> Result<Self::Value, E> {
        Ok(UniqueJson(Value::String(value)))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut sequence: A) -> Result<Self::Value, A::Error> {
        let mut values = Vec::new();
        while let Some(UniqueJson(value)) = sequence.next_element()? {
            values.push(value);
        }
        Ok(UniqueJson(Value::Array(values)))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut values = serde_json::Map::new();
        while let Some((name, UniqueJson(value))) = map.next_entry::<String, UniqueJson>()? {
            if values.insert(name, value).is_some() {
                return Err(serde::de::Error::custom("duplicate JSON property"));
            }
        }
        Ok(UniqueJson(Value::Object(values)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fcp_manifest::{Base64Bytes, HostEgressContext};
    use serde_json::json;

    fn binding(operation: &str, input: Value) -> GitHubHttpResourceBinding {
        GitHubHttpResourceBinding::from_operation("fcp.github", operation, &input)
            .unwrap()
            .unwrap()
    }

    fn request(
        operation: &str,
        method: &str,
        url: &str,
        body: Option<Value>,
    ) -> HostEgressHttpRequest {
        HostEgressHttpRequest {
            context: HostEgressContext {
                connector_id: "fcp.github".to_owned(),
                operation_id: operation.to_owned(),
                zone_id: "z:work".to_owned(),
                request_id: "original-invocation".to_owned(),
                correlation_id: None,
                capability_token_cbor_b64: "original-signed-token".to_owned(),
                invocation_permit: Some("live-host-permit".to_owned()),
            },
            url: url.to_owned(),
            method: method.to_owned(),
            headers: Vec::new(),
            body: body.map(|value| Base64Bytes::from_vec(serde_json::to_vec(&value).unwrap())),
            credential_id: None,
        }
    }

    #[test]
    fn github_egress_maps_every_repository_operation_to_its_logical_scope() {
        let cases = [
            ("github.get_repo", json!({}), "GET", "", "", None),
            (
                "github.list_pull_requests",
                json!({}),
                "GET",
                "/pulls?state=open&page=1&per_page=100",
                "/pulls",
                None,
            ),
            (
                "github.list_issue_comments",
                json!({"issue_number": 42}),
                "GET",
                "/issues/42/comments?page=1&per_page=100",
                "/issues/42/comments",
                None,
            ),
            ("github.list_issues", json!({"state":"all", "page":2, "after":"next/+=="}),
                "GET", "/issues?state=all&page=2&per_page=100&after=next%2F%2B%3D%3D", "/issues", None),
            (
                "github.get_issue",
                json!({"issue_number": 42}),
                "GET",
                "/issues/42",
                "/issues/42",
                None,
            ),
            (
                "github.create_issue",
                json!({"title": "Review"}),
                "POST",
                "/issues",
                "/issues",
                Some(json!({"title": "Review"})),
            ),
            (
                "github.get_pull_request",
                json!({"pull_number": 7}),
                "GET",
                "/pulls/7",
                "/pulls/7",
                None,
            ),
            (
                "github.create_pull_request",
                json!({"title": "Change", "head": "feature", "base": "main", "draft": false}),
                "POST",
                "/pulls",
                "/pulls",
                Some(json!({"title": "Change", "head": "feature", "base": "main", "draft": false})),
            ),
            (
                "github.merge_pull_request",
                json!({"pull_number": 7, "sha": "approved-head", "merge_method": "squash"}),
                "PUT",
                "/pulls/7/merge",
                "/pulls/7",
                Some(json!({"sha": "approved-head", "merge_method": "squash"})),
            ),
            (
                "github.list_workflows",
                json!({}),
                "GET",
                "/actions/workflows?page=1&per_page=100",
                "/actions/workflows",
                None,
            ),
            (
                "github.trigger_workflow",
                json!({"workflow_id": "build nightly.yml", "ref": "main", "inputs": {"fast": true}}),
                "POST",
                "/actions/workflows/build%20nightly.yml/dispatches",
                "/actions/workflows/build nightly.yml",
                Some(json!({"inputs": {"fast": true}, "ref": "main"})),
            ),
            (
                "github.get_file_content",
                json!({"path": ""}),
                "GET",
                "/contents/",
                "/contents/",
                None,
            ),
        ];
        for (operation, mut input, method, endpoint, resource, body) in cases {
            input["owner"] = json!("octocat");
            input["repo"] = json!("hello-world");
            let binding = binding(operation, input);
            let request = request(
                operation,
                method,
                &format!("{DEFAULT_API}/repos/octocat/hello-world{endpoint}"),
                body,
            );
            assert_eq!(
                binding.resource_uris(&request, None).unwrap(),
                [format!("github://octocat/hello-world{resource}")],
                "{operation}"
            );
        }
    }

    #[test]
    fn repository_issue_listing_binds_repository_state_page_and_cursor() {
        let op = "github.list_issues";
        let input = json!({"owner":"a","repo":"b","state":"closed","page":2,"per_page":1,"after":"opaque/+", "resource_uri":"github://other/repo/issues"});
        let binding = binding(op, input.clone());
        let url = format!(
            "{DEFAULT_API}/repos/a/b/issues?state=closed&page=2&per_page=1&after=opaque%2F%2B"
        );
        assert_eq!(
            GitHubHttpResourceBinding::invocation_resource("fcp.github:work:1", op, &input)
                .unwrap()
                .as_deref(),
            Some("github://a/b/issues")
        );
        assert_eq!(
            binding
                .resource_uris(&request(op, "GET", &url, None), None)
                .unwrap(),
            ["github://a/b/issues"]
        );
        for replacement in [
            url.replace("closed", "all"),
            url.replace("page=2", "page=10"),
            url.replace("per_page=1", "per_page=2"),
            url.replace("opaque", "changed"),
            url.replace("/a/b/", "/x/y/"),
        ] {
            assert!(
                binding
                    .resource_uris(&request(op, "GET", &replacement, None), None)
                    .is_err()
            );
        }
    }

    #[test]
    fn pull_listing_binds_filters_pagination_and_read_authority_to_one_collection() {
        let op = "github.list_pull_requests";
        let input = json!({
            "owner":"o", "repo":"r", "state":"all", "page":2, "per_page":1,
            "head":"fork:fix/a+b", "base":"release/1&2", "sort":"updated", "direction":"asc",
            "after":"cursor/+=", "resource_uri":"github://o/r/issues"
        });
        let ctx = binding(op, input.clone());
        let url = format!(
            "{DEFAULT_API}/repos/o/r/pulls?state=all&page=2&per_page=1&head=fork%3Afix%2Fa%2Bb&base=release%2F1%262&sort=updated&direction=asc&after=cursor%2F%2B%3D"
        );
        assert_eq!(
            GitHubHttpResourceBinding::invocation_resource("fcp.github", op, &input)
                .unwrap()
                .as_deref(),
            Some("github://o/r/pulls")
        );
        assert_eq!(
            ctx.resource_uris(&request(op, "GET", &url, None), None).unwrap(),
            ["github://o/r/pulls"]
        );
        for (method, substitute) in [
            ("POST", url.clone()),
            ("GET", url.replace("/r/pulls", "/r/issues")),
            ("GET", url.replace("/o/r/", "/o/other/")),
            ("GET", url.replace("all", "closed")),
            ("GET", url.replace("fork", "other")),
            ("GET", url.replace("release", "other")),
            ("GET", url.replace("updated", "created")),
            ("GET", url.replace("asc", "desc")),
            ("GET", url.replace("page=2", "page=3")),
            ("GET", url.replace("cursor", "changed")),
            ("GET", format!("{url}&base=main")),
        ] {
            assert!(
                ctx.resource_uris(&request(op, method, &substitute, None), None)
                    .is_err()
            );
        }
        for (field, value) in [
            ("head", json!("branch")),
            ("head", json!("bad/owner:branch")),
            ("base", json!("")),
            ("state", json!("merged")),
            ("sort", json!("invalid")),
            ("direction", json!("up")),
            ("after", json!(false)),
            ("per_page", json!(101)),
        ] {
            let mut malformed = input.clone();
            malformed[field] = value;
            assert!(
                GitHubHttpResourceBinding::invocation_resource("fcp.github", op, &malformed)
                    .is_err()
            );
        }
    }

    #[test]
    fn comment_listing_binds_thread_method_and_continuation() {
        let op = "github.list_issue_comments";
        let input = json!({
            "owner":"o", "repo":"r", "issue_number":42, "page":2, "per_page":5,
            "after":"next/+=", "resource_uri":"github://o/r/issues/9/comments"
        });
        let ctx = binding(op, input.clone());
        let url = format!(
            "{DEFAULT_API}/repos/o/r/issues/42/comments?page=2&per_page=5&after=next%2F%2B%3D"
        );
        let scope = "github://o/r/issues/42/comments";
        assert_eq!(
            GitHubHttpResourceBinding::invocation_resource("fcp.github", op, &input)
                .unwrap()
                .as_deref(),
            Some(scope)
        );
        assert_eq!(
            ctx.resource_uris(&request(op, "GET", &url, None), None)
                .unwrap(),
            [scope]
        );
        for (method, endpoint) in [
            ("POST", url.clone()),
            ("GET", url.replace("/42/", "/9/")),
            ("GET", url.replace("page=2", "page=3")),
            ("GET", url.replace("next", "substitute")),
        ] {
            assert!(
                ctx.resource_uris(&request(op, method, &endpoint, None), None)
                    .is_err()
            );
        }
        for (field, value) in [
            ("issue_number", json!(0)),
            ("per_page", json!(101)),
            ("after", json!("")),
        ] {
            let mut malformed = input.clone();
            malformed[field] = value;
            assert!(
                GitHubHttpResourceBinding::invocation_resource("fcp.github", op, &malformed)
                    .is_err()
            );
        }
    }

    #[test]
    fn issue_state_binds_the_graphql_document_variables_and_provider() {
        let op = "github.set_issue_state";
        let node = "I_legacy+/=";
        let input = json!({"issue_node_id":node,"state":"closed","owner":"ignored","resource_uri":"forged"});
        let ctx = binding(op, input.clone());
        let scope = "github:issue-node:I_legacy%2B%2F%3D";
        assert_eq!(
            GitHubHttpResourceBinding::invocation_resource("fcp.github", op, &input)
                .unwrap().as_deref(),
            Some(scope)
        );
        let github = "https://api.github.com/graphql";
        let expected = json!({
            "query": SET_ISSUE_STATE_MUTATION,
            "variables": {"id":node,"state":"CLOSED"}
        });
        let good = request(op, "POST", github, Some(expected.clone()));
        assert_eq!(ctx.resource_uris(&good, None).unwrap(), [scope]);
        let ghes = json!({"base_url":"https://git.example.test/api/v3/"});
        let enterprise = request(op, "POST", "https://git.example.test/api/graphql", Some(expected.clone()));
        assert_eq!(ctx.resource_uris(&enterprise, Some(&ghes)).unwrap(), [scope]);
        assert!(ctx.resource_uris(&good, Some(&ghes)).is_err());
        for (field, invalid) in [
            ("query", json!("mutation { otherMutation { id } }")),
            ("variables", json!({"id":"different","state":"CLOSED"})),
            ("variables", json!({"id":node,"state":"OPEN"})),
            ("variables", json!({"id":node,"state":"CLOSED","title":"substituted"})),
            ("operationName", json!("anotherOperation")),
        ] {
            let mut body = expected.clone();
            body[field] = invalid;
            assert!(ctx.resource_uris(&request(op, "POST", github, Some(body)), None).is_err());
        }
        for (method, url) in [
            ("GET", github),
            ("POST", "https://api.github.com/repos/org/project/issues/1"),
        ] {
            assert!(ctx.resource_uris(&request(op, method, url, Some(expected.clone())), None).is_err());
        }
        for (id, state) in [("", "closed"), (" I_1", "open"), ("I_1", "all")] {
            assert!(GitHubHttpResourceBinding::invocation_resource(
                "fcp.github", op, &json!({"issue_node_id":id,"state":state})
            ).is_err());
        }
    }

    #[test]
    fn conversation_comment_binds_the_issue_and_exact_markdown_body() {
        let op = "github.add_issue_comment";
        let input = json!({
            "owner": "org",
            "repo": "project",
            "issue_number": 42,
            "body": "reviewed",
            "resource_uri": "forged"
        });
        let binding = binding(op, input.clone());
        let endpoint = format!("{DEFAULT_API}/repos/org/project/issues/42/comments");
        assert_eq!(
            GitHubHttpResourceBinding::invocation_resource("fcp.github", op, &input)
                .unwrap()
                .as_deref(),
            Some("github://org/project/issues/42/comments")
        );
        assert_eq!(
            binding
                .resource_uris(
                    &request(op, "POST", &endpoint, Some(json!({"body":"reviewed"}))),
                    None
                )
                .unwrap(),
            ["github://org/project/issues/42/comments"]
        );
        for (url, body) in [
            (endpoint.replace("/42/", "/7/"), json!({"body":"reviewed"})),
            (
                endpoint.replace("/issues/", "/pulls/"),
                json!({"body":"reviewed"}),
            ),
            (endpoint.clone(), json!({"body":"substituted"})),
            (endpoint, json!({"body":"reviewed","path":"src/lib.rs"})),
        ] {
            assert!(
                binding
                    .resource_uris(&request(op, "POST", &url, Some(body)), None)
                    .is_err()
            );
        }
        for (field, bad) in [
            ("issue_number", json!(0)),
            ("issue_number", json!(-1)),
            ("body", json!("  ")),
            ("body", json!(null)),
        ] {
            let mut request = input.clone();
            request[field] = bad;
            assert!(
                GitHubHttpResourceBinding::invocation_resource("fcp.github", op, &request).is_err()
            );
        }
    }

    #[test]
    fn malformed_write_options_never_project_to_an_unconditional_request() {
        let issue = "github.create_issue";
        let pull = "github.create_pull_request";
        let merge = "github.merge_pull_request";
        for (operation, field, bad) in [
            (issue, "milestone", json!(0)),
            (issue, "milestone", json!(4_294_967_296_u64)),
            (issue, "milestone", json!("3")),
            (issue, "assignees", json!(["one", null])),
            (issue, "labels", json!(["one", 2])),
            (pull, "draft", json!("false")),
            (pull, "body", json!(false)),
            (merge, "sha", json!(null)),
            (merge, "sha", json!(" ")),
            (merge, "sha", json!(["abc"])),
            (merge, "merge_method", json!("force")),
            (merge, "commit_title", json!(true)),
            (merge, "commit_message", json!({})),
        ] {
            let mut input = json!({
                "owner": "o", "repo": "r", "title": "Approved", "head": "topic",
                "base": "main", "pull_number": 7
            });
            input[field] = bad;
            assert!(
                GitHubHttpResourceBinding::invocation_resource("fcp.github", operation, &input)
                    .is_err(),
                "{operation} accepted malformed {field}"
            );
        }
    }

    #[test]
    fn merge_callback_must_preserve_head_guard_and_commit_metadata() {
        let operation = "github.merge_pull_request";
        let url = "https://api.github.com/repos/o/r/pulls/7/merge";
        let approved = json!({
            "sha":"b1690e8e14dcaf37d76cc18e40b2311690f39bab",
            "commit_title":"Approved", "commit_message":"Reviewed", "merge_method":"squash"
        });
        let mut input = approved.clone();
        input["owner"] = json!("o");
        input["repo"] = json!("r");
        input["pull_number"] = json!(7);
        let ctx = binding(operation, input);
        let check = |body| ctx.resource_uris(&request(operation, "PUT", url, Some(body)), None);
        assert!(check(approved.clone()).is_ok());
        for field in ["sha", "commit_title", "commit_message", "merge_method"] {
            let mut altered = approved.clone();
            assert!(altered.as_object_mut().unwrap().remove(field).is_some());
            assert!(check(altered.clone()).is_err());
            altered[field] = json!("changed");
            assert!(check(altered).is_err());
        }
    }

    #[test]
    fn github_egress_search_keeps_url_scope_and_exact_admitted_query() {
        for (operation, collection) in [
            ("github.search_issues", "issues"),
            ("github.search_repos", "repositories"),
            ("github.search_code", "code"),
        ] {
            let binding = binding(
                operation,
                json!({"query": "repo:octocat/hello-world is:open +label", "page": 2, "per_page": 50}),
            );
            let url = format!(
                "{DEFAULT_API}/search/{collection}?q=repo%3Aoctocat%2Fhello-world%20is%3Aopen%20%2Blabel&page=2&per_page=50"
            );
            let request = request(operation, "GET", &url, None);
            assert_eq!(binding.resource_uris(&request, None).unwrap(), [url]);
            for changed_query in [
                "q=repo%3Aother%2Frepo&page=2&per_page=50",
                "q=repo%3Aoctocat%2Fhello-world%20is%3Aopen%20%2Blabel&page=3&per_page=50",
                "q=anything&q=approved&page=2&per_page=50",
            ] {
                let mut changed = request.clone();
                changed.url = format!("{DEFAULT_API}/search/{collection}?{changed_query}");
                assert!(binding.resource_uris(&changed, None).is_err());
            }
        }
    }

    #[test]
    fn github_egress_binds_provider_method_route_and_query_even_with_a_broad_grant() {
        let operation = "github.get_repo";
        let binding = binding(
            operation,
            json!({"owner": "octocat", "repo": "hello-world"}),
        );
        let original = request(
            operation,
            "GET",
            "https://api.github.com/repos/octocat/hello-world",
            None,
        );
        for url in [
            "https://api.github.com/repos/other/hello-world",
            "https://api.github.com/repos/octocat/other",
            "https://api.github.com/repos/octocat/hello-world/issues",
            "https://api.github.com/repos/octocat/hello-world?redirect=elsewhere",
            "https://api.github.com/repos/octocat/hello-world#fragment",
            "https://evil.example/repos/octocat/hello-world",
            "https://api.github.com:444/repos/octocat/hello-world",
            "https://user@api.github.com/repos/octocat/hello-world",
            "https://api.github.com/repos/elsewhere/../octocat/hello-world",
            "https://api.github.com/repos/octocat/%68ello-world",
            "https://api.github.com/repos/octocat/hello-world%2Fissues",
        ] {
            let mut changed = original.clone();
            changed.url = url.to_owned();
            assert!(binding.resource_uris(&changed, None).is_err(), "{url}");
        }
        let mut changed = original.clone();
        changed.method = "DELETE".to_owned();
        assert!(binding.resource_uris(&changed, None).is_err());
        changed = original.clone();
        changed.context.operation_id = "github.create_issue".to_owned();
        assert!(binding.resource_uris(&changed, None).is_err());
        changed = original.clone();
        changed.context.connector_id = "fcp.github.lookalike".to_owned();
        assert!(binding.resource_uris(&changed, None).is_err());
        changed = original;
        changed.body = Some(Base64Bytes::from_vec(Vec::new()));
        assert!(binding.resource_uris(&changed, None).is_err());
    }

    #[test]
    fn github_egress_preserves_enterprise_prefix_and_literal_content_components() {
        let operation = "github.get_file_content";
        let binding = binding(
            operation,
            json!({"owner": "Octocat", "repo": "Hello.World", "path": "dir/%2e%2e/naïve file.rs", "ref": "release/next+tag"}),
        );
        let request = request(
            operation,
            "GET",
            "https://enterprise.example/api/v3/repos/Octocat/Hello.World/contents/dir/%252e%252e/na%C3%AFve%20file.rs?ref=release%2Fnext%2Btag",
            None,
        );
        let config = json!({"base_url": "https://ENTERPRISE.example:443/api/v3///"});
        assert_eq!(
            binding.resource_uris(&request, Some(&config)).unwrap(),
            ["github://Octocat/Hello.World/contents/dir/%2e%2e/naïve file.rs"]
        );
        for base in [
            "https://enterprise.example",
            "https://enterprise.example/api/v2",
            "https://user@enterprise.example/api/v3",
            "https://enterprise.example/api/v3?query=bad",
            "https://enterprise.example/api/v3#fragment",
        ] {
            assert!(
                binding
                    .resource_uris(&request, Some(&json!({"base_url": base})))
                    .is_err()
            );
        }
        let mut changed = request.clone();
        changed.url = request.url.replace("%252e%252e", "%2e%2e");
        assert!(binding.resource_uris(&changed, Some(&config)).is_err());
        changed.url = request.url.replace("release%2Fnext%2Btag", "main");
        assert!(binding.resource_uris(&changed, Some(&config)).is_err());
    }

    #[test]
    fn github_egress_mutation_payload_is_order_independent_but_not_mutable_or_ambiguous() {
        let operation = "github.create_issue";
        let binding = binding(
            operation,
            json!({"owner": "octocat", "repo": "hello-world", "title": "approved secret title", "labels": ["approved"], "assignees": ["octocat"], "milestone": 3}),
        );
        let mut request = request(
            operation,
            "POST",
            "https://api.github.com/repos/octocat/hello-world/issues",
            None,
        );
        request.body = Some(Base64Bytes::from_vec(br#"{ "milestone":3, "assignees":["octocat"], "labels":["approved"], "title":"approved secret title" }"#.to_vec()));
        assert!(binding.resource_uris(&request, None).is_ok());
        for body in [
            r#"{"title":"different secret title","labels":["approved"],"assignees":["octocat"],"milestone":3}"#,
            r#"{"title":"approved secret title"}"#,
            r#"{"title":"approved secret title","labels":["approved"],"assignees":["octocat"],"milestone":3,"body":"extra"}"#,
            r#"{"title":"unapproved","title":"approved secret title","labels":["approved"],"assignees":["octocat"],"milestone":3}"#,
            "malformed-private-provider-body",
        ] {
            request.body = Some(Base64Bytes::from_vec(body.as_bytes().to_vec()));
            let error = binding.resource_uris(&request, None).unwrap_err();
            assert_eq!(error.to_string(), refused().to_string());
            assert!(!format!("{error:?} {binding:?}").contains("secret title"));
        }
        request.body = None;
        assert!(binding.resource_uris(&request, None).is_err());
    }

    #[test]
    fn github_egress_workflow_payload_rejects_nested_duplicates_and_changes() {
        let operation = "github.trigger_workflow";
        let binding = binding(
            operation,
            json!({"owner": "octocat", "repo": "hello-world", "workflow_id": "42", "ref": "main", "inputs": {"options": [null, true, 1, -2, 1.5], "environment": {"name": "approved"}}}),
        );
        let mut request = request(
            operation,
            "POST",
            "https://api.github.com/repos/octocat/hello-world/actions/workflows/42/dispatches",
            Some(
                json!({"ref": "main", "inputs": {"environment": {"name": "approved"}, "options": [null, true, 1, -2, 1.5]}}),
            ),
        );
        assert!(binding.resource_uris(&request, None).is_ok());
        request.body = Some(Base64Bytes::from_vec(br#"{"ref":"main","inputs":{"options":[null,true,1,-2,1.5],"environment":{"name":"other","name":"approved"}}}"#.to_vec()));
        assert!(binding.resource_uris(&request, None).is_err());
        request.body = Some(Base64Bytes::from_vec(br#"{"ref":"other","inputs":{"options":[null,true,1,-2,1.5],"environment":{"name":"approved"}}}"#.to_vec()));
        assert!(binding.resource_uris(&request, None).is_err());
    }

    #[test]
    fn github_egress_refuses_unsafe_admitted_targets_and_invalid_pagination() {
        for (operation, input) in [
            (
                "github.get_repo",
                json!({"owner": "..", "repo": "hello-world"}),
            ),
            (
                "github.get_repo",
                json!({"owner": "octocat", "repo": "hello/world"}),
            ),
            (
                "github.get_file_content",
                json!({"owner": "octocat", "repo": "hello-world", "path": "../private"}),
            ),
            (
                "github.get_file_content",
                json!({"owner": "octocat", "repo": "hello-world", "path": "src//file"}),
            ),
            (
                "github.get_file_content",
                json!({"owner": "octocat", "repo": "hello-world", "path": "file", "ref": null}),
            ),
            (
                "github.trigger_workflow",
                json!({"owner": "octocat", "repo": "hello-world", "workflow_id": "../other", "ref": "main"}),
            ),
            (
                "github.list_workflows",
                json!({"owner": "octocat", "repo": "hello-world", "page": 0}),
            ),
            ("github.search_code", json!({"query": "q", "per_page": 101})),
            (
                "github.search_code",
                json!({"query": "q", "page": 11, "per_page": 100}),
            ),
        ] {
            assert!(
                GitHubHttpResourceBinding::from_operation("fcp.github", operation, &input).is_err()
            );
        }
    }

    #[test]
    fn github_egress_does_not_grant_http_to_local_operations_or_lookalike_connectors() {
        for (connector, operation) in [
            ("fcp.github", "github.process_webhook"),
            ("fcp.github", "github.oauth.start"),
            ("fcp.github.lookalike", "github.get_repo"),
            ("fcp.other", "github.get_repo"),
        ] {
            assert!(
                GitHubHttpResourceBinding::from_operation(connector, operation, &json!({}))
                    .unwrap()
                    .is_none()
            );
        }
        assert!(GitHubHttpResourceBinding::applies_to(
            "fcp.github:request_response:1.0.0"
        ));
    }
}
