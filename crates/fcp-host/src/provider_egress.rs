//! Project the original invocation onto the one provider request it authorizes.

use crate::github_egress::{UniqueJson, encode};
use crate::provider_resource::{
    linear_resource, notion_object_selector, notion_resource_for_operation,
};
use crate::{GitHubHttpResourceBinding, HostError, HostResult};
use fcp_core::InvokeRequest;
use fcp_manifest::{HostEgressHttpRequest, linear_graphql as gql};
use serde_json::{Value, json};
use url::Url;
use uuid::Uuid;

fn refused() -> HostError {
    HostError::PreflightFailed("provider egress differs from its admitted invocation".into())
}

enum Provider {
    GitHub(GitHubHttpResourceBinding),
    Linear(Value),
    Notion(Value),
}

/// Data from the root invocation, retained only for its live dispatch.
pub struct ProviderHttpBinding(Provider);

impl ProviderHttpBinding {
    /// Whether HTTP callbacks require an exact provider projection.
    #[must_use]
    pub fn applies_to(connector: &str) -> bool {
        matches!(
            connector.split(':').next(),
            Some("fcp.github" | "fcp.linear" | "fcp.notion")
        )
    }

    /// Build exclusively from the root invocation, never a connector callback.
    ///
    /// # Errors
    /// Returns an error for malformed GitHub provider targets.
    pub fn from_invocation(request: &InvokeRequest) -> HostResult<Option<Self>> {
        Ok(match request.connector_id.as_str().split(':').next() {
            Some("fcp.linear") => Some(Self(Provider::Linear(request.input.clone()))),
            Some("fcp.notion") => Some(Self(Provider::Notion(request.input.clone()))),
            _ => GitHubHttpResourceBinding::from_invocation(request)?
                .map(|b| Self(Provider::GitHub(b))),
        })
    }

    /// Resolve signed capability resources after verifying the callback's wire request.
    /// The caller must first match the complete live permit context to the root.
    ///
    /// # Errors
    /// Rejects any substituted endpoint, method, JSON payload, or credential.
    pub fn resource_uris(
        &self,
        request: &HostEgressHttpRequest,
        config: Option<&Value>,
        notion_version_env: Option<&str>,
    ) -> HostResult<Vec<String>> {
        let operation = &request.context.operation_id;
        let config = config.unwrap_or(&Value::Null);
        let (default_url, projection) = match &self.0 {
            Provider::GitHub(binding) => return binding.resource_uris(request, Some(config)),
            Provider::Linear(input) => {
                if request.headers.len() != 1 || !json_header(request) {
                    return Err(refused());
                }
                let permit = request
                    .context
                    .invocation_permit
                    .as_deref()
                    .ok_or_else(refused)?;
                (
                    "https://api.linear.app/graphql",
                    linear(operation, input, permit)?,
                )
            }
            Provider::Notion(input) => {
                let version = validated_notion_version(request, config, notion_version_env)?;
                (
                    "https://api.notion.com/v1",
                    notion(operation, input, version)?,
                )
            }
        };
        let configured =
            Uuid::parse_str(required(config, "credential_id")?).map_err(|_| refused())?;
        if !request
            .credential_id
            .as_deref()
            .and_then(|id| Uuid::parse_str(id).ok())
            .is_some_and(|id| id == configured)
        {
            return Err(refused());
        }
        let api_url = config
            .get("api_url")
            .map_or(Ok(default_url), |v| v.as_str().ok_or_else(refused))?;
        let base = Url::parse(api_url).map_err(|_| refused())?;
        if !matches!(base.scheme(), "http" | "https")
            || base.host_str().is_none()
            || !base.username().is_empty()
            || base.password().is_some()
            || base.query().is_some()
            || base.fragment().is_some()
        {
            return Err(refused());
        }
        let endpoint = format!(
            "{}{}",
            base.as_str().trim_end_matches('/'),
            projection.suffix
        );
        if request.method != projection.method || request.url != endpoint {
            return Err(refused());
        }
        let actual = request
            .body
            .as_ref()
            .map(|body| serde_json::from_slice::<UniqueJson>(body.as_bytes()).map(|v| v.0))
            .transpose()
            .map_err(|_| refused())?;
        if actual != projection.body {
            return Err(refused());
        }
        Ok(vec![projection.resource.unwrap_or(endpoint)])
    }
}

fn json_header(request: &HostEgressHttpRequest) -> bool {
    request
        .headers
        .iter()
        .any(|h| h.name.eq_ignore_ascii_case("content-type") && h.value == "application/json")
}

fn validated_notion_version<'a>(
    request: &HostEgressHttpRequest,
    config: &'a Value,
    environment: Option<&'a str>,
) -> HostResult<&'a str> {
    let version = config
        .get("notion_version")
        .and_then(Value::as_str)
        .map(str::trim)
        .or_else(|| {
            environment.map(str::trim).filter(|v| {
                let bytes = v.as_bytes();
                bytes.len() == 10
                    && bytes[4] == b'-'
                    && bytes[7] == b'-'
                    && v.get(..4).is_some_and(|s| s.parse::<u16>().is_ok())
                    && v.get(5..7)
                        .and_then(|s| s.parse::<u8>().ok())
                        .is_some_and(|m| (1..=12).contains(&m))
                    && v.get(8..)
                        .and_then(|s| s.parse::<u8>().ok())
                        .is_some_and(|d| (1..=31).contains(&d))
            })
        })
        .unwrap_or("2026-03-11");
    let valid = request.headers.len() == 3
        && json_header(request)
        && request
            .headers
            .iter()
            .any(|h| h.name.eq_ignore_ascii_case("user-agent") && h.value == "fcp-notion/0.1.0")
        && request
            .headers
            .iter()
            .any(|h| h.name.eq_ignore_ascii_case("notion-version") && h.value == version);
    valid.then_some(version).ok_or_else(refused)
}

struct Projection {
    method: &'static str,
    suffix: String,
    resource: Option<String>,
    body: Option<Value>,
}

fn required<'a>(input: &'a Value, key: &str) -> HostResult<&'a str> {
    input.get(key).and_then(Value::as_str).ok_or_else(refused)
}

fn fields(input: &Value, keys: &[&str]) -> Value {
    Value::Object(
        keys.iter()
            .filter_map(|&k| input.get(k).map(|v| (k.to_string(), v.clone())))
            .collect(),
    )
}

fn linear(operation: &str, input: &Value, permit: &str) -> HostResult<Projection> {
    let id = |key| required(input, key);
    let page_variables = |argument| {
        gql::PageRequest::from_input(input)
            .map(|page| page.variables(argument))
            .map_err(|_| refused())
    };
    let resource = linear_resource(operation, input)?;
    let (query, variables) = match operation {
        "linear.create_issue" => {
            let team = id("team_id")?;
            let mut vars =
                json!({"id": gql::mutation_id(permit), "teamId": team, "title": id("title")?});
            if let Some(desc) = input.get("description").and_then(Value::as_str) {
                vars["description"] = json!(desc);
            }
            (gql::CREATE_ISSUE, Some(vars))
        }
        "linear.get_issue" | "linear.update_issue" => {
            let issue = id("issue_id")?;
            let mut vars = json!({"id": issue});
            let query = if operation == "linear.update_issue" {
                let mut changes = json!({});
                for (field, api_field) in [
                    ("state_id", "stateId"),
                    ("description", "description"),
                    ("title", "title"),
                ] {
                    if let Some(value) = input.get(field).and_then(Value::as_str) {
                        changes[api_field] = json!(value);
                    }
                }
                vars["input"] = changes;
                gql::UPDATE_ISSUE
            } else {
                gql::GET_ISSUE
            };
            (query, Some(vars))
        }
        "linear.search_issues" => (
            gql::SEARCH_ISSUES,
            page_variables(Some(("query", id("query")?)))?,
        ),
        "linear.list_projects" => (gql::LIST_PROJECTS, page_variables(None)?),
        "linear.list_teams" => (gql::LIST_TEAMS, page_variables(None)?),
        "linear.list_cycles" => {
            let team = id("team_id")?;
            (gql::LIST_CYCLES, page_variables(Some(("teamId", team)))?)
        }
        "linear.add_comment" => {
            let issue = id("issue_id")?;
            (
                gql::ADD_COMMENT,
                Some(
                    json!({"id": gql::mutation_id(permit), "issueId": issue, "body": id("body")?}),
                ),
            )
        }
        _ => return Err(refused()),
    };
    let mut body = json!({"query": query});
    if let Some(vars) = variables {
        body["variables"] = vars;
    }
    Ok(Projection {
        method: "POST",
        suffix: String::new(),
        resource,
        body: Some(body),
    })
}

fn notion_page_query(cursor: Option<&str>, page_size: Option<u64>, prefix: char) -> String {
    let mut pairs = Vec::new();
    if let Some(cursor) = cursor {
        pairs.push(format!("start_cursor={}", encode(cursor)));
    }
    if let Some(size) = page_size {
        pairs.push(format!("page_size={size}"));
    }
    if pairs.is_empty() {
        return String::new();
    }
    format!("{prefix}{}", pairs.join("&"))
}

fn notion(operation: &str, input: &Value, version: &str) -> HostResult<Projection> {
    let (cursor, page_size) = match operation {
        "notion.search"
        | "notion.query_database"
        | "notion.query_data_source"
        | "notion.get_block_children"
        | "notion.list_comments" => {
            let cursor = input
                .get("start_cursor")
                .map(|value| {
                    value
                        .as_str()
                        .filter(|cursor| {
                            !cursor.is_empty()
                                && cursor.len() <= 512
                                && !cursor.chars().any(char::is_control)
                        })
                        .ok_or_else(refused)
                })
                .transpose()?;
            let size = input
                .get("page_size")
                .map(|value| {
                    value
                        .as_u64()
                        .filter(|size| (1..=100).contains(size))
                        .ok_or_else(refused)
                })
                .transpose()?;
            (cursor, size)
        }
        _ => (None, None),
    };
    let resource = notion_resource_for_operation(operation, input)?;
    let (method, suffix, body) = match operation {
        "notion.create_page" | "notion.create_database" | "notion.add_comment" => {
            let path = match operation {
                "notion.create_page" => "/pages",
                "notion.create_database" => "/databases",
                _ => "/comments",
            };
            (
                "POST",
                path.to_string(),
                Some(if operation == "notion.create_database" {
                    fcp_manifest::notion_database::database_creation_body(input.clone(), version)
                        .map_err(|_| refused())?
                } else {
                    input.clone()
                }),
            )
        }
        "notion.search" => (
            "POST",
            "/search".to_string(),
            Some(fields(input, &["query", "filter", "start_cursor", "page_size"])),
        ),
        _ => {
            let (kind, field, collection) = notion_object_selector(operation)?;
            if kind == "data_source" && version < "2025-09-03" {
                return Err(refused());
            }
            let id = required(input, field)?;
            let segment = encode(id);
            let path = format!("/{collection}/{segment}");
            let (method, path, body) = match operation {
                "notion.get_page" | "notion.get_block" | "notion.get_database" | "notion.get_data_source" => {
                    ("GET", path, None)
                }
                "notion.get_page_markdown" => {
                    ("GET", format!("{path}/markdown?markdown_version=v2"), None)
                }
                "notion.append_page_markdown" => {
                    let content = required(input, "markdown")?;
                    if content.trim().is_empty() {
                        return Err(refused());
                    }
                    (
                        "PATCH",
                        format!("{path}/markdown"),
                        Some(json!({
                            "type": "insert_content",
                            "insert_content": { "content": content },
                            "markdown_version": "v2",
                        })),
                    )
                }
                "notion.delete_block" | "notion.delete_page" => {
                    let field = if version >= "2026-03-11" {
                        "in_trash"
                    } else {
                        "archived"
                    };
                    ("PATCH", path, Some(json!({(field): true})))
                }
                "notion.update_page" => (
                    "PATCH",
                    path,
                    Some(
                        json!({"properties": input.get("properties").cloned().unwrap_or_else(|| json!({}))}),
                    ),
                ),
                "notion.update_block" => {
                    if input.get("archived").is_some() || input.get("in_trash").is_some() {
                        return Err(refused());
                    }
                    let mut body = input.clone();
                    body.as_object_mut().ok_or_else(refused)?.remove("block_id");
                    ("PATCH", path, Some(body))
                }
                "notion.update_database" => {
                    fcp_manifest::notion_database::validate_database_update(input, version)
                        .map_err(|_| refused())?;
                    (
                        "PATCH",
                        path,
                        Some(fields(input, &["title", "properties", "description"])),
                    )
                }
                "notion.update_data_source" => {
                    let properties = input.get("properties").ok_or_else(refused)?;
                    fcp_manifest::notion_database::validate_data_source_update(properties, version)
                        .map_err(|_| refused())?;
                    ("PATCH", path, Some(json!({"properties":properties})))
                }
                "notion.query_database" => (
                    "POST",
                    format!("{path}/query"),
                    Some(fields(input, &["filter", "start_cursor", "page_size"])),
                ),
                "notion.query_data_source" => {
                    if input.get("filter").is_some_and(|filter| !filter.is_object())
                        || input.get("sorts").is_some_and(|sorts| {
                            !sorts.as_array().is_some_and(|list| list.iter().all(Value::is_object))
                        })
                    {
                        return Err(refused());
                    }
                    (
                        "POST",
                        format!("{path}/query"),
                        Some(fields(input, &["filter", "sorts", "page_size", "start_cursor"])),
                    )
                }
                "notion.get_block_children" => (
                    "GET",
                    format!(
                        "{path}/children{}",
                        notion_page_query(cursor, page_size, '?')
                    ),
                    None,
                ),
                "notion.append_blocks" => (
                    "PATCH",
                    format!("{path}/children"),
                    Some(json!({"children": input.get("children").ok_or_else(refused)?})),
                ),
                "notion.list_comments" => (
                    "GET",
                    format!(
                        "/comments?block_id={segment}{}",
                        notion_page_query(cursor, page_size, '&')
                    ),
                    None,
                ),
                _ => return Err(refused()),
            };
            (method, path, body)
        }
    };
    Ok(Projection {
        method,
        suffix,
        resource: Some(resource),
        body,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use fcp_manifest::{HostEgressContext, HostEgressHttpHeader};

    const CREDENTIAL: &str = "7eb724d9-041c-4d66-88a1-fa029557fc75";

    fn callback(
        provider: &str,
        op: &str,
        url: &str,
        method: &str,
        body: Option<&Value>,
    ) -> HostEgressHttpRequest {
        let header = |name: &str, value: &str| HostEgressHttpHeader {
            name: name.to_string(),
            value: value.to_string(),
        };
        let mut headers = vec![header("content-type", "application/json")];
        if provider == "notion" {
            headers.push(header("user-agent", "fcp-notion/0.1.0"));
            headers.push(header("notion-version", "2026-03-11"));
        }
        HostEgressHttpRequest {
            context: HostEgressContext {
                connector_id: format!("fcp.{provider}:work:1"),
                operation_id: op.to_string(),
                zone_id: "z:work".into(),
                request_id: "request".into(),
                correlation_id: None,
                capability_token_cbor_b64: String::new(),
                invocation_permit: Some("live-permit".into()),
            },
            method: method.to_string(),
            url: url.to_string(),
            headers,
            credential_id: Some(CREDENTIAL.into()),
            body: body.map(|b| fcp_manifest::Base64Bytes::from_vec(serde_json::to_vec(b).unwrap())),
        }
    }

    #[test]
    fn linear_query_binds_page_size_and_cursor_to_the_admitted_request() {
        let input = json!({"query":"foo", "page_size":2, "start_cursor":"opaque/+=="});
        let binding = ProviderHttpBinding(Provider::Linear(input));
        let config = json!({"credential_id": CREDENTIAL});
        let body = json!({"query":gql::SEARCH_ISSUES, "variables":{
            "query":"foo", "first":2, "after":"opaque/+=="
        }});
        let callback_for = |body: &Value| {
            callback(
                "linear",
                "linear.search_issues",
                "https://api.linear.app/graphql",
                "POST",
                Some(body),
            )
        };
        assert!(
            binding
                .resource_uris(&callback_for(&body), Some(&config), None)
                .is_ok()
        );
        for (key, value) in [
            ("first", json!(3)),
            ("after", json!("other")),
            ("query", json!("other")),
        ] {
            let mut changed = body.clone();
            changed["variables"][key] = value;
            assert!(
                binding
                    .resource_uris(&callback_for(&changed), Some(&config), None)
                    .is_err()
            );
        }
    }

    #[test]
    fn notion_data_source_query_binds_the_source_and_query_arguments() {
        let id = "f441ff715c2f4af7a275f587b8cfeb89";
        let args = json!({
            "filter": {"property": "Done", "checkbox": {"equals": false}},
            "sorts": [{"property": "Name", "direction": "ascending"}],
            "start_cursor": "opaque/+==", "page_size": 25,
        });
        let mut input = args.clone();
        input["data_source_id"] = json!(id);
        let binding = ProviderHttpBinding(Provider::Notion(input.clone()));
        let config = json!({"credential_id": CREDENTIAL});
        let endpoint = format!("https://api.notion.com/v1/data_sources/{id}");
        for (op, url, method, body) in [
            ("notion.get_data_source", endpoint.clone(), "GET", None),
            ("notion.query_data_source", format!("{endpoint}/query"), "POST", Some(&args)),
        ] {
            let mut request = callback("notion", op, &url, method, body);
            assert_eq!(
                binding.resource_uris(&request, Some(&config), None).unwrap(),
                ["notion://data_source/f441ff71-5c2f-4af7-a275-f587b8cfeb89"]
            );
            request.url = request.url.replace("/data_sources/", "/databases/");
            assert!(binding.resource_uris(&request, Some(&config), None).is_err());
            assert!(notion(op, &input, "2022-06-28").is_err());
        }
        let url = format!("{endpoint}/query");
        for field in ["filter", "sorts", "page_size", "start_cursor"] {
            let mut altered = args.clone();
            altered.as_object_mut().unwrap().remove(field);
            let request = callback("notion", "notion.query_data_source", &url, "POST", Some(&altered));
            assert!(binding.resource_uris(&request, Some(&config), None).is_err(), "{field}");
        }
    }

    #[test]
    fn notion_version_is_pinned_by_configuration_then_launch_environment_then_default() {
        let mut request = callback(
            "notion",
            "notion.get_page",
            "https://api.notion.com/v1/pages/a",
            "GET",
            None,
        );
        let version = request
            .headers
            .iter_mut()
            .find(|h| h.name == "notion-version")
            .unwrap();
        version.value = "2025-09-03".to_string();
        assert!(validated_notion_version(&request, &json!({}), None).is_err());
        assert_eq!(
            validated_notion_version(&request, &json!({}), Some("2025-09-03")).unwrap(),
            "2025-09-03"
        );
        assert!(
            validated_notion_version(
                &request,
                &json!({"notion_version":"2026-03-11"}),
                Some("2025-09-03")
            )
            .is_err()
        );
        request
            .headers
            .iter_mut()
            .find(|h| h.name == "notion-version")
            .unwrap()
            .value = "2026-03-11".into();
        assert_eq!(
            validated_notion_version(&request, &json!({}), Some("invalid")).unwrap(),
            "2026-03-11"
        );
    }

    #[test]
    fn linear_accepts_the_connectors_normalized_origin_root_endpoint() {
        let binding = ProviderHttpBinding(Provider::Linear(json!({})));
        let config = json!({"credential_id": CREDENTIAL, "api_url": "https://linear.internal/"});
        let request = callback(
            "linear",
            "linear.list_teams",
            "https://linear.internal",
            "POST",
            Some(&json!({"query":gql::LIST_TEAMS})),
        );
        assert_eq!(
            binding
                .resource_uris(&request, Some(&config), None)
                .unwrap(),
            ["https://linear.internal"]
        );
    }

    #[test]
    fn linear_comment_requires_admitted_document_variables_credential_and_endpoint() {
        let binding = ProviderHttpBinding(Provider::Linear(json!({"issue_id":"a", "body":"note"})));
        let config = json!({"credential_id": CREDENTIAL});
        let body = json!({"query": gql::ADD_COMMENT, "variables":{"id": gql::mutation_id("live-permit"), "body":"note", "issueId":"a"}});
        let request = callback(
            "linear",
            "linear.add_comment",
            "https://api.linear.app/graphql",
            "POST",
            Some(&body),
        );
        assert_eq!(
            binding
                .resource_uris(&request, Some(&config), None)
                .unwrap(),
            ["linear://issue/a/comments"]
        );
        for altered in [
            json!({"query":gql::GET_ISSUE, "variables":body["variables"]}),
            json!({"query":gql::ADD_COMMENT, "variables":{"id": gql::mutation_id("other"), "body":"note", "issueId":"a"}}),
            json!({"query":gql::ADD_COMMENT, "variables":{"id": gql::mutation_id("live-permit"), "body":"changed", "issueId":"a"}}),
        ] {
            let mut substitute = request.clone();
            substitute.body = Some(fcp_manifest::Base64Bytes::from_vec(
                serde_json::to_vec(&altered).unwrap(),
            ));
            assert!(
                binding
                    .resource_uris(&substitute, Some(&config), None)
                    .is_err()
            );
        }
        let mut substitute = request.clone();
        substitute.url.push_str("?other");
        assert!(
            binding
                .resource_uris(&substitute, Some(&config), None)
                .is_err()
        );
        assert!(
            binding
                .resource_uris(
                    &request,
                    Some(&json!({"credential_id":"00000000-0000-4000-8000-000000000000"})),
                    None,
                )
                .is_err()
        );
    }

    #[test]
    fn markdown_callbacks_bind_the_content_root_format_and_append_body() {
        let config = json!({"credential_id":CREDENTIAL});
        let page = "260304ab000040008000000000000001";
        let endpoint = format!("https://api.notion.com/v1/pages/{page}/markdown");
        let scope = ["notion://block/260304ab-0000-4000-8000-000000000001"];
        let content = "# New\n\n- item  ";
        let binding = ProviderHttpBinding(Provider::Notion(json!({"page_id":page,"markdown":content})));
        let read = "notion.get_page_markdown";
        let write = "notion.append_page_markdown";
        let request = callback("notion", read, &format!("{endpoint}?markdown_version=v2"), "GET", None);
        assert_eq!(binding.resource_uris(&request, Some(&config), None).unwrap(), scope);
        for url in [&endpoint, &format!("{endpoint}?markdown_version=v2&include_transcript=true")] {
            let altered = callback("notion", read, url, "GET", None);
            assert!(binding.resource_uris(&altered, Some(&config), None).is_err());
        }
        let body = json!({"type":"insert_content","insert_content":{"content":content},"markdown_version":"v2"});
        let request = callback("notion", write, &endpoint, "PATCH", Some(&body));
        assert_eq!(binding.resource_uris(&request, Some(&config), None).unwrap(), scope);
        for body in [
            json!({"type":"replace_content","replace_content":{"new_str":content},"markdown_version":"v2"}),
            json!({"type":"insert_content","insert_content":{"content":"different"},"markdown_version":"v2"}),
            json!({"type":"insert_content","insert_content":{"content":content,"position":{"type":"start"}},"markdown_version":"v2"}),
        ] {
            let altered = callback("notion", write, &endpoint, "PATCH", Some(&body));
            assert!(binding.resource_uris(&altered, Some(&config), None).is_err());
        }
        let mut altered = request;
        altered.url = endpoint.replace(page, "other");
        assert!(binding.resource_uris(&altered, Some(&config), None).is_err());
    }

    #[test]
    fn notion_page_continuation_is_bound_to_the_signed_cursor() {
        let config = json!({"credential_id": CREDENTIAL});
        let cursor = "next+ page/%&?=";
        let encoded = "next%2B%20page%2F%25%26%3F%3D";
        let input = json!({"block_id":"abc", "start_cursor":cursor, "page_size":25});
        let binding = ProviderHttpBinding(Provider::Notion(input));
        for (op, suffix) in [
            (
                "notion.get_block_children",
                format!("/blocks/abc/children?start_cursor={encoded}&page_size=25"),
            ),
            (
                "notion.list_comments",
                format!("/comments?block_id=abc&start_cursor={encoded}&page_size=25"),
            ),
        ] {
            let mut request = callback(
                "notion",
                op,
                &format!("https://api.notion.com/v1{suffix}"),
                "GET",
                None,
            );
            assert_eq!(
                binding
                    .resource_uris(&request, Some(&config), None)
                    .unwrap(),
                ["notion://block/abc"]
            );
            let signed_url = request.url.clone();
            request.url = signed_url.replace(encoded, "other");
            assert!(binding.resource_uris(&request, Some(&config), None).is_err());
            request.url = signed_url.replace("page_size=25", "page_size=26");
            assert!(
                binding
                    .resource_uris(&request, Some(&config), None)
                    .is_err()
            );
        }
        let input = json!({"query":"notes", "start_cursor":cursor, "page_size":25});
        let binding = ProviderHttpBinding(Provider::Notion(input.clone()));
        let mut search = callback(
            "notion",
            "notion.search",
            "https://api.notion.com/v1/search",
            "POST",
            Some(&input),
        );
        assert!(binding.resource_uris(&search, Some(&config), None).is_ok());
        for omitted in ["page_size", "start_cursor"] {
            let mut body = input.clone();
            body.as_object_mut().unwrap().remove(omitted);
            search.body = Some(fcp_manifest::Base64Bytes::from_vec(
                serde_json::to_vec(&body).unwrap(),
            ));
            assert!(binding.resource_uris(&search, Some(&config), None).is_err());
        }
        for (operation, mut input) in [
            ("notion.get_block_children", json!({"block_id":"abc"})),
            ("notion.list_comments", json!({"block_id":"abc"})),
            ("notion.search", json!({})),
            ("notion.query_database", json!({"database_id":"abc"})),
            ("notion.query_data_source", json!({"data_source_id":"abc"})),
        ] {
            for bad in [Value::Null, json!(0), json!(101), json!(1.5), json!("25")] {
                input["page_size"] = bad;
                assert!(
                    notion(operation, &input, "2026-03-11").is_err(),
                    "{operation}"
                );
            }
        }
        for bad in [
            Value::Null,
            json!("bad\ncursor"),
            json!(""),
            json!("x".repeat(513)),
        ] {
            assert!(notion("notion.search", &json!({"start_cursor":bad}), "2026-03-11").is_err());
        }
    }

    #[test]
    fn notion_legacy_deletes_and_content_updates_have_distinct_wire_bodies() {
        let binding = ProviderHttpBinding(Provider::Notion(json!({"block_id":"b1"})));
        let config = json!({"credential_id": CREDENTIAL, "notion_version": "2025-09-03"});
        let mut request = callback(
            "notion",
            "notion.delete_block",
            "https://api.notion.com/v1/blocks/b1",
            "PATCH",
            Some(&json!({"archived":true})),
        );
        request
            .headers
            .iter_mut()
            .find(|h| h.name == "notion-version")
            .unwrap()
            .value = "2025-09-03".into();
        assert!(binding.resource_uris(&request, Some(&config), None).is_ok());
        request.body = Some(fcp_manifest::Base64Bytes::from_vec(
            br#"{"in_trash":true}"#.to_vec(),
        ));
        assert!(binding.resource_uris(&request, Some(&config), None).is_err());
        for field in ["in_trash", "archived"] {
            assert!(
                notion(
                    "notion.update_block",
                    &json!({"block_id":"b1",(field):true}),
                    "2025-09-03",
                )
                .is_err()
            );
        }
    }

    #[test]
    fn notion_database_creation_binds_the_versioned_schema_and_parent() {
        let props = json!({"Name":{"title":{}}});
        let input = json!({"parent":{"page_id":"p"},"title":[],"properties":props});
        let binding = ProviderHttpBinding(Provider::Notion(input.clone()));
        let config = json!({"credential_id":CREDENTIAL});
        let expected = json!({
            "parent":{"type":"page_id","page_id":"p"},"title":[],
            "initial_data_source":{"properties":props}
        });
        let mut request = callback(
            "notion",
            "notion.create_database",
            "https://api.notion.com/v1/databases",
            "POST",
            Some(&expected),
        );
        assert_eq!(
            binding
                .resource_uris(&request, Some(&config), None)
                .unwrap(),
            ["notion://page/p"]
        );
        for altered in [
            input,
            json!({"parent":expected["parent"],"title":[],"initial_data_source":{"properties":{}}}),
        ] {
            request.body = Some(fcp_manifest::Base64Bytes::from_vec(
                serde_json::to_vec(&altered).unwrap(),
            ));
            assert!(
                binding
                    .resource_uris(&request, Some(&config), None)
                    .is_err()
            );
        }
    }

    #[test]
    fn notion_default_database_creation_preserves_absence_of_source() {
        let input = json!({"parent":{"type":"page_id","page_id":"p"},"is_inline":true});
        let binding = ProviderHttpBinding(Provider::Notion(input.clone()));
        let config = json!({"credential_id":CREDENTIAL});
        let mut request = callback(
            "notion",
            "notion.create_database",
            "https://api.notion.com/v1/databases",
            "POST",
            Some(&input),
        );
        assert!(binding.resource_uris(&request, Some(&config), None).is_ok());
        let mut altered = input;
        altered["initial_data_source"] = json!({});
        request.body = Some(fcp_manifest::Base64Bytes::from_vec(
            serde_json::to_vec(&altered).unwrap(),
        ));
        assert!(binding.resource_uris(&request, Some(&config), None).is_err());
    }

    #[test]
    fn notion_schema_updates_bind_the_source_id_and_each_property_effect() {
        let input =
            json!({"data_source_id":"s","properties":{"oldP":null,"nameP":{"name":"Hours"}}});
        let binding = ProviderHttpBinding(Provider::Notion(input.clone()));
        let config = json!({"credential_id":CREDENTIAL});
        let url = "https://api.notion.com/v1/data_sources/s";
        let make = |body: &Value| {
            callback(
                "notion",
                "notion.update_data_source",
                url,
                "PATCH",
                Some(body),
            )
        };
        let expected = json!({"properties":input["properties"]});
        assert_eq!(
            binding
                .resource_uris(&make(&expected), Some(&config), None)
                .unwrap(),
            ["notion://data_source/s"]
        );
        for body in [
            json!({"properties":{"nameP":{"name":"Hours"}}}),
            json!({"properties":input["properties"],"parent":{"database_id":"other"}}),
            json!({"properties":input["properties"],"in_trash":true}),
        ] {
            assert!(
                binding
                    .resource_uris(&make(&body), Some(&config), None)
                    .is_err()
            );
        }
        let mut redirected = make(&expected);
        redirected.url = "https://api.notion.com/v1/data_sources/other".to_string();
        assert!(
            binding
                .resource_uris(&redirected, Some(&config), None)
                .is_err()
        );
        assert!(notion("notion.update_data_source", &input, "2022-06-28").is_err());
        let database = json!({"database_id":"d","properties":input["properties"]});
        assert!(notion("notion.update_database", &database, "2026-03-11").is_err());
        assert!(notion("notion.update_database", &database, "2022-06-28").is_ok());
    }

    #[test]
    fn notion_page_creation_binds_the_selected_data_source_and_exact_properties() {
        let source = "F441FF715C2F4AF7A275F587B8CFEB89";
        let input = json!({
            "parent":{"type":"data_source_id","data_source_id": source},
            "properties":{"Name":{"title":[{"text":{"content":"Original"}}]}}
        });
        let binding = ProviderHttpBinding(Provider::Notion(input.clone()));
        let config = json!({"credential_id": CREDENTIAL});
        let mut request = callback(
            "notion",
            "notion.create_page",
            "https://api.notion.com/v1/pages",
            "POST",
            Some(&input),
        );
        assert_eq!(
            binding.resource_uris(&request, Some(&config), None).unwrap(),
            ["notion://data_source/f441ff71-5c2f-4af7-a275-f587b8cfeb89"]
        );
        for replacement in [
            json!({"parent":{"data_source_id":"other"},"properties":input["properties"]}),
            json!({"parent":input["parent"],"properties":{}}),
        ] {
            request.body = Some(fcp_manifest::Base64Bytes::from_vec(
                serde_json::to_vec(&replacement).unwrap(),
            ));
            assert!(binding.resource_uris(&request, Some(&config), None).is_err());
        }
        for operation in ["notion.create_database", "notion.add_comment"] {
            assert!(notion(operation, &input, "2026-03-11").is_err());
        }
    }

    #[test]
    fn notion_page_scope_is_canonical_and_callback_cannot_change_provider_effect() {
        let id = "f441ff715c2f4af7a275f587b8cfeb89";
        let binding = ProviderHttpBinding(Provider::Notion(json!({"page_id":id})));
        let config = json!({"credential_id": CREDENTIAL, "api_url":"https://notion.example/v1/"});
        let request = callback(
            "notion",
            "notion.delete_page",
            &format!("https://notion.example/v1/pages/{id}"),
            "PATCH",
            Some(&json!({"in_trash":true})),
        );
        assert_eq!(
            binding
                .resource_uris(&request, Some(&config), None)
                .unwrap(),
            ["notion://page/f441ff71-5c2f-4af7-a275-f587b8cfeb89"]
        );
        for bytes in [
            br#"{"in_trash":false}"#.as_slice(),
            br#"{"in_trash":false,"in_trash":true}"#,
            br#"{"in_trash":true,"icon":null}"#,
            br#"{"archived":true}"#,
        ] {
            let mut altered = request.clone();
            altered.body = Some(fcp_manifest::Base64Bytes::from_vec(bytes.to_vec()));
            assert!(
                binding
                    .resource_uris(&altered, Some(&config), None)
                    .is_err()
            );
        }
        let mut altered = request;
        altered.headers[0].name = "x-http-method-override".into();
        assert!(
            binding
                .resource_uris(&altered, Some(&config), None)
                .is_err()
        );
        assert!(notion("notion.get_page", &json!({"page_id":".."}), "2026-03-11").is_err());
        assert!(
            notion(
                "notion.create_page",
                &json!({"parent":{"page_id":"abc", "workspace":true}}),
                "2026-03-11"
            )
            .is_err()
        );
    }
}
