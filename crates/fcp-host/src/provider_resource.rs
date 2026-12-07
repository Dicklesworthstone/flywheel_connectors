//! Resolve the logical object selected by a signed provider operation.
use crate::github_egress::encode;
use crate::{HostError, HostResult};
use fcp_manifest::notion_parent::{CreationParent, creation_parent};
use serde_json::Value;
use uuid::Uuid;

fn invalid() -> HostError {
    HostError::PreflightFailed("provider invocation has an invalid resource selector".into())
}

/// Resolve the resource from the operation's own arguments before verifying constraints.
///
/// Linear collection reads and local sync planning have no individual resource. Only
/// use this projection for the registered Linear and Notion connector families.
///
/// # Errors
/// Rejects unknown operations, foreign connector families and malformed object selectors.
pub fn provider_invocation_resource(
    connector: &str,
    operation: &str,
    input: &Value,
) -> HostResult<Option<String>> {
    if !input.is_object() {
        return Err(invalid());
    }
    match connector.split(':').next() {
        Some("fcp.linear") => linear_resource(operation, input),
        Some("fcp.notion") => notion_resource_for_operation(operation, input).map(Some),
        _ => Err(invalid()),
    }
}

pub(super) fn linear_resource(operation: &str, input: &Value) -> HostResult<Option<String>> {
    let resource = match operation {
        "linear.create_issue" => format!("linear://team/{}/issues", linear_id(input, "team_id")?),
        "linear.get_issue" | "linear.update_issue" => {
            format!("linear://issue/{}", linear_id(input, "issue_id")?)
        }
        "linear.list_cycles" => format!("linear://team/{}/cycles", linear_id(input, "team_id")?),
        "linear.add_comment" => {
            format!("linear://issue/{}/comments", linear_id(input, "issue_id")?)
        }
        "linear.process_webhook" => {
            let payload = &input["payload"];
            let kind = match payload["type"].as_str() {
                Some("Issue") => "issue",
                Some("Comment") => "comment",
                Some("Project") => "project",
                Some("Cycle") => "cycle",
                Some("IssueLabel") => "label",
                Some("Reaction") => "reaction",
                _ => return Err(invalid()),
            };
            format!("linear://{kind}/{}", linear_id(&payload["data"], "id")?)
        }
        "linear.search_issues"
        | "linear.list_teams"
        | "linear.list_projects"
        | "linear.plan_sync" => return Ok(None),
        _ => return Err(invalid()),
    };
    Ok(Some(resource))
}

// The Linear connector emits the ID verbatim in its resource URI. Only a single
// unreserved segment can identify an object in that namespace.
fn linear_id<'a>(input: &'a Value, field: &str) -> HostResult<&'a str> {
    input[field]
        .as_str()
        .filter(|id| {
            !id.is_empty()
                && !matches!(*id, "." | "..")
                && id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~'))
        })
        .ok_or_else(invalid)
}

pub(super) fn notion_resource_for_operation(operation: &str, input: &Value) -> HostResult<String> {
    match operation {
        "notion.create_page" | "notion.create_database" | "notion.add_comment" => {
            notion_parent_resource(operation, input)
        }
        "notion.search" => Ok("notion://workspace/search".into()),
        _ => {
            let (kind, field, _) = notion_object_selector(operation)?;
            notion_resource(kind, input[field].as_str().ok_or_else(invalid)?)
        }
    }
}

fn notion_parent_resource(operation: &str, input: &Value) -> HostResult<String> {
    match creation_parent(operation, input).map_err(|_| invalid())? {
        CreationParent::Workspace => Ok("notion://workspace".into()),
        CreationParent::Object { kind, id } => notion_resource(kind, id),
    }
}

/// The logical resource kind, input field and provider path collection.
pub(super) fn notion_object_selector(
    operation: &str,
) -> HostResult<(&'static str, &'static str, &'static str)> {
    match operation {
        "notion.get_page_markdown" | "notion.append_page_markdown" => {
            Ok(("block", "page_id", "pages"))
        }
        "notion.get_page" | "notion.update_page" | "notion.delete_page" => {
            Ok(("page", "page_id", "pages"))
        }
        "notion.get_database" | "notion.update_database" | "notion.query_database" => {
            Ok(("database", "database_id", "databases"))
        }
        "notion.get_data_source" | "notion.query_data_source" | "notion.update_data_source" => {
            Ok(("data_source", "data_source_id", "data_sources"))
        }
        "notion.get_block"
        | "notion.update_block"
        | "notion.delete_block"
        | "notion.append_blocks"
        | "notion.get_block_children"
        | "notion.list_comments" => Ok(("block", "block_id", "blocks")),
        _ => Err(invalid()),
    }
}

fn notion_resource(kind: &str, id: &str) -> HostResult<String> {
    if id.is_empty()
        || matches!(id, "." | "..")
        || id
            .chars()
            .any(|c| c.is_control() || "/\\?#&=% ".contains(c))
    {
        return Err(invalid());
    }
    let canonical =
        Uuid::parse_str(id).map_or_else(|_| id.to_string(), |u| u.hyphenated().to_string());
    Ok(format!("notion://{kind}/{}", encode(&canonical)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn linear_uses_only_the_operation_target() {
        let input = json!({"team_id":"ENG", "issue_id":"ENG-12", "resource_uri":"linear://issue/unrelated"});
        for (op, expected) in [
            ("linear.create_issue", "linear://team/ENG/issues"),
            ("linear.list_cycles", "linear://team/ENG/cycles"),
            ("linear.get_issue", "linear://issue/ENG-12"),
            ("linear.update_issue", "linear://issue/ENG-12"),
            ("linear.add_comment", "linear://issue/ENG-12/comments"),
        ] {
            assert_eq!(
                provider_invocation_resource("fcp.linear:work:1", op, &input)
                    .unwrap()
                    .as_deref(),
                Some(expected)
            );
        }
        for op in [
            "linear.search_issues",
            "linear.list_teams",
            "linear.list_projects",
            "linear.plan_sync",
        ] {
            assert_eq!(
                provider_invocation_resource("fcp.linear", op, &input).unwrap(),
                None
            );
        }
        for (ty, kind) in [
            ("Issue", "issue"),
            ("Comment", "comment"),
            ("Project", "project"),
            ("Cycle", "cycle"),
            ("IssueLabel", "label"),
            ("Reaction", "reaction"),
        ] {
            let payload = json!({"payload":{"type":ty, "data":{"id":"target"}}});
            assert_eq!(
                provider_invocation_resource("fcp.linear", "linear.process_webhook", &payload)
                    .unwrap(),
                Some(format!("linear://{kind}/target"))
            );
        }
    }

    #[test]
    fn notion_uses_canonical_object_parent_and_workspace_scopes() {
        let compact = "f441ff715c2f4af7a275f587b8cfeb89";
        let uuid = "f441ff71-5c2f-4af7-a275-f587b8cfeb89";
        for (op, field, kind) in [
            ("notion.get_page", "page_id", "page"),
            ("notion.update_database", "database_id", "database"),
            ("notion.update_data_source", "data_source_id", "data_source"),
            ("notion.query_data_source", "data_source_id", "data_source"),
            ("notion.append_blocks", "block_id", "block"),
            ("notion.list_comments", "block_id", "block"),
        ] {
            for id in [compact, &uuid.to_ascii_uppercase()] {
                let input = json!({(field):id, "url":"notion://page/another"});
                assert_eq!(
                    provider_invocation_resource("fcp.notion", op, &input).unwrap(),
                    Some(format!("notion://{kind}/{uuid}"))
                );
            }
        }
        for (op, parent, expected) in [
            (
                "notion.create_page",
                json!({"type":"data_source_id","data_source_id":compact}),
                format!("notion://data_source/{uuid}"),
            ),
            (
                "notion.create_database",
                json!({"workspace":true}),
                "notion://workspace".into(),
            ),
            (
                "notion.add_comment",
                json!({"discussion_id":"discussion-1"}),
                "notion://discussion/discussion-1".into(),
            ),
        ] {
            let input = json!({"parent":parent,"resource":"notion://page/other"});
            assert_eq!(
                provider_invocation_resource("fcp.notion", op, &input).unwrap(),
                Some(expected)
            );
        }
        assert_eq!(
            provider_invocation_resource(
                "fcp.notion",
                "notion.search",
                &json!({"resource_uri":"other"})
            )
            .unwrap()
            .as_deref(),
            Some("notion://workspace/search")
        );
    }

    #[test]
    fn invalid_or_missing_ids_never_fall_back_to_a_claimed_resource() {
        for id in [
            json!(null),
            json!(1),
            json!(""),
            json!(".."),
            json!("a/b"),
            json!("a%2fb"),
            json!("a\nb"),
        ] {
            for (connector, op, field) in [
                ("fcp.linear", "linear.get_issue", "issue_id"),
                ("fcp.notion", "notion.update_data_source", "data_source_id"),
            ] {
                let input = json!({(field):id,"resource_uri":"https://example.com/allowed"});
                assert!(provider_invocation_resource(connector, op, &input).is_err());
            }
        }
        for (connector, op, input) in [
            ("fcp.linear", "notion.get_page", json!({"page_id":"a"})),
            ("fcp.notion", "notion.unknown", json!({"url":"x"})),
            (
                "fcp.linear-extra",
                "linear.get_issue",
                json!({"issue_id":"x"}),
            ),
            (
                "fcp.linear",
                "linear.process_webhook",
                json!({"payload":{"type":"Issue","data":{}}}),
            ),
            (
                "fcp.notion",
                "notion.create_page",
                json!({"parent":{"page_id":"a","data_source_id":"b"}}),
            ),
        ] {
            assert!(provider_invocation_resource(connector, op, &input).is_err());
        }
    }
}
