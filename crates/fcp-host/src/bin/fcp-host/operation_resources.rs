//! Resolve the resource that a live connector operation actually addresses.

use fcp_host::{HostError, HostResult};
use fcp_kernel::InvokeRequest;
use serde_json::Value;

/// Admission and dispatch must bind the same target, independent of the
/// transport chosen after the request was admitted.
pub(super) fn for_request(request: &InvokeRequest) -> HostResult<Option<String>> {
    for_invocation(
        request.connector_id.as_str(),
        request.operation.as_str(),
        &request.input,
    )
}

pub(super) fn for_invocation(
    connector: &str,
    operation: &str,
    input: &Value,
) -> HostResult<Option<String>> {
    let family = connector.split(':').next().unwrap_or(connector);
    let (field, prefix) = match (family, operation) {
        ("fcp.github", _) => return fcp_host::GitHubHttpResourceBinding::invocation_resource(connector, operation, input),
        ("fcp.linear" | "fcp.notion", _) => {
            return fcp_host::provider_invocation_resource(family, operation, input);
        }
        ("fcp.apple-notes", "apple_notes.get_note") => ("note_id", "apple-notes://note/"),
        ("fcp.apple-notes", "apple_notes.create_note") => {
            if input.get("folder_id").is_none() {
                return Ok(None);
            }
            if input.get("folder").is_some() {
                return Err(HostError::PreflightFailed(
                    "use only one Notes folder selector".into(),
                ));
            }
            ("folder_id", "apple-notes://folder/")
        }
        (
            "fcp.apple-reminders",
            "apple_reminders.get_reminder" | "apple_reminders.complete_reminder",
        ) => ("reminder_id", "apple-reminders://reminder/"),
        // Inventories and searches can span resources excluded by the token.
        ("fcp.apple-notes" | "fcp.apple-reminders", _) => return Ok(None),
        _ => {
            return Ok(["resource_uri", "resource", "uri", "url"]
                .iter()
                .find_map(|key| {
                    input
                        .get(*key)?
                        .as_str()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                }));
        }
    };
    let id = input
        .get(field)
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| HostError::PreflightFailed(format!("a nonempty {field} is required")))?;
    if family == "fcp.apple-reminders" && id.chars().any(char::is_control) {
        return Err(HostError::PreflightFailed("invalid reminder_id".into()));
    }
    Ok(Some(format!("{prefix}{}", hex::encode(id.as_bytes()))))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn stable_native_targets_ignore_caller_supplied_resource_aliases() {
        for (connector, operation, selector, expected) in [
            (
                "fcp.apple-notes",
                "apple_notes.get_note",
                "note_id",
                "apple-notes://note/",
            ),
            (
                "fcp.apple-notes:work:1",
                "apple_notes.create_note",
                "folder_id",
                "apple-notes://folder/",
            ),
            (
                "fcp.apple-reminders",
                "apple_reminders.get_reminder",
                "reminder_id",
                "apple-reminders://reminder/",
            ),
            (
                "fcp.apple-reminders:work:1",
                "apple_reminders.complete_reminder",
                "reminder_id",
                "apple-reminders://reminder/",
            ),
        ] {
            let mut input =
                json!({"resource_uri":"forged","resource":"forged","uri":"forged","url":"forged"});
            input[selector] = json!("A/*");
            assert_eq!(
                for_invocation(connector, operation, &input).unwrap(),
                Some(format!("{expected}412f2a"))
            );
            input[selector] = Value::Null;
            assert!(for_invocation(connector, operation, &input).is_err());
        }
        assert!(
            for_invocation(
                "fcp.apple-notes",
                "apple_notes.create_note",
                &json!({"folder_id":"F","folder":"F"})
            )
            .is_err()
        );
        assert!(
            for_invocation(
                "fcp.apple-reminders",
                "apple_reminders.get_reminder",
                &json!({"reminder_id":"R\n1"})
            )
            .is_err()
        );
    }

    #[test]
    fn broad_native_and_cloud_requests_cannot_self_assign_a_scope() {
        let input = json!({"resource_uri":"forged","folder":"F","query":"text"});
        for (connector, op) in [
            ("fcp.apple-notes", "apple_notes.create_note"),
            ("fcp.apple-notes:work:1", "apple_notes.search_notes"),
            ("fcp.apple-reminders", "apple_reminders.list_reminders"),
            ("fcp.linear:work:1", "linear.search_issues"),
        ] {
            assert_eq!(for_invocation(connector, op, &input).unwrap(), None);
        }
        assert_eq!(
            for_invocation(
                "fcp.apple-notes",
                "apple_notes.list_notes",
                &json!({"folder_id":"F","resource_uri":"forged"})
            )
            .unwrap(),
            None
        );
        assert!(for_invocation("fcp.notion:work:1", "notion.get_page", &input).is_err());
    }

    #[test]
    fn unrelated_connectors_keep_their_original_alias_order() {
        let input = json!({"resource_uri":"  ","resource":" actual ","uri":"other","url":"last"});
        assert_eq!(
            for_invocation("fcp.linear-extra", "linear.get_issue", &input)
                .unwrap()
                .as_deref(),
            Some("actual")
        );
    }
}
