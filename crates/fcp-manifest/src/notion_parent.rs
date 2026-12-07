//! Parse the provider parent that authorizes a Notion creation request.

use serde_json::Value;

/// The resource selected by a creation request's `parent` object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CreationParent<'a> {
    /// An explicit workspace parent for a connection allowed to create private pages.
    Workspace,
    /// A named resource, with the provider ID exactly as supplied.
    Object {
        /// Kind used by the connector's resource URI scheme.
        kind: &'static str,
        /// Original provider identifier, before resource URI normalization.
        id: &'a str,
    },
}

/// Resolve the selected parent before building a resource URI or sending a request.
///
/// # Errors
/// Rejects ambiguous, contradictory or unsupported parent shapes and unsafe IDs.
pub fn creation_parent<'a>(
    operation: &str,
    input: &'a Value,
) -> Result<CreationParent<'a>, &'static str> {
    let parent = input
        .get("parent")
        .and_then(Value::as_object)
        .ok_or("parent must be an object")?;
    let mut selectors = parent.iter().filter(|(key, _)| key.as_str() != "type");
    let (field, value) = selectors.next().ok_or("parent needs a resource selector")?;
    if selectors.next().is_some() {
        return Err("parent must contain exactly one resource selector");
    }
    if parent
        .get("type")
        .is_some_and(|ty| ty.as_str() != Some(field.as_str()))
    {
        return Err("parent.type must match its resource selector");
    }

    if !matches!(
        operation,
        "notion.create_page" | "notion.create_database" | "notion.add_comment"
    ) {
        return Err("unsupported Notion creation operation");
    }
    let kind = match field.as_str() {
        "page_id" => "page",
        "database_id" => "database",
        "data_source_id" if operation == "notion.create_page" => "data_source",
        "discussion_id" if operation != "notion.create_page" => "discussion",
        "workspace" if value.as_bool() == Some(true) => return Ok(CreationParent::Workspace),
        _ => return Err("unsupported parent for this Notion operation"),
    };
    let id = value.as_str().ok_or("parent ID must be a string")?;
    if id.is_empty()
        || matches!(id, "." | "..")
        || id.chars().any(|c| c.is_control() || "/\\?#&=% ".contains(c))
    {
        return Err("parent ID must be a nonempty, URL-safe resource identifier");
    }
    Ok(CreationParent::Object { kind, id })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn legacy_parent_forms_and_data_source_selection() {
        for (field, kind) in [
            ("page_id", "page"),
            ("database_id", "database"),
            ("data_source_id", "data_source"),
        ] {
            for parent in [json!({(field):"id"}), json!({"type":field,(field):"id"})] {
                assert_eq!(
                    creation_parent("notion.create_page", &json!({"parent":parent})),
                    Ok(CreationParent::Object { kind, id: "id" })
                );
            }
        }
        assert_eq!(
            creation_parent(
                "notion.create_page",
                &json!({"parent":{"type":"workspace","workspace":true}})
            ),
            Ok(CreationParent::Workspace)
        );
        for operation in ["notion.create_database", "notion.add_comment"] {
            assert!(creation_parent(operation, &json!({"parent":{"data_source_id":"id"}})).is_err());
        }
        for parent in [
            json!({"type":"data_source_id","database_id":"d"}),
            json!({"type":null,"data_source_id":"s"}),
            json!({"data_source_id":"s","page_id":"p"}),
            json!({"data_source_id":"s","block_id":"b"}),
            json!({"workspace":false}),
            json!({"discussion_id":"d"}),
            json!({"data_source_id":null}),
            json!({"data_source_id":"../s"}),
        ] {
            assert!(creation_parent("notion.create_page", &json!({"parent":parent})).is_err());
        }
    }
}
