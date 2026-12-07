//! Notion database creation across the 2025-09-03 data source API split.

use crate::notion_parent::{CreationParent, creation_parent};
use serde_json::{Value, json};

/// Validate a creation input against the configured Notion API without issuing a request.
///
/// # Errors
/// Returns an explanation for an unsupported parent or an ambiguous or incompatible schema.
pub fn validate_database_creation(
    input: &Value,
    version: &str,
) -> Result<&'static str, &'static str> {
    let modern = version >= "2025-09-03";
    let parent_type = match creation_parent("notion.create_database", input)? {
        CreationParent::Object { kind: "page", .. } => "page_id",
        CreationParent::Object {
            kind: "database", ..
        } if !modern => "database_id",
        CreationParent::Workspace if modern => "workspace",
        _ => return Err("unsupported database parent for the configured Notion version"),
    };
    if input.get("title").is_some_and(|title| !title.is_array()) {
        return Err("title must be an array of rich text");
    }
    let source = input
        .get("initial_data_source")
        .map(|value| {
            value
                .as_object()
                .ok_or("initial_data_source must be an object")
        })
        .transpose()?;
    let properties = input.get("properties");
    if source.is_some() && properties.is_some() {
        return Err("provide either properties or initial_data_source");
    }
    if input.get("database_type").is_some() && (source.is_some() || properties.is_some()) {
        return Err("database_type cannot be combined with a custom initial schema");
    }
    if !modern && source.is_some_and(|object| object.keys().any(|key| key != "properties")) {
        return Err("this Notion version only supports properties in an initial data source");
    }
    let schema = properties.or_else(|| source.and_then(|object| object.get("properties")));
    if let Some(schema) = schema {
        let properties = schema
            .as_object()
            .ok_or("schema properties must be an object")?;
        if modern
            && properties.values().any(|property| {
                property
                    .get("relation")
                    .is_some_and(|relation| relation.get("database_id").is_some())
            })
        {
            return Err(
                "relation properties require data_source_id on Notion 2025-09-03 and later",
            );
        }
    } else if !modern {
        return Err("database schema properties are required before Notion 2025-09-03");
    }
    Ok(parent_type)
}

/// Validate a schema patch for a selected data source.
///
/// # Errors
/// Rejects versions without the data source endpoint and invalid property patches.
pub fn validate_data_source_update(properties: &Value, version: &str) -> Result<(), &'static str> {
    if version < "2025-09-03" {
        return Err("notion.update_data_source requires Notion-Version 2025-09-03 or newer");
    }
    let properties = properties
        .as_object()
        .ok_or("properties must be an object")?;
    for property in properties.values() {
        if !property.is_null() && !property.is_object() {
            return Err("a property patch must be an object or null");
        }
        if property
            .get("relation")
            .is_some_and(|value| value.get("database_id").is_some())
        {
            return Err(
                "relation properties require data_source_id on Notion 2025-09-03 and later",
            );
        }
    }
    Ok(())
}

/// Check whether a database metadata request can carry property schema changes.
///
/// # Errors
/// Returns the applicable data source operation after the API split.
pub fn validate_database_update(input: &Value, version: &str) -> Result<(), &'static str> {
    if version >= "2025-09-03" && input.get("properties").is_some() {
        return Err(
            "use notion.update_data_source with the selected data_source_id for property schema changes on Notion 2025-09-03 and later",
        );
    }
    Ok(())
}

/// Construct the provider body authorized by the creation input and API version.
///
/// # Errors
/// Returns a validation error before sending an unrepresentable schema.
pub fn database_creation_body(mut input: Value, version: &str) -> Result<Value, &'static str> {
    let parent_type = validate_database_creation(&input, version)?;
    input["parent"]["type"] = Value::String(parent_type.into());
    let fields = input
        .as_object_mut()
        .ok_or("database input must be an object")?;
    if version >= "2025-09-03" {
        if let Some(properties) = fields.remove("properties") {
            fields.insert(
                "initial_data_source".into(),
                json!({ "properties": properties }),
            );
        }
    } else if let Some(mut source) = fields.remove("initial_data_source") {
        fields.insert("properties".into(), source["properties"].take());
    }
    Ok(input)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modern_and_legacy_schema_forms_retain_provider_metadata_and_schema() {
        let properties =
            json!({"Name":{"title":{}},"Link":{"relation":{"data_source_id":"source"}}});
        let envelope = json!({
            "parent":{"page_id":"p"}, "title":[{"text":{"content":"Projects"}}],
            "is_inline":true, "icon":{"type":"emoji","emoji":"📚"}
        });
        for form in ["properties", "initial_data_source"] {
            let mut input = envelope.clone();
            input[form] = if form == "properties" {
                properties.clone()
            } else {
                json!({"properties":properties})
            };
            for version in ["2022-06-28", "2025-09-03", "2026-03-11"] {
                let mut expected = envelope.clone();
                expected["parent"]["type"] = json!("page_id");
                if version >= "2025-09-03" {
                    expected["initial_data_source"] = json!({"properties":properties});
                } else {
                    expected["properties"] = properties.clone();
                }
                assert_eq!(
                    database_creation_body(input.clone(), version).unwrap(),
                    expected
                );
            }
        }
    }

    #[test]
    fn source_schema_patches_accept_column_removal_and_preserve_database_boundaries() {
        let changes = json!({"oldP":null,"renameId":{"name":"Hours"},"Count":{"number":{}}});
        assert!(validate_data_source_update(&changes, "2025-09-03").is_ok());
        assert!(validate_data_source_update(&changes, "2022-06-28").is_err());
        for bad in [
            json!([]),
            json!({"Name":"text"}),
            json!({"Rel":{"relation":{"database_id":"d"}}}),
        ] {
            assert!(validate_data_source_update(&bad, "2026-03-11").is_err());
        }
        let schema = json!({"properties":changes,"title":[]});
        assert!(validate_database_update(&schema, "2022-06-28").is_ok());
        assert!(validate_database_update(&schema, "2026-03-11").is_err());
        assert!(validate_database_update(&json!({"title":[]}), "2026-03-11").is_ok());
    }

    #[test]
    fn default_source_omission_and_an_explicit_empty_source_remain_distinct() {
        let parent = json!({"type":"page_id","page_id":"p"});
        let base = json!({"parent":parent,"description":[],"is_inline":false});
        let mut empty_source = base.clone();
        empty_source["initial_data_source"] = json!({});
        let mut empty_properties = base.clone();
        empty_properties["initial_data_source"] = json!({"properties":{}});
        for input in [base, empty_source, empty_properties] {
            assert_eq!(
                database_creation_body(input.clone(), "2026-03-11").unwrap(),
                input
            );
        }
    }

    #[test]
    fn database_version_controls_defaults_parent_types_and_relations() {
        let workspace = json!({"parent":{"workspace":true}});
        assert_eq!(
            database_creation_body(workspace.clone(), "2026-03-11").unwrap(),
            json!({"parent":{"workspace":true,"type":"workspace"}})
        );
        assert!(database_creation_body(workspace, "2022-06-28").is_err());
        let database = json!({"parent":{"database_id":"d"},"properties":{}});
        assert!(database_creation_body(database.clone(), "2022-06-28").is_ok());
        assert!(database_creation_body(database, "2026-03-11").is_err());
        let relation = json!({"parent":{"page_id":"p"},"properties":{"Relation":{"relation":{"database_id":"d"}}}});
        assert!(database_creation_body(relation.clone(), "2026-03-11").is_err());
        assert!(database_creation_body(relation, "2022-06-28").is_ok());
        for extra in [
            json!({"initial_data_source":{"extra":true,"properties":{}}}),
            json!({}),
        ] {
            let mut input = extra;
            input["parent"] = json!({"page_id":"p"});
            assert!(database_creation_body(input.clone(), "2022-06-28").is_err());
            assert!(database_creation_body(input, "2026-03-11").is_ok());
        }
        for fields in [
            json!({"properties":{}, "initial_data_source":{"properties":{}}}),
            json!({"properties": null}),
            json!({"initial_data_source":[]} ),
            json!({"initial_data_source":{"properties":false}}),
            json!({"properties":{},"database_type":"tasks"}),
        ] {
            let mut input = fields;
            input["parent"] = json!({"page_id":"p"});
            for version in ["2022-06-28", "2026-03-11"] {
                assert!(database_creation_body(input.clone(), version).is_err());
            }
        }
    }
}
