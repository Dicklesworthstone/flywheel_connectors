//! Integration tests for the Notion connector.
//!
//! Covers the connector testing requirements (u56.5):
//! - Error taxonomy mapping (`NotionError` -> `FcpError`)
//! - Redaction (integration token not leaked in errors)
//! - Pagination handling
//! - Operation dispatch through connector
//! - Capability verification
//!
//! All tests are deterministic -- no real API calls.

#![allow(clippy::too_many_lines)]

use chrono::{Duration, Utc};
use fcp_crypto::{cose::CapabilityTokenBuilder, ed25519::Ed25519SigningKey};
use fcp_prelude::{CapabilityConstraints, CapabilityToken, FcpError};
use serde_json::json;
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{body_json, header, method, path},
};

use fcp_notion::{
    client::{DEFAULT_NOTION_VERSION, NotionAuth, NotionClient},
    connector::NotionConnector,
    error::NotionError,
};

// ============================================================================
// Helpers
// ============================================================================

fn generate_valid_token(
    signing_key: &Ed25519SigningKey,
    op: &str,
    connector: &NotionConnector,
) -> CapabilityToken {
    generate_scoped_token(signing_key, op, connector, "*")
}

fn generate_scoped_token(
    signing_key: &Ed25519SigningKey,
    op: &str,
    connector: &NotionConnector,
    resource: &str,
) -> CapabilityToken {
    let cap = match op {
        "notion.create_page"
        | "notion.update_page"
        | "notion.create_database"
        | "notion.update_database"
        | "notion.update_data_source"
        | "notion.update_block"
        | "notion.append_blocks"
        | "notion.append_page_markdown"
        | "notion.add_comment" => "notion.write",
        "notion.delete_page" | "notion.delete_block" => "notion.delete",
        "notion.search" => "notion.search",
        _ => "notion.read",
    };
    let now = Utc::now();
    // C3.4: tokens MUST include constraints (default-deny)
    let constraints = CapabilityConstraints {
        resource_allow: vec![resource.into()],
        ..Default::default()
    };
    let mut cbor = Vec::new();
    ciborium::into_writer(&constraints, &mut cbor).expect("serialize constraints");
    let cose = CapabilityTokenBuilder::new()
        .capability_id(cap)
        .zone_id("z:work")
        .principal("user:test")
        .operations(&[op])
        .target_instance(connector.instance_id().as_str())
        .issuer("node:test")
        .validity(now, now + Duration::hours(1))
        .try_constraints_cbor(&cbor)
        .unwrap()
        .sign(signing_key)
        .unwrap();
    CapabilityToken::from_raw(cose)
}

async fn setup_handshake(connector: &mut NotionConnector, caps: &[&str]) -> Ed25519SigningKey {
    let signing_key = Ed25519SigningKey::generate();
    let verifying_key = signing_key.verifying_key();
    let catalog: fcp_prelude::Introspection =
        serde_json::from_value(connector.handle_introspect().await.unwrap()).unwrap();
    let capabilities: Vec<&str> = caps
        .iter()
        .map(|requested| {
            catalog
                .operations
                .iter()
                .find(|operation| operation.id.as_str() == *requested)
                .map_or(*requested, |operation| operation.capability.as_str())
        })
        .collect();

    connector
        .handle_handshake(json!({
            "protocol_version": "2.0.0",
            "zone": "z:work",
            "host_public_key": verifying_key.to_bytes(),
            "nonce": vec![0u8; 32],
            "capabilities_requested": capabilities
        }))
        .await
        .expect("handshake should succeed");

    signing_key
}

async fn setup_configure(connector: &mut NotionConnector, api_url: &str) {
    connector
        .handle_configure(json!({
            "token": "ntn_test_integration_key",
            "api_url": api_url
        }))
        .await
        .expect("configure should succeed");
}

fn page_json(id: &str, title: &str) -> serde_json::Value {
    json!({
        "object": "page",
        "id": id,
        "properties": {
            "title": {
                "title": [{ "text": { "content": title } }]
            }
        },
        "created_time": "2026-01-01T00:00:00.000Z",
        "last_edited_time": "2026-01-01T00:00:00.000Z"
    })
}

#[fcp_async_core::runtime::test]
async fn paginated_invocations_follow_opaque_cursors_without_losing_the_resource_or_filter() {
    const CURSOR: &str = "page+ two/%?&=é";
    let filter = json!({"property": "object", "value": "page"});
    for (operation, verb, route, input) in [
        (
            "notion.search",
            "POST",
            "/search",
            json!({"query": "notes", "filter": filter, "page_size": 25}),
        ),
        (
            "notion.query_database",
            "POST",
            "/databases/db-1/query",
            json!({"database_id": "db-1", "filter": filter, "page_size": 25}),
        ),
        (
            "notion.query_data_source",
            "POST",
            "/data_sources/source-1/query",
            json!({
                "data_source_id": "source-1",
                "filter": {"property":"Status", "status":{"equals":"Open"}},
                "sorts": [{"property":"Priority", "direction":"ascending"}],
                "page_size": 25
            }),
        ),
        (
            "notion.get_block_children",
            "GET",
            "/blocks/block-1/children",
            json!({"block_id": "block-1", "page_size": 25}),
        ),
        (
            "notion.list_comments",
            "GET",
            "/comments",
            json!({"block_id": "block-1", "page_size": 25}),
        ),
    ] {
        let provider = MockServer::start().await;
        Mock::given(method(verb))
            .and(path(route))
            .respond_with(move |request: &wiremock::Request| {
                let body: serde_json::Value =
                    serde_json::from_slice(&request.body).unwrap_or_default();
                let on_second_page = body["start_cursor"] == CURSOR
                    || request
                        .url
                        .query_pairs()
                        .any(|(key, value)| key == "start_cursor" && value == CURSOR);
                let id = if on_second_page { "second" } else { "first" };
                let mut page = json!({
                    "object": "list", "results": [{"object": "page", "id": id}],
                    "has_more": !on_second_page, "next_cursor": (!on_second_page).then_some(CURSOR)
                });
                if operation == "notion.query_data_source" {
                    page["request_status"] = json!({
                        "type":"incomplete", "incomplete_reason":"query_result_limit_reached"
                    });
                }
                ResponseTemplate::new(200).set_body_json(page)
            })
            .expect(2)
            .mount(&provider)
            .await;
        let mut connector = NotionConnector::new();
        setup_configure(&mut connector, &provider.uri()).await;
        let key = setup_handshake(&mut connector, &[operation]).await;
        let token = generate_valid_token(&key, operation, &connector);
        let mut invoke = json!({
            "type": "invoke", "id": "page-one", "connector_id": "fcp.notion", "zone_id": "z:work",
            "operation": operation, "capability_token": token, "input": input
        });
        for bad in [json!("bad\ncursor"), json!("é".repeat(257)), json!(42)] {
            let mut invalid = invoke.clone();
            invalid["id"] = json!("invalid-page");
            invalid["input"]["start_cursor"] = bad;
            assert!(
                connector.handle_invoke(invalid).await.is_err(),
                "{operation}"
            );
        }
        for bad in [json!(0), json!(101), json!(1.5), json!("25"), json!(null)] {
            let mut invalid = invoke.clone();
            invalid["input"]["page_size"] = bad;
            assert!(connector.handle_invoke(invalid).await.is_err(), "{operation}");
        }
        let first = connector.handle_invoke(invoke.clone()).await.unwrap();
        assert_eq!(first["results"][0]["id"], "first");
        invoke["id"] = json!("page-two");
        invoke["input"]["start_cursor"] = first["next_cursor"].clone();
        let second = connector.handle_invoke(invoke).await.unwrap();
        assert_eq!(second["results"][0]["id"], "second", "{operation}");
        assert_eq!(second["has_more"], false);
        assert!(second["next_cursor"].is_null());
        for page in [&first, &second] {
            if operation == "notion.query_data_source" {
                assert_eq!(page["request_status"], json!({
                    "type":"incomplete", "incomplete_reason":"query_result_limit_reached"
                }));
            } else {
                assert!(page.get("request_status").is_none());
            }
        }
        let requests = provider.received_requests().await.unwrap();
        for request in &requests {
            if verb == "POST" {
                let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
                assert_eq!(body["page_size"], 25);
            } else {
                assert!(request.url.query_pairs().any(|(k, v)| k == "page_size" && v == "25"));
            }
        }
        if verb == "POST" {
            let body: serde_json::Value = serde_json::from_slice(&requests[1].body).unwrap();
            assert_eq!(body["filter"], input["filter"]);
            if operation == "notion.query_data_source" {
                assert_eq!(body["sorts"], input["sorts"]);
                assert_eq!(body["page_size"], 25);
                assert_eq!(body["start_cursor"], CURSOR);
                assert!(body.get("data_source_id").is_none());
            }
            if operation == "notion.search" {
                assert_eq!(body["query"], "notes");
            }
        } else {
            let query = requests[1]
                .url
                .query_pairs()
                .collect::<std::collections::BTreeMap<_, _>>();
            assert_eq!(query["start_cursor"], CURSOR);
            if operation == "notion.list_comments" {
                assert_eq!(query["block_id"], "block-1");
            }
        }
    }
}

// ============================================================================
// Error taxonomy mapping tests
// ============================================================================

/// 401 Unauthorized maps to `NotionError::Unauthorized` -> `FcpError::Unauthorized`.
#[fcp_async_core::runtime::test]
async fn error_401_maps_to_unauthorized() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/v1/pages/page-1"))
        .respond_with(ResponseTemplate::new(401))
        .mount(&mock_server)
        .await;

    let client = NotionClient::new("bad-token")
        .unwrap()
        .with_api_url(&format!("{}/v1", mock_server.uri()))
        .with_retry_config(0);

    let err = client.get_page("page-1").await.unwrap_err();
    assert!(matches!(err, NotionError::Unauthorized));

    let fcp_err = err.to_fcp_error();
    assert!(
        matches!(fcp_err, FcpError::Unauthorized { code: 2001, .. }),
        "expected Unauthorized, got: {fcp_err:?}"
    );
}

/// 403 Forbidden also maps to Unauthorized.
#[fcp_async_core::runtime::test]
async fn error_403_maps_to_unauthorized() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/v1/pages/page-1"))
        .respond_with(ResponseTemplate::new(403))
        .mount(&mock_server)
        .await;

    let client = NotionClient::new("bad-token")
        .unwrap()
        .with_api_url(&format!("{}/v1", mock_server.uri()))
        .with_retry_config(0);

    let err = client.get_page("page-1").await.unwrap_err();
    assert!(matches!(err, NotionError::Unauthorized));
}

/// 404 Not Found maps to `NotionError::NotFound`.
#[fcp_async_core::runtime::test]
async fn error_404_maps_to_not_found() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/v1/pages/missing"))
        .respond_with(ResponseTemplate::new(404).set_body_json(json!({
            "object": "error",
            "status": 404,
            "code": "object_not_found",
            "message": "Could not find page"
        })))
        .mount(&mock_server)
        .await;

    let client = NotionClient::new("ntn_test")
        .unwrap()
        .with_api_url(&format!("{}/v1", mock_server.uri()))
        .with_retry_config(0);

    let err = client.get_page("missing").await.unwrap_err();

    let fcp_err = err.to_fcp_error();
    assert!(
        matches!(fcp_err, FcpError::ResourceNotFound { .. }),
        "expected ResourceNotFound, got: {fcp_err:?}"
    );
}

/// 429 Rate Limited maps to `FcpError::RateLimited`.
#[fcp_async_core::runtime::test]
async fn error_429_rate_limited() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/v1/pages/page-1"))
        .respond_with(ResponseTemplate::new(429))
        .mount(&mock_server)
        .await;

    let client = NotionClient::new("ntn_test")
        .unwrap()
        .with_api_url(&format!("{}/v1", mock_server.uri()))
        .with_retry_config(0);

    let err = client.get_page("page-1").await.unwrap_err();
    assert!(err.is_retryable());

    let fcp_err = err.to_fcp_error();
    assert!(
        matches!(fcp_err, FcpError::RateLimited { .. }),
        "expected RateLimited, got: {fcp_err:?}"
    );
}

/// 500 Server Error is retryable.
#[fcp_async_core::runtime::test]
async fn error_500_server_is_retryable() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/v1/pages/page-1"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&mock_server)
        .await;

    let client = NotionClient::new("ntn_test")
        .unwrap()
        .with_api_url(&format!("{}/v1", mock_server.uri()))
        .with_retry_config(0);

    let err = client.get_page("page-1").await.unwrap_err();
    assert!(err.is_retryable());

    let fcp_err = err.to_fcp_error();
    assert!(
        matches!(
            fcp_err,
            FcpError::External {
                retryable: true,
                ..
            }
        ),
        "expected External retryable, got: {fcp_err:?}"
    );
}

/// Resource not found via error enum.
#[test]
fn error_not_found_maps_correctly() {
    let err = NotionError::NotFound {
        resource: "page:abc-123".into(),
    };
    assert!(!err.is_retryable());

    let fcp_err = err.to_fcp_error();
    assert!(matches!(fcp_err, FcpError::ResourceNotFound { .. }));
}

/// Validation error maps to `InvalidRequest`.
#[test]
fn error_validation_maps_to_invalid_request() {
    let err = NotionError::Validation {
        message: "Title is required".into(),
    };
    assert!(!err.is_retryable());

    let fcp_err = err.to_fcp_error();
    assert!(
        matches!(fcp_err, FcpError::InvalidRequest { .. }),
        "expected InvalidRequest, got: {fcp_err:?}"
    );
}

// ============================================================================
// Redaction tests
// ============================================================================

/// Integration token should not appear in error messages.
#[fcp_async_core::runtime::test]
async fn redaction_token_not_in_error_message() {
    let mock_server = MockServer::start().await;
    let secret = "ntn_SuperSecretIntegrationTokenThatShouldNotLeak";

    Mock::given(method("GET"))
        .and(path("/v1/pages/page-1"))
        .respond_with(ResponseTemplate::new(401))
        .mount(&mock_server)
        .await;

    let client = NotionClient::new(secret)
        .unwrap()
        .with_api_url(&format!("{}/v1", mock_server.uri()))
        .with_retry_config(0);

    let err = client.get_page("page-1").await.unwrap_err();
    let err_string = format!("{err:?}");
    assert!(
        !err_string.contains(secret),
        "Token should not appear in error debug output"
    );

    let fcp_err = err.to_fcp_error();
    let fcp_err_string = format!("{fcp_err:?}");
    assert!(
        !fcp_err_string.contains(secret),
        "Token should not appear in FCP error debug output"
    );
}

/// Token is sent as Bearer auth header.
#[fcp_async_core::runtime::test]
async fn token_sent_as_bearer_auth() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/v1/search"))
        .and(header("authorization", "Bearer ntn_test_auth"))
        .and(header("notion-version", DEFAULT_NOTION_VERSION))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "object": "list",
            "results": [],
            "has_more": false
        })))
        .mount(&mock_server)
        .await;

    let client = NotionClient::new("ntn_test_auth")
        .unwrap()
        .with_api_url(&format!("{}/v1", mock_server.uri()))
        .with_retry_config(0);

    let result = client.search(None, None).await.unwrap();
    assert!(result.results.is_empty());
}

// ============================================================================
// Client operation tests
// ============================================================================

/// `get_page` returns a parsed page.
#[fcp_async_core::runtime::test]
async fn get_page_success() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/v1/pages/page-42"))
        .respond_with(ResponseTemplate::new(200).set_body_json(page_json("page-42", "My Page")))
        .mount(&mock_server)
        .await;

    let client = NotionClient::new("ntn_test")
        .unwrap()
        .with_api_url(&format!("{}/v1", mock_server.uri()));

    let page = client.get_page("page-42").await.unwrap();
    assert_eq!(page.id, "page-42");
}

/// `create_page` returns the created page.
#[fcp_async_core::runtime::test]
async fn create_page_success() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/v1/pages"))
        .respond_with(ResponseTemplate::new(200).set_body_json(page_json("page-new", "New Page")))
        .mount(&mock_server)
        .await;

    let client = NotionClient::new("ntn_test")
        .unwrap()
        .with_api_url(&format!("{}/v1", mock_server.uri()));

    let page = client
        .create_page(json!({
            "parent": { "database_id": "db-1" },
            "properties": { "title": { "title": [{ "text": { "content": "New Page" } }] } }
        }))
        .await
        .unwrap();
    assert_eq!(page.id, "page-new");
}

/// `update_page` returns the updated page.
#[fcp_async_core::runtime::test]
async fn update_page_success() {
    let mock_server = MockServer::start().await;

    Mock::given(method("PATCH"))
        .and(path("/v1/pages/page-42"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(page_json("page-42", "Updated Title")),
        )
        .mount(&mock_server)
        .await;

    let client = NotionClient::new("ntn_test")
        .unwrap()
        .with_api_url(&format!("{}/v1", mock_server.uri()));

    let page = client
        .update_page("page-42", json!({ "properties": {} }))
        .await
        .unwrap();
    assert_eq!(page.id, "page-42");
}

#[fcp_async_core::runtime::test]
async fn page_and_block_deletes_use_the_configured_version_trash_field() {
    for (version, field) in [("2025-09-03", "archived"), ("2026-03-11", "in_trash")] {
        let server = MockServer::start().await;
        let client =
            NotionClient::new_with_version(NotionAuth::Token("ntn_test".into()), Some(version))
                .unwrap()
                .with_api_url(&format!("{}/v1", server.uri()))
                .with_retry_config(0);
        for (collection, kind) in [("pages", "page"), ("blocks", "block")] {
            Mock::given(method("PATCH"))
                .and(path(format!("/v1/{collection}/item-42")))
                .and(header("notion-version", version))
                .and(body_json(json!({(field): true})))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "id": "item-42", "object": kind, (field): true
                })))
                .expect(1)
                .mount(&server)
                .await;
        }
        assert!(client.delete_page("item-42").await.unwrap().archived);
        assert_eq!(client.delete_block("item-42").await.unwrap()[field], true);
        for key in ["archived", "in_trash"] {
            let err = client
                .update_block("item-42", json!({(key): true}))
                .await
                .unwrap_err();
            assert!(matches!(err, NotionError::Validation { .. }));
        }
        server.verify().await;
    }
}

/// `query_database` returns paginated results.
#[fcp_async_core::runtime::test]
async fn query_database_success() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/v1/databases/db-1/query"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "object": "list",
            "results": [
                page_json("page-1", "Result 1"),
                page_json("page-2", "Result 2")
            ],
            "has_more": true,
            "next_cursor": "cursor-abc"
        })))
        .mount(&mock_server)
        .await;

    let client = NotionClient::new("ntn_test")
        .unwrap()
        .with_api_url(&format!("{}/v1", mock_server.uri()));

    let result = client.query_database("db-1", None, None).await.unwrap();
    assert_eq!(result.results.len(), 2);
    assert!(result.has_more);
    assert_eq!(result.next_cursor.as_deref(), Some("cursor-abc"));
}

/// `search` returns results.
#[fcp_async_core::runtime::test]
async fn search_success() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/v1/search"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "object": "list",
            "results": [page_json("page-found", "Found")],
            "has_more": false
        })))
        .mount(&mock_server)
        .await;

    let client = NotionClient::new("ntn_test")
        .unwrap()
        .with_api_url(&format!("{}/v1", mock_server.uri()));

    let result = client.search(Some("test"), None).await.unwrap();
    assert_eq!(result.results.len(), 1);
    assert!(!result.has_more);
}

/// `get_block_children` returns block list.
#[fcp_async_core::runtime::test]
async fn get_block_children_success() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/v1/blocks/block-1/children"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "object": "list",
            "results": [
                { "object": "block", "id": "child-1", "type": "paragraph" }
            ],
            "has_more": false
        })))
        .mount(&mock_server)
        .await;

    let client = NotionClient::new("ntn_test")
        .unwrap()
        .with_api_url(&format!("{}/v1", mock_server.uri()));

    let result = client.get_block_children("block-1").await.unwrap();
    assert_eq!(result.results.len(), 1);
}

/// `list_comments` returns comments.
#[fcp_async_core::runtime::test]
async fn list_comments_success() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/v1/comments"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "object": "list",
            "results": [
                { "object": "comment", "id": "cmt-1" }
            ],
            "has_more": false
        })))
        .mount(&mock_server)
        .await;

    let client = NotionClient::new("ntn_test")
        .unwrap()
        .with_api_url(&format!("{}/v1", mock_server.uri()));

    let result = client.list_comments("block-1").await.unwrap();
    assert_eq!(result.results.len(), 1);
}

// ============================================================================
// Connector-level invoke tests
// ============================================================================

/// Invoke `notion.search` through the connector.
#[fcp_async_core::runtime::test]
async fn invoke_search_through_connector() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/v1/search"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "object": "list",
            "results": [page_json("pg-1", "Found Page")],
            "has_more": false
        })))
        .mount(&mock_server)
        .await;

    let mut connector = NotionConnector::new();
    setup_configure(&mut connector, &format!("{}/v1", mock_server.uri())).await;
    let signing_key = setup_handshake(&mut connector, &["notion.search"]).await;
    let token = generate_valid_token(&signing_key, "notion.search", &connector);

    let result = connector
        .handle_invoke(json!({
            "type": "invoke",
            "id": "search",
            "connector_id": "fcp.notion",
            "zone_id": "z:work",
            "operation": "notion.search",
            "input": { "query": "test" },
            "capability_token": token
        }))
        .await
        .unwrap();

    let results = result["results"].as_array().unwrap();
    assert_eq!(results.len(), 1);
}

#[fcp_async_core::runtime::test]
async fn page_markdown_reads_subtrees_and_appends_with_an_exact_content_grant() {
    use wiremock::matchers::query_param;

    let provider = MockServer::start().await;
    let page = "260304ab-0000-4000-8000-000000000001";
    let subtree = "260304ab-0000-4000-8000-000000000002";
    let compact_page = page.replace('-', "");
    let markdown = "## New work\n\n- [ ] done  \n";
    let render = |id: &str, body: &str, missing: Vec<&str>| json!({
        "object": "page_markdown", "id": id, "markdown": body,
        "truncated": !missing.is_empty(), "unknown_block_ids": missing,
    });
    for (id, route_id, body, missing) in [
        (page, compact_page.as_str(), "Private original", vec![subtree]),
        (subtree, subtree, "Subtree", Vec::new()),
    ] {
        Mock::given(method("GET"))
            .and(path(format!("/v1/pages/{route_id}/markdown")))
            .and(query_param("markdown_version", "v2"))
            .respond_with(ResponseTemplate::new(200).set_body_json(render(id, body, missing)))
            .expect(1)
            .mount(&provider)
            .await;
    }
    let mut applied = render(page, "Private original\n\n## New work", Vec::new());
    applied["warnings"] = json!([{"type":"content_normalized"}]);
    Mock::given(method("PATCH"))
        .and(path(format!("/v1/pages/{compact_page}/markdown")))
        .and(body_json(json!({
            "type":"insert_content", "insert_content":{"content":markdown}, "markdown_version":"v2"
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(applied))
        .expect(1)
        .mount(&provider)
        .await;

    let mut connector = NotionConnector::new();
    setup_configure(&mut connector, &format!("{}/v1", provider.uri())).await;
    let read = "notion.get_page_markdown";
    let write = "notion.append_page_markdown";
    let key = setup_handshake(&mut connector, &[read, write]).await;
    let invoke = |id: &str, op: &str, target: &str, input: serde_json::Value| json!({
        "type":"invoke", "id":id, "connector_id":"fcp.notion","zone_id":"z:work",
        "operation":op, "input":input,
        "capability_token":generate_scoped_token(&key, op, &connector, target)
    });
    let scope = format!("notion://block/{page}");
    let target = json!({"page_id":compact_page});
    let metadata_grant = format!("notion://page/{page}");
    assert!(connector.handle_invoke(invoke("metadata", read, &metadata_grant, target.clone())).await.is_err());
    let result = connector.handle_invoke(invoke("read", read, &scope, target)).await.unwrap();
    assert_eq!(result["markdown"], "Private original");
    assert_eq!(result["truncated"], true);
    let follow = json!({"page_id":result["unknown_block_ids"][0]});
    assert!(connector.handle_invoke(invoke("ungranted-subtree", read, &scope, follow.clone())).await.is_err());
    let child_scope = format!("notion://block/{subtree}");
    let next = connector.handle_invoke(invoke("subtree", read, &child_scope, follow)).await.unwrap();
    assert_eq!(next["markdown"], "Subtree");
    assert_eq!(next["truncated"], false);
    let input = json!({"page_id":compact_page, "markdown":markdown});
    let result = connector.handle_invoke(invoke("append", write, &scope, input)).await.unwrap();
    assert_eq!(result, json!({"page_id":page, "warnings":[{"type":"content_normalized"}]}));
    provider.verify().await;
}

#[fcp_async_core::runtime::test]
async fn markdown_append_rejects_unconfirmed_or_ambiguous_writes_without_replay() {
    for response in [
        ResponseTemplate::new(200).set_body_json(json!({
            "object":"page_markdown","id":"another","markdown":"content",
            "truncated":false,"unknown_block_ids":[]
        })),
        ResponseTemplate::new(202).set_body_json(json!({"object":"async_task", "id":"task"})),
        ResponseTemplate::new(503).set_body_json(json!({"message":"unavailable"})),
    ] {
        let server = MockServer::start().await;
        Mock::given(method("PATCH"))
            .and(path("/pages/page/markdown"))
            .respond_with(response).expect(1).mount(&server).await;
        let client = NotionClient::new("ntn_test_fixture")
            .unwrap().with_api_url(&server.uri()).with_retry_config(3);
        assert!(client.append_page_markdown("page", "  ").await.is_err());
        assert!(matches!(
            client.append_page_markdown("page", "hello").await,
            Err(NotionError::UnconfirmedWrite { .. })
        ));
        server.verify().await;
    }
}

/// Invoke `notion.get_page` through the connector.
#[fcp_async_core::runtime::test]
async fn invoke_get_page_through_connector() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/v1/pages/pg-42"))
        .respond_with(ResponseTemplate::new(200).set_body_json(page_json("pg-42", "My Page")))
        .mount(&mock_server)
        .await;

    let mut connector = NotionConnector::new();
    setup_configure(&mut connector, &format!("{}/v1", mock_server.uri())).await;
    let signing_key = setup_handshake(&mut connector, &["notion.get_page"]).await;
    let token = generate_valid_token(&signing_key, "notion.get_page", &connector);

    let result = connector
        .handle_invoke(json!({
            "type": "invoke",
            "id": "get-page",
            "connector_id": "fcp.notion",
            "zone_id": "z:work",
            "operation": "notion.get_page",
            "input": { "page_id": "pg-42" },
            "capability_token": token
        }))
        .await
        .unwrap();

    assert_eq!(result["page"]["id"], "pg-42");
}

#[fcp_async_core::runtime::test]
async fn retrieve_explicit_data_source_with_versioned_scope_and_metadata() {
    let provider = MockServer::start().await;
    let schema = json!({
        "object":"data_source", "id":"source-1", "properties":{"Name":{"type":"title"}}
    });
    Mock::given(method("GET"))
        .and(path("/v1/data_sources/source-1"))
        .and(header("notion-version", DEFAULT_NOTION_VERSION))
        .respond_with(ResponseTemplate::new(200).set_body_json(schema.clone()))
        .expect(1)
        .mount(&provider)
        .await;

    let mut connector = NotionConnector::new();
    setup_configure(&mut connector, &format!("{}/v1", provider.uri())).await;
    let operation = "notion.get_data_source";
    let key = setup_handshake(&mut connector, &[operation]).await;
    let token = generate_scoped_token(&key, operation, &connector, "notion://data_source/source-1");
    let mut request = json!({
        "type": "invoke", "id":"wrong-id", "connector_id":"fcp.notion", "zone_id":"z:work",
        "operation":operation, "capability_token":token, "input":{"database_id":"source-1"}
    });
    assert!(connector.handle_invoke(request.clone()).await.is_err());
    request["id"] = json!("other-source");
    request["input"] = json!({"data_source_id":"source-2"});
    assert!(connector.handle_invoke(request.clone()).await.is_err());
    request["id"] = json!("explicit-source");
    request["input"] = json!({"data_source_id":"source-1"});
    let result = connector.handle_invoke(request).await.unwrap();
    assert_eq!(result["data_source"], schema);
}

#[fcp_async_core::runtime::test]
async fn data_source_query_rejects_invalid_options_and_legacy_versions_before_io() {
    use fcp_notion::client::NotionAuth;
    let provider = MockServer::start().await;
    let auth = NotionAuth::Token("secret".into());
    let client = NotionClient::new_with_version(auth.clone(), Some("2025-09-03"))
        .unwrap()
        .with_api_url(&provider.uri());
    for size in [0, 101] {
        assert!(
            client
                .query_data_source("source", None, None, Some(size), None)
                .await
                .is_err()
        );
    }
    assert!(
        client
            .query_data_source("source", None, Some(&[json!(false)]), None, None)
            .await
            .is_err()
    );

    let old = NotionClient::new_with_version(auth, Some("2022-06-28"))
        .unwrap()
        .with_api_url(&provider.uri());
    assert!(old.get_data_source("source").await.is_err());
    assert!(
        old.query_data_source("source", None, None, None, None)
            .await
            .is_err()
    );
    assert!(provider.received_requests().await.unwrap().is_empty());
}

/// Invoke `notion.query_database` through the connector.
#[fcp_async_core::runtime::test]
async fn invoke_query_database_through_connector() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/v1/databases/db-1/query"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "object": "list",
            "results": [page_json("pg-r1", "Row 1")],
            "has_more": false,
            "next_cursor": null
        })))
        .mount(&mock_server)
        .await;

    let mut connector = NotionConnector::new();
    setup_configure(&mut connector, &format!("{}/v1", mock_server.uri())).await;
    let signing_key = setup_handshake(&mut connector, &["notion.query_database"]).await;
    let token = generate_valid_token(&signing_key, "notion.query_database", &connector);

    let result = connector
        .handle_invoke(json!({
            "type": "invoke",
            "id": "query-database",
            "connector_id": "fcp.notion",
            "zone_id": "z:work",
            "operation": "notion.query_database",
            "input": { "database_id": "db-1" },
            "capability_token": token
        }))
        .await
        .unwrap();

    assert_eq!(result["results"].as_array().unwrap().len(), 1);
    assert_eq!(result["has_more"], false);
}

/// Invoke `notion.create_page` through the connector.
#[fcp_async_core::runtime::test]
async fn invoke_create_page_through_connector() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/v1/pages"))
        .respond_with(ResponseTemplate::new(200).set_body_json(page_json("pg-new", "New Page")))
        .mount(&mock_server)
        .await;

    let mut connector = NotionConnector::new();
    setup_configure(&mut connector, &format!("{}/v1", mock_server.uri())).await;
    let signing_key = setup_handshake(&mut connector, &["notion.create_page"]).await;
    let token = generate_valid_token(&signing_key, "notion.create_page", &connector);

    let result = connector
        .handle_invoke(json!({
            "type": "invoke",
            "id": "create-page",
            "connector_id": "fcp.notion",
            "zone_id": "z:work",
            "operation": "notion.create_page",
            "input": {
                "parent": { "database_id": "db-1" },
                "properties": { "Name": { "title": [{ "text": { "content": "New Page" } }] } }
            },
            "capability_token": token
        }))
        .await
        .unwrap();

    assert_eq!(result["page"]["id"], "pg-new");
}

/// Invoke `notion.update_page` through the connector.
#[fcp_async_core::runtime::test]
async fn invoke_update_page_through_connector() {
    let mock_server = MockServer::start().await;

    Mock::given(method("PATCH"))
        .and(path("/v1/pages/pg-42"))
        .respond_with(ResponseTemplate::new(200).set_body_json(page_json("pg-42", "Updated Title")))
        .mount(&mock_server)
        .await;

    let mut connector = NotionConnector::new();
    setup_configure(&mut connector, &format!("{}/v1", mock_server.uri())).await;
    let signing_key = setup_handshake(&mut connector, &["notion.update_page"]).await;
    let token = generate_valid_token(&signing_key, "notion.update_page", &connector);

    let result = connector
        .handle_invoke(json!({
            "type": "invoke",
            "id": "update-page",
            "connector_id": "fcp.notion",
            "zone_id": "z:work",
            "operation": "notion.update_page",
            "input": {
                "page_id": "pg-42",
                "properties": { "Status": { "select": { "name": "Done" } } }
            },
            "capability_token": token
        }))
        .await
        .unwrap();

    assert_eq!(result["page"]["id"], "pg-42");
}

/// Invoke `notion.delete_page` through the connector.
#[fcp_async_core::runtime::test]
async fn invoke_delete_page_through_connector() {
    let mock_server = MockServer::start().await;

    Mock::given(method("PATCH"))
        .and(path("/v1/pages/pg-42"))
        .respond_with(ResponseTemplate::new(200).set_body_json({
            let mut p = page_json("pg-42", "Archived");
            p["in_trash"] = json!(true);
            p
        }))
        .mount(&mock_server)
        .await;

    let mut connector = NotionConnector::new();
    setup_configure(&mut connector, &format!("{}/v1", mock_server.uri())).await;
    let signing_key = setup_handshake(&mut connector, &["notion.delete_page"]).await;
    let token = generate_valid_token(&signing_key, "notion.delete_page", &connector);

    let result = connector
        .handle_invoke(json!({
            "type": "invoke",
            "id": "delete-page",
            "connector_id": "fcp.notion",
            "zone_id": "z:work",
            "operation": "notion.delete_page",
            "input": { "page_id": "pg-42" },
            "capability_token": token
        }))
        .await
        .unwrap();

    assert_eq!(result["page"]["id"], "pg-42");
    assert_eq!(result["page"]["archived"], true);
}

/// Invoke `notion.get_database` through the connector.
#[fcp_async_core::runtime::test]
async fn invoke_get_database_through_connector() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/v1/databases/db-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "db-1",
            "object": "database",
            "title": [{"text": {"content": "Tasks"}, "plain_text": "Tasks"}],
            "properties": { "Name": {"type": "title", "title": {}} }
        })))
        .mount(&mock_server)
        .await;

    let mut connector = NotionConnector::new();
    setup_configure(&mut connector, &format!("{}/v1", mock_server.uri())).await;
    let signing_key = setup_handshake(&mut connector, &["notion.get_database"]).await;
    let token = generate_valid_token(&signing_key, "notion.get_database", &connector);

    let result = connector
        .handle_invoke(json!({
            "type": "invoke",
            "id": "get-database",
            "connector_id": "fcp.notion",
            "zone_id": "z:work",
            "operation": "notion.get_database",
            "input": { "database_id": "db-1" },
            "capability_token": token
        }))
        .await
        .unwrap();

    assert_eq!(result["database"]["id"], "db-1");
    assert_eq!(result["database"]["object"], "database");
}

/// Invoke `notion.create_database` through the connector.
#[fcp_async_core::runtime::test]
async fn invoke_create_database_through_connector() {
    let properties = json!({"Name": {"title": {}}});
    let title = json!([{"text":{"content":"New DB"}}]);
    for version in ["2022-06-28", "2026-03-11"] {
        let server = MockServer::start().await;
        let mut connector = NotionConnector::new();
        connector
            .handle_configure(json!({
                "token":"ntn_example",
                "api_url":format!("{}/v1",server.uri()),
                "notion_version":version
            }))
            .await
            .unwrap();
        let key = setup_handshake(&mut connector, &["notion.create_database"]).await;
        let mut input = json!({"parent":{"page_id":"pg-1"},"title":title,"is_inline":true});
        let mut expected = input.clone();
        expected["parent"]["type"] = json!("page_id");
        let response = if version == "2022-06-28" {
            input["initial_data_source"] = json!({"properties":properties});
            expected["properties"] = properties.clone();
            json!({"object":"database","id":"db-new","properties":properties})
        } else {
            input["properties"] = properties.clone();
            expected["initial_data_source"] = json!({"properties":properties});
            json!({"object":"database","id":"db-new","data_sources":[{"id":"source","name":"New DB"}]})
        };
        Mock::given(method("POST"))
            .and(path("/v1/databases"))
            .and(header("notion-version", version))
            .and(body_json(expected))
            .respond_with(ResponseTemplate::new(200).set_body_json(response.clone()))
            .expect(1)
            .mount(&server)
            .await;
        let token = generate_valid_token(&key, "notion.create_database", &connector);
        let result = connector
            .handle_invoke(json!({
                "type":"invoke", "id":"create-database", "connector_id":"fcp.notion",
                "zone_id":"z:work","operation":"notion.create_database",
                "input":input,"capability_token":token
            }))
            .await
            .unwrap();
        assert_eq!(result["database"], response);
        server.verify().await;
    }
}

#[fcp_async_core::runtime::test]
async fn create_database_with_default_source_does_not_replay_an_uncertain_write() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/databases"))
        .and(body_json(json!({"parent":{"type":"page_id","page_id":"p"}})))
        .respond_with(ResponseTemplate::new(503))
        .expect(1)
        .mount(&server)
        .await;
    let client =
        NotionClient::new_with_version(NotionAuth::Token("ntn_test".into()), Some("2026-03-11"))
            .unwrap()
            .with_api_url(&format!("{}/v1", server.uri()))
            .with_retry_config(3);
    let error = client
        .create_database(json!({"parent":{"page_id":"p"}}))
        .await
        .unwrap_err();
    assert!(matches!(
        error.to_fcp_error(),
        FcpError::External {
            retryable: false,
            status_code: Some(503),
            ..
        }
    ));
    server.verify().await;
}

/// Invoke `notion.update_database` through the connector.
#[fcp_async_core::runtime::test]
async fn invoke_update_database_through_connector() {
    let mock_server = MockServer::start().await;

    Mock::given(method("PATCH"))
        .and(path("/v1/databases/db-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "db-1",
            "object": "database",
            "title": [{"text": {"content": "Updated"}, "plain_text": "Updated"}],
            "properties": { "Name": {"type": "title", "title": {}} }
        })))
        .mount(&mock_server)
        .await;

    let mut connector = NotionConnector::new();
    setup_configure(&mut connector, &format!("{}/v1", mock_server.uri())).await;
    let signing_key = setup_handshake(&mut connector, &["notion.update_database"]).await;
    let token = generate_valid_token(&signing_key, "notion.update_database", &connector);

    let result = connector
        .handle_invoke(json!({
            "type": "invoke",
            "id": "update-database",
            "connector_id": "fcp.notion",
            "zone_id": "z:work",
            "operation": "notion.update_database",
            "input": {
                "database_id": "db-1",
                "title": [{ "text": { "content": "Updated" } }]
            },
            "capability_token": token
        }))
        .await
        .unwrap();

    assert_eq!(result["database"]["id"], "db-1");
}

#[fcp_async_core::runtime::test]
async fn schema_update_requires_the_selected_source_and_sends_only_the_properties() {
    let server = MockServer::start().await;
    let mut connector = NotionConnector::new();
    connector
        .handle_configure(json!({
            "token":"ntn_test","notion_version":"2026-03-11","api_url":format!("{}/v1",server.uri())
        }))
        .await
        .unwrap();
    let operation = "notion.update_data_source";
    let key = setup_handshake(&mut connector, &[operation, "notion.update_database"]).await;
    let properties = json!({"oldP":null, "nameP":{"name":"Hours"}, "Flag":{"checkbox":{}}});
    let source =
        json!({"object":"data_source","id":"source-1","properties":{"Flag":{"type":"checkbox"}}});
    Mock::given(method("PATCH"))
        .and(path("/v1/data_sources/source-1"))
        .and(body_json(json!({"properties":properties})))
        .respond_with(ResponseTemplate::new(200).set_body_json(source.clone()))
        .expect(1)
        .mount(&server)
        .await;
    let scoped = |scope| generate_scoped_token(&key, operation, &connector, scope);
    let mut request = json!({
        "type":"invoke", "id":"wrong-scope", "connector_id":"fcp.notion", "zone_id":"z:work",
        "operation":operation,"input":{"data_source_id":"source-1","properties":properties},
        "capability_token":scoped("notion://database/source-1")
    });
    assert!(connector.handle_invoke(request.clone()).await.is_err());
    request["id"] = json!("update-source");
    request["capability_token"] = json!(scoped("notion://data_source/source-1"));
    assert_eq!(
        connector.handle_invoke(request).await.unwrap()["data_source"],
        source
    );

    let database_op = "notion.update_database";
    let mut misplaced = json!({
        "type":"simulate","id":"wrong-operation","connector_id":"fcp.notion","zone_id":"z:work",
        "operation":database_op, "input":{"database_id":"db","properties":properties,"title":[]},
        "capability_token":generate_valid_token(&key, database_op, &connector)
    });
    assert_eq!(
        connector.handle_simulate(misplaced.clone()).await.unwrap()["would_succeed"],
        false
    );
    misplaced["type"] = json!("invoke");
    assert!(
        connector
            .handle_invoke(misplaced)
            .await
            .unwrap_err()
            .to_string()
            .contains("notion.update_data_source")
    );
    server.verify().await;
}

#[fcp_async_core::runtime::test]
async fn a_schema_rename_is_not_replayed_after_an_uncertain_provider_response() {
    for (reply, expected_status) in [
        (ResponseTemplate::new(503), Some(503)),
        (
            ResponseTemplate::new(200).set_body_json(json!({"object":"data_source","id":"other"})),
            None,
        ),
    ] {
        let server = MockServer::start().await;
        Mock::given(method("PATCH"))
            .and(path("/v1/data_sources/s"))
            .and(body_json(json!({"properties":{"Estimate":{"name":"Hours"}}})))
            .respond_with(reply)
            .expect(1)
            .mount(&server)
            .await;
        let client =
            NotionClient::new_with_version(NotionAuth::Token("ntn_test".into()), Some("2026-03-11"))
                .unwrap()
                .with_api_url(&format!("{}/v1", server.uri()))
                .with_retry_config(3);
        let error = client
            .update_data_source("s", json!({"Estimate":{"name":"Hours"}}))
            .await
            .unwrap_err();
        assert!(matches!(
            error.to_fcp_error(),
            FcpError::External {retryable:false, status_code, ..} if status_code == expected_status
        ));
        server.verify().await;
    }
}

#[fcp_async_core::runtime::test]
async fn legacy_database_schema_updates_remain_available_without_a_data_source_endpoint() {
    let server = MockServer::start().await;
    let client =
        NotionClient::new_with_version(NotionAuth::Token("ntn_test".into()), Some("2022-06-28"))
            .unwrap()
            .with_api_url(&format!("{}/v1", server.uri()))
            .with_retry_config(0);
    let schema = json!({"properties":{"Count":{"number":{}}}});
    assert!(
        client
            .update_data_source("s", schema["properties"].clone())
            .await
            .is_err()
    );
    Mock::given(method("PATCH"))
        .and(path("/v1/databases/db"))
        .and(body_json(schema.clone()))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"object":"database","id":"db"})),
        )
        .expect(1)
        .mount(&server)
        .await;
    assert_eq!(
        client.update_database("db", schema).await.unwrap()["id"],
        "db"
    );
    server.verify().await;
}

/// Invoke `notion.get_block` through the connector.
#[fcp_async_core::runtime::test]
async fn invoke_get_block_through_connector() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/v1/blocks/blk-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "blk-1",
            "object": "block",
            "type": "paragraph",
            "has_children": false,
            "paragraph": {
                "rich_text": [{"text": {"content": "Hello"}, "plain_text": "Hello"}]
            }
        })))
        .mount(&mock_server)
        .await;

    let mut connector = NotionConnector::new();
    setup_configure(&mut connector, &format!("{}/v1", mock_server.uri())).await;
    let signing_key = setup_handshake(&mut connector, &["notion.get_block"]).await;
    let token = generate_valid_token(&signing_key, "notion.get_block", &connector);

    let result = connector
        .handle_invoke(json!({
            "type": "invoke",
            "id": "get-block",
            "connector_id": "fcp.notion",
            "zone_id": "z:work",
            "operation": "notion.get_block",
            "input": { "block_id": "blk-1" },
            "capability_token": token
        }))
        .await
        .unwrap();

    assert_eq!(result["block"]["id"], "blk-1");
    assert_eq!(result["block"]["type"], "paragraph");
}

/// Invoke `notion.update_block` through the connector.
#[fcp_async_core::runtime::test]
async fn invoke_update_block_through_connector() {
    let mock_server = MockServer::start().await;

    Mock::given(method("PATCH"))
        .and(path("/v1/blocks/blk-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "blk-1",
            "object": "block",
            "type": "paragraph",
            "paragraph": {
                "rich_text": [{"text": {"content": "Updated"}, "plain_text": "Updated"}]
            }
        })))
        .mount(&mock_server)
        .await;

    let mut connector = NotionConnector::new();
    setup_configure(&mut connector, &format!("{}/v1", mock_server.uri())).await;
    let signing_key = setup_handshake(&mut connector, &["notion.update_block"]).await;
    let token = generate_valid_token(&signing_key, "notion.update_block", &connector);

    let result = connector
        .handle_invoke(json!({
            "type": "invoke",
            "id": "update-block",
            "connector_id": "fcp.notion",
            "zone_id": "z:work",
            "operation": "notion.update_block",
            "input": {
                "block_id": "blk-1",
                "paragraph": { "rich_text": [{ "text": { "content": "Updated" } }] }
            },
            "capability_token": token
        }))
        .await
        .unwrap();

    assert_eq!(result["block"]["id"], "blk-1");
}

/// Invoke `notion.delete_block` through the connector.
#[fcp_async_core::runtime::test]
async fn invoke_delete_block_through_connector() {
    let mock_server = MockServer::start().await;

    Mock::given(method("PATCH"))
        .and(path("/v1/blocks/blk-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "blk-1",
            "object": "block",
            "type": "paragraph",
            "in_trash": true
        })))
        .mount(&mock_server)
        .await;

    let mut connector = NotionConnector::new();
    setup_configure(&mut connector, &format!("{}/v1", mock_server.uri())).await;
    let signing_key = setup_handshake(&mut connector, &["notion.delete_block"]).await;
    let token = generate_valid_token(&signing_key, "notion.delete_block", &connector);

    let result = connector
        .handle_invoke(json!({
            "type": "invoke",
            "id": "delete-block",
            "connector_id": "fcp.notion",
            "zone_id": "z:work",
            "operation": "notion.delete_block",
            "input": { "block_id": "blk-1" },
            "capability_token": token
        }))
        .await
        .unwrap();

    assert_eq!(result["block"]["id"], "blk-1");
    assert_eq!(result["block"]["in_trash"], true);
}

/// Invoke `notion.get_block_children` through the connector.
#[fcp_async_core::runtime::test]
async fn invoke_get_block_children_through_connector() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/v1/blocks/blk-1/children"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "object": "list",
            "results": [
                { "object": "block", "id": "child-1", "type": "paragraph" },
                { "object": "block", "id": "child-2", "type": "heading_1" }
            ],
            "has_more": false
        })))
        .mount(&mock_server)
        .await;

    let mut connector = NotionConnector::new();
    setup_configure(&mut connector, &format!("{}/v1", mock_server.uri())).await;
    let signing_key = setup_handshake(&mut connector, &["notion.get_block_children"]).await;
    let token = generate_valid_token(&signing_key, "notion.get_block_children", &connector);

    let result = connector
        .handle_invoke(json!({
            "type": "invoke",
            "id": "get-block-children",
            "connector_id": "fcp.notion",
            "zone_id": "z:work",
            "operation": "notion.get_block_children",
            "input": { "block_id": "blk-1" },
            "capability_token": token
        }))
        .await
        .unwrap();

    assert_eq!(result["results"].as_array().unwrap().len(), 2);
    assert_eq!(result["has_more"], false);
}

/// Invoke `notion.append_blocks` through the connector.
#[fcp_async_core::runtime::test]
async fn invoke_append_blocks_through_connector() {
    let mock_server = MockServer::start().await;

    Mock::given(method("PATCH"))
        .and(path("/v1/blocks/blk-1/children"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "object": "list",
            "results": [
                { "object": "block", "id": "new-blk-1", "type": "paragraph" }
            ],
            "has_more": false
        })))
        .mount(&mock_server)
        .await;

    let mut connector = NotionConnector::new();
    setup_configure(&mut connector, &format!("{}/v1", mock_server.uri())).await;
    let signing_key = setup_handshake(&mut connector, &["notion.append_blocks"]).await;
    let token = generate_valid_token(&signing_key, "notion.append_blocks", &connector);

    let result = connector
        .handle_invoke(json!({
            "type": "invoke",
            "id": "append-blocks",
            "connector_id": "fcp.notion",
            "zone_id": "z:work",
            "operation": "notion.append_blocks",
            "input": {
                "block_id": "blk-1",
                "children": [
                    {
                        "object": "block",
                        "type": "paragraph",
                        "paragraph": {
                            "rich_text": [{ "text": { "content": "Hello world" } }]
                        }
                    }
                ]
            },
            "capability_token": token
        }))
        .await
        .unwrap();

    assert_eq!(result["results"].as_array().unwrap().len(), 1);
}

/// Invoke `notion.add_comment` through the connector.
#[fcp_async_core::runtime::test]
async fn invoke_add_comment_through_connector() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/v1/comments"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "object": "comment",
            "id": "cmt-new",
            "parent": { "page_id": "pg-1" },
            "rich_text": [{ "text": { "content": "Looks good!" }, "plain_text": "Looks good!" }]
        })))
        .mount(&mock_server)
        .await;

    let mut connector = NotionConnector::new();
    setup_configure(&mut connector, &format!("{}/v1", mock_server.uri())).await;
    let signing_key = setup_handshake(&mut connector, &["notion.add_comment"]).await;
    let token = generate_valid_token(&signing_key, "notion.add_comment", &connector);

    let result = connector
        .handle_invoke(json!({
            "type": "invoke",
            "id": "add-comment",
            "connector_id": "fcp.notion",
            "zone_id": "z:work",
            "operation": "notion.add_comment",
            "input": {
                "parent": { "page_id": "pg-1" },
                "rich_text": [{ "text": { "content": "Looks good!" } }]
            },
            "capability_token": token
        }))
        .await
        .unwrap();

    assert_eq!(result["comment"]["id"], "cmt-new");
}

/// Invoke `notion.list_comments` through the connector.
#[fcp_async_core::runtime::test]
async fn invoke_list_comments_through_connector() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/v1/comments"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "object": "list",
            "results": [
                { "object": "comment", "id": "cmt-1" },
                { "object": "comment", "id": "cmt-2" }
            ],
            "has_more": false
        })))
        .mount(&mock_server)
        .await;

    let mut connector = NotionConnector::new();
    setup_configure(&mut connector, &format!("{}/v1", mock_server.uri())).await;
    let signing_key = setup_handshake(&mut connector, &["notion.list_comments"]).await;
    let token = generate_valid_token(&signing_key, "notion.list_comments", &connector);

    let result = connector
        .handle_invoke(json!({
            "type": "invoke",
            "id": "list-comments",
            "connector_id": "fcp.notion",
            "zone_id": "z:work",
            "operation": "notion.list_comments",
            "input": { "block_id": "pg-1" },
            "capability_token": token
        }))
        .await
        .unwrap();

    assert_eq!(result["results"].as_array().unwrap().len(), 2);
    assert_eq!(result["has_more"], false);
}

/// Wrong capability token is rejected.
#[fcp_async_core::runtime::test]
async fn wrong_capability_rejected() {
    let mock_server = MockServer::start().await;

    let mut connector = NotionConnector::new();
    setup_configure(&mut connector, &format!("{}/v1", mock_server.uri())).await;
    let signing_key = setup_handshake(&mut connector, &["notion.search"]).await;
    let token = generate_valid_token(&signing_key, "notion.search", &connector);

    let result = connector
        .handle_invoke(json!({
            "type": "invoke",
            "id": "get-page-wrong-capability",
            "connector_id": "fcp.notion",
            "zone_id": "z:work",
            "operation": "notion.get_page",
            "input": { "page_id": "pg-1" },
            "capability_token": token
        }))
        .await;

    assert!(result.is_err(), "should reject mismatched capability");
}

/// Missing required field returns `InvalidRequest`.
#[fcp_async_core::runtime::test]
async fn missing_required_field_returns_invalid_request() {
    let mock_server = MockServer::start().await;

    let mut connector = NotionConnector::new();
    setup_configure(&mut connector, &format!("{}/v1", mock_server.uri())).await;
    let signing_key = setup_handshake(&mut connector, &["notion.get_page"]).await;
    let token = generate_valid_token(&signing_key, "notion.get_page", &connector);

    let result = connector
        .handle_invoke(json!({
            "type": "invoke",
            "id": "get-page-missing-field",
            "connector_id": "fcp.notion",
            "zone_id": "z:work",
            "operation": "notion.get_page",
            "input": {},
            "capability_token": token
        }))
        .await;

    assert!(result.is_err());
    assert!(
        matches!(result.unwrap_err(), FcpError::InvalidRequest { .. }),
        "expected InvalidRequest for missing page_id"
    );
}

/// Unknown operation is rejected.
#[fcp_async_core::runtime::test]
async fn unknown_operation_rejected() {
    let mock_server = MockServer::start().await;

    let mut connector = NotionConnector::new();
    setup_configure(&mut connector, &format!("{}/v1", mock_server.uri())).await;
    let signing_key = setup_handshake(&mut connector, &["notion.nonexistent"]).await;
    let token = generate_valid_token(&signing_key, "notion.nonexistent", &connector);

    let result = connector
        .handle_invoke(json!({
            "type": "invoke",
            "id": "unknown-operation",
            "connector_id": "fcp.notion",
            "zone_id": "z:work",
            "operation": "notion.nonexistent",
            "input": {},
            "capability_token": token
        }))
        .await;

    assert!(result.is_err());
}

// ============================================================================
// Search sensitivity tests (u56.4)
// ============================================================================

/// Search results include provenance and taint metadata.
#[fcp_async_core::runtime::test]
async fn search_includes_sensitivity_metadata() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/v1/search"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "object": "list",
            "results": [page_json("pg-1", "Sensitive Doc")],
            "has_more": false
        })))
        .mount(&mock_server)
        .await;

    let mut connector = NotionConnector::new();
    setup_configure(&mut connector, &format!("{}/v1", mock_server.uri())).await;
    let signing_key = setup_handshake(&mut connector, &["notion.search"]).await;
    let token = generate_valid_token(&signing_key, "notion.search", &connector);

    let result = connector
        .handle_invoke(json!({
            "type": "invoke",
            "id": "sensitive-search",
            "connector_id": "fcp.notion",
            "zone_id": "z:work",
            "operation": "notion.search",
            "input": { "query": "sensitive" },
            "capability_token": token
        }))
        .await
        .unwrap();

    // Verify sensitivity metadata
    assert_eq!(result["sensitivity"], "workspace_wide");
    assert_eq!(result["provenance"]["source"], "notion.search");
    assert_eq!(result["provenance"]["scope"], "workspace");

    let taint = result["taint"].as_array().unwrap();
    assert!(taint.iter().any(|t| t == "external_input"));
    assert!(taint.iter().any(|t| t == "cross_workspace"));

    assert_eq!(result["result_count"], 1);
}

/// Search with filter restricting to pages only.
#[fcp_async_core::runtime::test]
async fn search_with_filter() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/v1/search"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "object": "list",
            "results": [
                page_json("pg-1", "Page Result"),
            ],
            "has_more": false
        })))
        .mount(&mock_server)
        .await;

    let mut connector = NotionConnector::new();
    setup_configure(&mut connector, &format!("{}/v1", mock_server.uri())).await;
    let signing_key = setup_handshake(&mut connector, &["notion.search"]).await;
    let token = generate_valid_token(&signing_key, "notion.search", &connector);

    let result = connector
        .handle_invoke(json!({
            "type": "invoke",
            "id": "filtered-search",
            "connector_id": "fcp.notion",
            "zone_id": "z:work",
            "operation": "notion.search",
            "input": {
                "query": "meeting",
                "filter": { "value": "page", "property": "object" }
            },
            "capability_token": token
        }))
        .await
        .unwrap();

    assert_eq!(result["results"].as_array().unwrap().len(), 1);
    assert_eq!(result["has_more"], false);
}

/// Search with empty results.
#[fcp_async_core::runtime::test]
async fn search_empty_results() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/v1/search"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "object": "list",
            "results": [],
            "has_more": false
        })))
        .mount(&mock_server)
        .await;

    let mut connector = NotionConnector::new();
    setup_configure(&mut connector, &format!("{}/v1", mock_server.uri())).await;
    let signing_key = setup_handshake(&mut connector, &["notion.search"]).await;
    let token = generate_valid_token(&signing_key, "notion.search", &connector);

    let result = connector
        .handle_invoke(json!({
            "type": "invoke",
            "id": "empty-search-results",
            "connector_id": "fcp.notion",
            "zone_id": "z:work",
            "operation": "notion.search",
            "input": { "query": "nonexistent" },
            "capability_token": token
        }))
        .await
        .unwrap();

    assert_eq!(result["results"].as_array().unwrap().len(), 0);
    assert_eq!(result["result_count"], 0);
    assert_eq!(result["sensitivity"], "workspace_wide");
}

/// Search redacts person email addresses from results.
#[fcp_async_core::runtime::test]
async fn search_redacts_person_emails() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/v1/search"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "object": "list",
            "results": [{
                "object": "page",
                "id": "pg-pii",
                "properties": {
                    "Assignee": {
                        "type": "people",
                        "people": [{
                            "object": "user",
                            "id": "user-1",
                            "name": "Alice",
                            "person": { "email": "alice@example.com" }
                        }]
                    },
                    "Title": {
                        "type": "title",
                        "title": [{ "text": { "content": "Secret Doc" } }]
                    }
                },
                "created_by": {
                    "object": "user",
                    "id": "user-1",
                    "name": "Alice",
                    "person": { "email": "alice@example.com" }
                },
                "last_edited_by": {
                    "object": "user",
                    "id": "user-2",
                    "name": "Bob",
                    "person": { "email": "bob@example.com" }
                }
            }],
            "has_more": false
        })))
        .mount(&mock_server)
        .await;

    let mut connector = NotionConnector::new();
    setup_configure(&mut connector, &format!("{}/v1", mock_server.uri())).await;
    let signing_key = setup_handshake(&mut connector, &["notion.search"]).await;
    let token = generate_valid_token(&signing_key, "notion.search", &connector);

    let result = connector
        .handle_invoke(json!({
            "type": "invoke",
            "id": "search-redaction",
            "connector_id": "fcp.notion",
            "zone_id": "z:work",
            "operation": "notion.search",
            "input": {},
            "capability_token": token
        }))
        .await
        .unwrap();

    let results = result["results"].as_array().unwrap();
    assert_eq!(results.len(), 1);

    let page = &results[0];

    // Person property emails should be redacted
    let assignee_email = &page["properties"]["Assignee"]["people"][0]["person"]["email"];
    assert_eq!(assignee_email, "[redacted]");

    // created_by email should be redacted
    let created_email = &page["created_by"]["person"]["email"];
    assert_eq!(created_email, "[redacted]");

    // last_edited_by email should be redacted
    let edited_email = &page["last_edited_by"]["person"]["email"];
    assert_eq!(edited_email, "[redacted]");

    // Non-PII fields preserved
    assert_eq!(page["id"], "pg-pii");
    assert_eq!(page["created_by"]["name"], "Alice");
}

/// Search with `notion.read` capability is rejected — requires `notion.search`.
#[fcp_async_core::runtime::test]
async fn search_requires_search_capability() {
    let mock_server = MockServer::start().await;

    let mut connector = NotionConnector::new();
    setup_configure(&mut connector, &format!("{}/v1", mock_server.uri())).await;
    let signing_key = setup_handshake(&mut connector, &["notion.read"]).await;
    let token = generate_valid_token(&signing_key, "notion.read", &connector);

    let result = connector
        .handle_invoke(json!({
            "type": "invoke",
            "id": "search-wrong-capability",
            "connector_id": "fcp.notion",
            "zone_id": "z:work",
            "operation": "notion.search",
            "input": { "query": "test" },
            "capability_token": token
        }))
        .await;

    assert!(
        result.is_err(),
        "notion.read should not grant access to search"
    );
}

/// Search with `created_by`/`last_edited_by` redaction on type variants.
#[fcp_async_core::runtime::test]
async fn search_redacts_created_by_last_edited_by_property_types() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/v1/search"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "object": "list",
            "results": [{
                "object": "page",
                "id": "pg-prop",
                "properties": {
                    "Creator": {
                        "type": "created_by",
                        "created_by": {
                            "object": "user",
                            "id": "user-3",
                            "name": "Carol",
                            "person": { "email": "carol@example.com" }
                        }
                    },
                    "Editor": {
                        "type": "last_edited_by",
                        "last_edited_by": {
                            "object": "user",
                            "id": "user-4",
                            "name": "Dave",
                            "person": { "email": "dave@example.com" }
                        }
                    }
                }
            }],
            "has_more": false
        })))
        .mount(&mock_server)
        .await;

    let mut connector = NotionConnector::new();
    setup_configure(&mut connector, &format!("{}/v1", mock_server.uri())).await;
    let signing_key = setup_handshake(&mut connector, &["notion.search"]).await;
    let token = generate_valid_token(&signing_key, "notion.search", &connector);

    let result = connector
        .handle_invoke(json!({
            "type": "invoke",
            "id": "search-property-redaction",
            "connector_id": "fcp.notion",
            "zone_id": "z:work",
            "operation": "notion.search",
            "input": { "query": "prop test" },
            "capability_token": token
        }))
        .await
        .unwrap();

    let page = &result["results"][0];

    // created_by property type should have email redacted
    assert_eq!(
        page["properties"]["Creator"]["created_by"]["person"]["email"],
        "[redacted]"
    );
    // last_edited_by property type should have email redacted
    assert_eq!(
        page["properties"]["Editor"]["last_edited_by"]["person"]["email"],
        "[redacted]"
    );
    // Names preserved
    assert_eq!(page["properties"]["Creator"]["created_by"]["name"], "Carol");
    assert_eq!(
        page["properties"]["Editor"]["last_edited_by"]["name"],
        "Dave"
    );
}

// ============================================================================
// Replay safety on retry (br-kxd3e)
// ============================================================================
//
// Notion is the connector where BOTH directions of the "verb decides nothing"
// trap appear in one client:
//
//   - `/search` and `/databases/{id}/query` are POSTs that only READ, so
//     refusing their retries would be a pure availability loss.
//   - `PATCH /blocks/{id}/children` APPENDS, so it is a PATCH that is NOT
//     idempotent — replaying it adds the blocks a second time.
//
// The three tests below pin one case each.

fn retrying_client(mock_server: &MockServer) -> NotionClient {
    NotionClient::new("test-token")
        .unwrap()
        .with_api_url(&format!("{}/v1", mock_server.uri()))
        .with_retry_config(3)
}

#[fcp_async_core::runtime::test]
async fn create_page_is_not_retried_after_a_5xx() {
    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/pages"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&mock_server)
        .await;

    let result = retrying_client(&mock_server)
        .create_page(json!({ "parent": { "page_id": "p" } }))
        .await;
    assert!(result.is_err());

    let requests = mock_server
        .received_requests()
        .await
        .expect("recorded requests");
    assert_eq!(
        requests.len(),
        1,
        "a 503 means Notion received the create — retrying makes a SECOND page"
    );
}

#[fcp_async_core::runtime::test]
async fn append_blocks_is_not_retried_after_a_5xx() {
    let mock_server = MockServer::start().await;
    Mock::given(method("PATCH"))
        .and(path("/v1/blocks/block-1/children"))
        .respond_with(ResponseTemplate::new(502))
        .mount(&mock_server)
        .await;

    let result = retrying_client(&mock_server)
        .append_blocks("block-1", json!([{ "type": "paragraph" }]))
        .await;
    assert!(result.is_err());

    let requests = mock_server
        .received_requests()
        .await
        .expect("recorded requests");
    assert_eq!(
        requests.len(),
        1,
        "this PATCH APPENDS rather than setting state, so it is not idempotent \
         despite the verb — a retry adds the blocks twice"
    );
}

#[fcp_async_core::runtime::test]
async fn search_is_still_retried_after_a_5xx() {
    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/search"))
        .respond_with(ResponseTemplate::new(503))
        .up_to_n_times(1)
        .mount(&mock_server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/search"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "object": "list",
            "results": [],
            "has_more": false,
            "next_cursor": null
        })))
        .mount(&mock_server)
        .await;

    retrying_client(&mock_server)
        .search(Some("q"), None)
        .await
        .expect("search only reads, so the retry must be preserved");

    let requests = mock_server
        .received_requests()
        .await
        .expect("recorded requests");
    assert_eq!(
        requests.len(),
        2,
        "Notion models search as a POST but it only reads — refusing this \
         retry would cost availability for no safety gain"
    );
}
