//! Connector-local no-mock Floo integration proof.
//!
//! These tests exercise the real Floo MCP client against a local HTTP server.
//! No live Floo service is called.

use std::time::Duration;

use fcp_floo::client::FlooClient;
use fcp_floo::connector::FlooConnector;
use fcp_floo::types::FlooAuth;
use fcp_prelude::FcpConnector;
use fcp_sdk::migration::HttpRetryConfig;
use fcp_sdk::{ConnectorRuntime, ConnectorRuntimeConfig};
use serde_json::json;
use wiremock::matchers::{body_json, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn sample_key() -> String {
    ["floo", "test", "key"].join("-")
}

fn no_retry_config() -> HttpRetryConfig {
    HttpRetryConfig {
        max_retries: 0,
        initial_delay_ms: 1,
        max_delay_ms: 1,
        jitter_enabled: false,
    }
}

fn test_runtime() -> ConnectorRuntime {
    ConnectorRuntime::new(
        ConnectorRuntimeConfig::default().with_request_timeout(Duration::from_millis(500)),
    )
}

fn client(server: &MockServer) -> FlooClient {
    FlooClient::new(
        &server.uri(),
        FlooAuth { api_key: sample_key() },
        no_retry_config(),
    )
    .expect("wiremock URI should build a Floo client")
}

#[fcp_async_core::test]
async fn call_tool_posts_jsonrpc_to_mcp_with_bearer_key() {
    let server = MockServer::start().await;
    let runtime = test_runtime();

    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(header("Authorization", format!("Bearer {}", sample_key())))
        .and(body_json(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "list_apps", "arguments": { "org": "acme" } }
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": { "content": [{ "type": "text", "text": "[]" }] }
        })))
        .expect(1)
        .mount(&server)
        .await;

    let result = client(&server)
        .call_tool(&runtime, "list_apps", &json!({ "org": "acme" }), true)
        .await
        .expect("tools/call should succeed");
    assert!(result.get("content").is_some());
}

#[fcp_async_core::test]
async fn list_tools_accepts_sse_response() {
    let server = MockServer::start().await;
    let runtime = test_runtime();

    Mock::given(method("POST"))
        .and(path("/mcp"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(
                    "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"tools\":[{\"name\":\"list_apps\"}]}}\n\n",
                ),
        )
        .expect(1)
        .mount(&server)
        .await;

    let result = client(&server)
        .list_tools(&runtime)
        .await
        .expect("tools/list should succeed over SSE");
    assert_eq!(result["tools"][0]["name"], "list_apps");
}

#[fcp_async_core::test]
async fn unauthorized_is_typed() {
    let server = MockServer::start().await;
    let runtime = test_runtime();

    Mock::given(method("POST"))
        .and(path("/mcp"))
        .respond_with(ResponseTemplate::new(401))
        .mount(&server)
        .await;

    let err = client(&server)
        .list_tools(&runtime)
        .await
        .expect_err("401 should be an error");
    assert!(!err.is_retryable());
}

#[test]
fn introspection_matches_manifest_operations() {
    let connector = FlooConnector::new();
    let ops = connector.introspect().operations;
    assert_eq!(ops.len(), 10);
    assert_eq!(ops[0].id.as_str(), "floo.orgs.list");
    assert_eq!(ops[9].id.as_str(), "floo.health");
}
