//! Floo MCP client.
//!
//! Floo's public agent surface is its hosted MCP server at
//! `https://api.getfloo.com/mcp` (Streamable HTTP). Each connector operation
//! maps to one documented MCP tool; the invoke input object is passed through
//! as the tool's `arguments`, so argument names follow the tool schemas
//! Floo publishes (see https://getfloo.com/docs/guides/mcp).

use std::time::Duration;

use fcp_prelude::log_redaction::redact_url;
use fcp_sdk::ConnectorRuntime;
use fcp_sdk::migration::{
    AttemptOutcome, HttpRetryConfig, RetryLoop, transport_error_reached_service,
};
use reqwest::{Client, RequestBuilder};
use serde_json::json;
use tracing::debug;

use crate::error::{FlooError, FlooResult};
use crate::types::FlooAuth;

/// Floo MCP client with retry support.
pub struct FlooClient {
    client: Client,
    base_url: String,
    auth: FlooAuth,
    retry_config: HttpRetryConfig,
}

impl std::fmt::Debug for FlooClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FlooClient")
            .field("client", &self.client)
            .field("base_url", &self.base_url)
            .field("auth", &self.auth)
            .field("retry_config", &self.retry_config)
            .finish()
    }
}

impl FlooClient {
    /// Create a Floo MCP client for the given base URL.
    ///
    /// # Errors
    ///
    /// Returns [`FlooError::Http`] if the HTTP client cannot be built.
    pub fn new(
        base_url: &str,
        auth: FlooAuth,
        retry_config: HttpRetryConfig,
    ) -> FlooResult<Self> {
        let client = Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(FlooError::Http)?;

        Ok(Self {
            client,
            base_url: base_url.trim_end_matches('/').to_string(),
            auth,
            retry_config,
        })
    }

    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    #[must_use]
    pub fn is_secretless(&self) -> bool {
        self.auth.is_secretless()
    }

    /// Call one Floo MCP tool by name with the given arguments object.
    ///
    /// `replay_safe` states whether repeating this call can duplicate a side
    /// effect: reads pass `true`; creates pass `false` because a replayed
    /// `create_app` or `create_deploy` would start a second one.
    ///
    /// # Errors
    ///
    /// Returns [`FlooError`] on transport failure, a non-2xx response, or a
    /// JSON-RPC / tool error reported by the MCP server.
    pub async fn call_tool(
        &self,
        runtime: &ConnectorRuntime,
        tool: &str,
        arguments: &serde_json::Value,
        replay_safe: bool,
    ) -> FlooResult<serde_json::Value> {
        let body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": tool, "arguments": arguments },
        });
        self.post_mcp(runtime, &body, replay_safe).await
    }

    /// List the tools the MCP server exposes; used as the live health probe.
    ///
    /// # Errors
    ///
    /// Returns [`FlooError`] on transport failure or a non-2xx response.
    pub async fn list_tools(
        &self,
        runtime: &ConnectorRuntime,
    ) -> FlooResult<serde_json::Value> {
        let body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/list",
            "params": {},
        });
        self.post_mcp(runtime, &body, true).await
    }

    async fn post_mcp(
        &self,
        runtime: &ConnectorRuntime,
        body: &serde_json::Value,
        replay_safe: bool,
    ) -> FlooResult<serde_json::Value> {
        let url = format!("{}/mcp", self.base_url);
        let ctx = runtime.request_context();
        let policy = self.retry_config.to_retry_policy();
        let body = body.clone();

        RetryLoop::execute(&ctx, &policy, |attempt| {
            let url = url.clone();
            let client = self.client.clone();
            let auth = self.auth.clone();
            let body = body.clone();
            async move {
                debug!(attempt, url = %redact_url(&url), "POST mcp");
                let req = authenticate_request(client.post(&url), &auth)
                    .header("Accept", "application/json, text/event-stream")
                    .json(&body);
                handle_mcp_response(req, attempt, replay_safe).await
            }
        })
        .await
    }
}

fn authenticate_request(req: RequestBuilder, auth: &FlooAuth) -> RequestBuilder {
    if auth.is_secretless() {
        req
    } else {
        req.bearer_auth(auth.api_key.trim())
    }
}

/// Extract the JSON-RPC payload from a Streamable HTTP MCP response, which
/// is either a plain JSON body or an SSE stream of `data:` lines.
fn parse_mcp_body(text: &str) -> FlooResult<serde_json::Value> {
    let trimmed = text.trim();
    if trimmed.starts_with('{') {
        return Ok(serde_json::from_str(trimmed)?);
    }
    for line in trimmed.lines() {
        if let Some(data) = line.strip_prefix("data:") {
            let data = data.trim();
            if data.starts_with('{') {
                return Ok(serde_json::from_str(data)?);
            }
        }
    }
    Err(FlooError::Api {
        status: 200,
        message: "MCP response carried no JSON-RPC payload".into(),
    })
}

/// Unwrap a JSON-RPC envelope: surface `error` and tool-level `isError`
/// results as connector errors, otherwise return `result`.
fn unwrap_mcp_result(envelope: serde_json::Value) -> FlooResult<serde_json::Value> {
    if let Some(error) = envelope.get("error") {
        let message = error
            .get("message")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("MCP error")
            .to_string();
        return Err(FlooError::Api { status: 200, message });
    }
    let result = envelope
        .get("result")
        .cloned()
        .unwrap_or(serde_json::Value::Null);
    if result
        .get("isError")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
    {
        return Err(FlooError::Api {
            status: 200,
            message: format!("Floo tool reported an error: {result}"),
        });
    }
    Ok(result)
}

async fn handle_mcp_response(
    req: RequestBuilder,
    attempt: u32,
    replay_safe: bool,
) -> AttemptOutcome<serde_json::Value, FlooError> {
    let resp = match req.send().await {
        Ok(r) => r,
        Err(e) => {
            // Only a connect-phase failure proves the request never left us.
            let replayable = replay_safe || !transport_error_reached_service(&e);
            return AttemptOutcome::retryable_if_replayable(FlooError::Http(e), None, replayable);
        }
    };

    let status = resp.status().as_u16();

    if status == 429 {
        let retry_after = resp
            .headers()
            .get("retry-after")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok())
            .map(Duration::from_secs);
        return AttemptOutcome::Retryable {
            error: FlooError::RateLimited {
                retry_after_ms: u64::try_from(
                    retry_after.unwrap_or(Duration::from_secs(30)).as_millis(),
                )
                .unwrap_or(u64::MAX),
            },
            retry_after,
        };
    }

    if status == 401 || status == 403 {
        return AttemptOutcome::Terminal(FlooError::Unauthorized(format!(
            "Authentication failed (HTTP {status})"
        )));
    }

    if status == 404 {
        return AttemptOutcome::Terminal(FlooError::NotFound(format!(
            "Resource not found (HTTP {status})"
        )));
    }

    if !resp.status().is_success() {
        let text = resp.text().await.unwrap_or_default();
        let err = FlooError::Api { status, message: text };
        if status >= 500 {
            // A 5xx means Floo received the request and may already have
            // started the deploy.
            return AttemptOutcome::retryable_if_replayable(err, None, replay_safe);
        }
        return AttemptOutcome::Terminal(err);
    }

    let text = match resp.text().await {
        Ok(t) => t,
        Err(e) => return AttemptOutcome::Terminal(FlooError::Http(e)),
    };

    match parse_mcp_body(&text).and_then(unwrap_mcp_result) {
        Ok(v) => AttemptOutcome::Success(v),
        Err(e) => {
            debug!(attempt, "Failed to parse MCP response: {e}");
            AttemptOutcome::Terminal(e)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_plain_json_body() {
        let v = parse_mcp_body(r#"{"jsonrpc":"2.0","id":1,"result":{"ok":true}}"#).unwrap();
        assert_eq!(v["result"]["ok"], true);
    }

    #[test]
    fn parses_sse_body() {
        let body = "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"ok\":true}}\n\n";
        let v = parse_mcp_body(body).unwrap();
        assert_eq!(v["result"]["ok"], true);
    }

    #[test]
    fn unwrap_surfaces_rpc_error() {
        let envelope = json!({"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"nope"}});
        assert!(unwrap_mcp_result(envelope).is_err());
    }

    #[test]
    fn unwrap_surfaces_tool_error() {
        let envelope = json!({"jsonrpc":"2.0","id":1,"result":{"isError":true,"content":[]}});
        assert!(unwrap_mcp_result(envelope).is_err());
    }

    #[test]
    fn base_url_trailing_slash_trimmed() {
        let client = FlooClient::new(
            "https://api.getfloo.com/",
            FlooAuth { api_key: String::new() },
            HttpRetryConfig::default(),
        )
        .unwrap();
        assert!(!client.base_url().ends_with('/'));
        assert!(client.is_secretless());
    }
}
