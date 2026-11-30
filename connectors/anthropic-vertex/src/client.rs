use std::fmt;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use fcp_async_core::ExecutionContext;
use fcp_google_discovery::auth::GoogleMaterializedAuth;
use fcp_sdk::ConnectorRuntime;
use fcp_sdk::migration::{AttemptOutcome, HttpRetryConfig, RetryLoop};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::{Client, RequestBuilder};
use serde_json::{Value, json};
use tracing::debug;

use crate::error::{VertexError, VertexResult, extract_retry_after, vertex_error_from_status};
use crate::types::{
    PreparedVertexRequest, VertexStreamResponse, default_base_url_for_location, model_catalog,
    parse_sse_events, prepare_vertex_request, validate_path_component, vertex_messages_path,
};

// Both Vertex prediction operations have this manifest network cap.
const MAX_PROVIDER_RESPONSE_BYTES: usize = 25_000_000;

#[derive(Debug, Clone)]
pub struct VertexClientConfig {
    pub project_id: String,
    pub location: String,
    pub auth: GoogleMaterializedAuth,
    pub retry_config: HttpRetryConfig,
    pub request_timeout_ms: u64,
    pub base_url: Option<String>,
}

pub struct AnthropicVertexClient {
    http: Client,
    project_id: String,
    location: String,
    auth: GoogleMaterializedAuth,
    retry_config: HttpRetryConfig,
    base_url: String,
    uses_default_endpoint: bool,
}

impl fmt::Debug for AnthropicVertexClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AnthropicVertexClient")
            .field("project_id", &self.project_id)
            .field("location", &self.location)
            .field("auth", &self.auth)
            .field("base_url", &self.base_url)
            .field("uses_default_endpoint", &self.uses_default_endpoint)
            .finish_non_exhaustive()
    }
}

impl AnthropicVertexClient {
    pub fn new(config: VertexClientConfig) -> VertexResult<Self> {
        if config.request_timeout_ms == 0 {
            return Err(VertexError::Config(
                "request_timeout_ms must be greater than 0".into(),
            ));
        }
        let http = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .timeout(Duration::from_millis(config.request_timeout_ms))
            .build()
            .map_err(VertexError::Http)?;
        let default_base = default_base_url_for_location(&config.location);
        let base_url = config
            .base_url
            .clone()
            .unwrap_or_else(|| default_base.clone())
            .trim_end_matches('/')
            .to_string();
        Ok(Self {
            http,
            project_id: config.project_id,
            location: config.location,
            auth: config.auth,
            retry_config: config.retry_config,
            base_url,
            uses_default_endpoint: config.base_url.is_none(),
        })
    }

    pub fn project_id(&self) -> &str {
        &self.project_id
    }

    pub fn location(&self) -> &str {
        &self.location
    }

    pub const fn uses_default_endpoint(&self) -> bool {
        self.uses_default_endpoint
    }

    pub fn readiness(&self) -> Value {
        json!({
            "project_id": self.project_id,
            "location": self.location,
            "base_url": self.base_url,
            "uses_default_endpoint": self.uses_default_endpoint,
            "model_catalog_size": model_catalog().len(),
        })
    }

    pub async fn message(&self, runtime: &ConnectorRuntime, input: &Value) -> VertexResult<Value> {
        self.message_with_context(&runtime.request_context(), input).await
    }

    pub(crate) async fn message_with_context(
        &self,
        ctx: &ExecutionContext,
        input: &Value,
    ) -> VertexResult<Value> {
        let prepared = prepare_vertex_request(input, false)?;
        self.post_prediction(ctx, prepared, false, |bytes| {
            serde_json::from_slice(bytes).map_err(|_| VertexError::ResponseBody(
                "invalid prediction JSON; provider outcome may be unknown",
            ))
        })
        .await
    }

    pub async fn message_stream(
        &self,
        runtime: &ConnectorRuntime,
        input: &Value,
    ) -> VertexResult<VertexStreamResponse> {
        self.message_stream_with_context(&runtime.request_context(), input)
            .await
    }

    pub(crate) async fn message_stream_with_context(
        &self,
        ctx: &ExecutionContext,
        input: &Value,
    ) -> VertexResult<VertexStreamResponse> {
        let prepared = prepare_vertex_request(input, true)?;
        self.post_prediction(ctx, prepared, true, |bytes| {
            Ok(parse_sse_events(&String::from_utf8_lossy(bytes)))
        })
        .await
    }

    fn endpoint_url(&self, model: &str, stream: bool) -> VertexResult<String> {
        let project_id = validate_path_component(&self.project_id, "project_id")?;
        let location = validate_path_component(&self.location, "location")?;
        let model = validate_path_component(model, "model")?;
        let path = vertex_messages_path(&project_id, &location, &model, stream);
        Ok(format!("{}{}", self.base_url, path))
    }

    async fn post_prediction<T>(
        &self,
        ctx: &ExecutionContext,
        prepared: PreparedVertexRequest,
        stream: bool,
        decode: fn(&[u8]) -> VertexResult<T>,
    ) -> VertexResult<T> {
        let url = self.endpoint_url(&prepared.model, stream)?;
        let accept = if stream { "text/event-stream" } else { "application/json" };
        let policy = self.retry_config.to_retry_policy();

        RetryLoop::execute(ctx, &policy, |attempt| {
            let builder = self.http.post(&url).header("accept", accept).json(&prepared.body);
            let request = apply_google_auth(builder, &self.auth);
            async move {
                debug!(attempt, stream, "Claude on Vertex prediction");
                let request = match request {
                    Ok(request) => request,
                    Err(error) => return AttemptOutcome::Terminal(error),
                };
                let response = match request.send().await {
                    Ok(response) => response,
                    Err(error) if error.is_builder() => {
                        return AttemptOutcome::Terminal(VertexError::Http(error));
                    }
                    Err(_) => {
                        return AttemptOutcome::Terminal(VertexError::OutcomeUnknown { status: None });
                    }
                };
                let status = response.status();
                let retry_after = extract_retry_after(&response);
                if status.is_server_error() || status == reqwest::StatusCode::REQUEST_TIMEOUT {
                    return AttemptOutcome::Terminal(VertexError::OutcomeUnknown {
                        status: Some(status.as_u16()),
                    });
                }
                let bytes = match read_prediction_body(response).await {
                    Ok(bytes) => bytes,
                    Err(error) => return AttemptOutcome::Terminal(error),
                };
                if status.is_success() {
                    return match decode(&bytes) {
                        Ok(value) => AttemptOutcome::Success(value),
                        Err(error) => AttemptOutcome::Terminal(error),
                    };
                }
                let error = vertex_error_from_status(status, &bytes, retry_after);
                // Both endpoints can incur cost. Only a wire-level rate-limit
                // refusal establishes that this POST can be resubmitted.
                if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
                    AttemptOutcome::Retryable {
                        retry_after: error.retry_after(),
                        error,
                    }
                } else {
                    AttemptOutcome::Terminal(error)
                }
            }
        })
        .await
    }
}

fn apply_google_auth(
    request: RequestBuilder,
    auth: &GoogleMaterializedAuth,
) -> VertexResult<RequestBuilder> {
    let mut auth_headers = Vec::new();
    auth.apply_headers(&mut auth_headers);
    let mut header_map = HeaderMap::new();
    for (name, value) in auth_headers {
        let header_name = HeaderName::from_bytes(name.as_bytes()).map_err(|error| {
            VertexError::Config(format!("invalid auth header name `{name}`: {error}"))
        })?;
        let header_value = HeaderValue::from_str(&value).map_err(|error| {
            VertexError::Config(format!("invalid auth header value for `{name}`: {error}"))
        })?;
        header_map.insert(header_name, header_value);
    }
    Ok(request.headers(header_map))
}

async fn read_prediction_body(mut response: reqwest::Response) -> VertexResult<Bytes> {
    let too_large = || VertexError::ResponseBody("prediction response exceeds the manifest byte limit");
    if response
        .content_length()
        .is_some_and(|bytes| bytes > MAX_PROVIDER_RESPONSE_BYTES as u64)
    {
        return Err(too_large());
    }

    let mut body = BytesMut::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| {
        VertexError::ResponseBody("prediction response incomplete; provider outcome may be unknown")
    })? {
        if chunk.len() > MAX_PROVIDER_RESPONSE_BYTES - body.len() {
            return Err(too_large());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body.freeze())
}

#[cfg(test)]
mod tests {
    use fcp_google_discovery::auth::{GoogleAuthSourceKind, GoogleMaterializedAuth};
    use fcp_prelude::CredentialId;

    use super::{AnthropicVertexClient, HttpRetryConfig, VertexClientConfig};

    #[test]
    fn client_readiness_reports_default_endpoint() {
        let client = AnthropicVertexClient::new(VertexClientConfig {
            project_id: "fcp-test".to_string(),
            location: "global".to_string(),
            auth: GoogleMaterializedAuth::BearerToken {
                access_token: "test".to_string(),
                source: GoogleAuthSourceKind::AccessToken,
                granted_scopes: Vec::new(),
                quota_project_id: None,
            },
            retry_config: HttpRetryConfig::default(),
            request_timeout_ms: 1_000,
            base_url: None,
        })
        .expect("client");
        assert!(client.uses_default_endpoint());
        assert_eq!(
            client.readiness()["base_url"].as_str(),
            Some("https://aiplatform.googleapis.com")
        );
    }

    #[test]
    fn client_accepts_credential_reference_auth() {
        let credential_id = CredentialId::new();
        let client = AnthropicVertexClient::new(VertexClientConfig {
            project_id: "fcp-test".to_string(),
            location: "us-east5".to_string(),
            auth: GoogleMaterializedAuth::CredentialReference {
                credential_id,
                quota_project_id: Some("billing-project".to_string()),
            },
            retry_config: HttpRetryConfig::default(),
            request_timeout_ms: 1_000,
            base_url: Some("http://127.0.0.1:1".to_string()),
        })
        .expect("client");
        assert!(!client.uses_default_endpoint());
        assert_eq!(client.location(), "us-east5");
    }
}
