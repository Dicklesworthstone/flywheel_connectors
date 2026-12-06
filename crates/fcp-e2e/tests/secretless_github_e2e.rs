//! GitHub secretless connector E2E evidence for `flywheel_connectors-e99o6.1.5`.
//!
//! This test keeps the connector side and host side explicit:
//! - a real GitHub native invocation carries only a `CredentialId` to its host;
//! - the callback verifies the original signed, resource-scoped authority and
//!   uses the production host policy and injector before contacting GitHub;
//! - trace, error, debug, disk, and replay evidence are checked for raw-secret
//!   absence.

#![cfg(feature = "github")]
#![allow(clippy::similar_names, clippy::too_many_lines)]

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use fcp_async_core::io::{AsyncReadExt as _, AsyncWriteExt as _};
use fcp_async_core::net::{TcpListener, TcpStream};
use fcp_core::{
    CapabilityConstraints, CapabilityId, CapabilityToken, CapabilityVerifier, CorrelationId,
    HOST_EGRESS_PERMIT_TAG, InvokeRequest, OperationId, ZoneId,
};
use fcp_crypto::cose::{CapabilityTokenBuilder, CoseToken, fcp2_claims};
use fcp_crypto::ed25519::Ed25519SigningKey;
use fcp_crypto::test_utils::InMemorySecretRegistry;
use fcp_crypto::{CredentialIdHash, SecretFetchError, SecretFetchHook, ZeroizingSecret};
use fcp_github::connector::GitHubConnector;
use fcp_host::{
    GitHubHttpResourceBinding, RuntimeEgressDecisionContext, RuntimeNetworkEnforcement,
    authorize_runtime_http_egress,
};
use fcp_manifest::{
    Base64Bytes, HostEgressDecisionMetadata, HostEgressHttpHeader, HostEgressHttpRequest,
    HostEgressHttpResponse, NetworkConstraints,
};
use fcp_prelude::CredentialId;
use fcp_sandbox::{EgressDecision, EgressHttpRequest, HttpHeader, SecretFetchCredentialInjector};
use fcp_testkit::{MockApiServer, RedactedReplayBundle, RedactedReplaySecret};
use serde_json::{Value, json};
use tracing::Subscriber;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{EnvFilter, fmt};

const PRIMARY_GITHUB_BEARER: &str = "ghp_b5_primary_secretless_fixture";
const ROTATED_GITHUB_BEARER: &str = "ghp_b5_rotated_secretless_fixture";
const OTHER_CONNECTOR_BEARER: &str = "xoxb_b5_cross_connector_fixture";
const GITHUB_REPO_PATH: &str = "/repos/octocat/hello-world";
const GITHUB_RESOURCE: &str = "github://octocat/hello-world";
const INVOCATION_PERMIT: &str = "secretless-e2e-active-invocation-permit";

#[derive(Clone, Default)]
struct CapturedEvents(Arc<Mutex<String>>);

impl CapturedEvents {
    fn snapshot(&self) -> String {
        self.0.lock().expect("captured events lock").clone()
    }
}

impl std::io::Write for CapturedEvents {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .expect("captured events lock")
            .push_str(&String::from_utf8_lossy(buf));
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for CapturedEvents {
    type Writer = Self;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

fn install_capture() -> (CapturedEvents, tracing::subscriber::DefaultGuard) {
    let captured = CapturedEvents::default();
    let layer = fmt::layer()
        .with_writer(captured.clone())
        .with_target(true)
        .with_ansi(false);
    let subscriber = tracing_subscriber::registry()
        .with(EnvFilter::new("trace"))
        .with(layer);
    let guard = (Box::new(subscriber) as Box<dyn Subscriber + Send + Sync>).set_default();
    (captured, guard)
}

fn github_repo_response() -> Value {
    json!({
        "id": 1296269,
        "name": "hello-world",
        "full_name": "octocat/hello-world",
        "owner": {
            "login": "octocat",
            "id": 1,
            "type": "User"
        },
        "private": false,
        "fork": false,
        "html_url": "https://github.com/octocat/hello-world",
        "default_branch": "main",
        "created_at": "2011-01-26T19:01:12Z",
        "updated_at": "2024-01-01T00:00:00Z",
        "language": "Rust",
        "stargazers_count": 80,
        "forks_count": 9,
        "open_issues_count": 0
    })
}

fn constraints_for(host: &str, port: u16) -> NetworkConstraints {
    NetworkConstraints {
        host_allow: vec![host.to_string()],
        port_allow: vec![port],
        ip_allow: vec![],
        cidr_deny: vec![],
        deny_localhost: false,
        deny_private_ranges: false,
        deny_tailnet_ranges: false,
        require_sni: false,
        spki_pins: vec![],
        deny_ip_literals: false,
        require_host_canonicalization: true,
        dns_max_ips: 16,
        max_redirects: 0,
        connect_timeout_ms: 10_000,
        total_timeout_ms: 60_000,
        max_response_bytes: 1_048_576,
    }
}

fn invocation(
    connector: &GitHubConnector,
    signing_key: &Ed25519SigningKey,
    credential_id: CredentialId,
    request_id: &str,
) -> InvokeRequest {
    let now = chrono::Utc::now();
    let constraints = CapabilityConstraints {
        resource_allow: vec![GITHUB_RESOURCE.into()],
        credential_allow: vec![credential_id],
        ..Default::default()
    };
    let mut cbor = Vec::new();
    ciborium::into_writer(&constraints, &mut cbor).expect("serialize scoped capability");
    let token = CapabilityTokenBuilder::new()
        .capability_id("github.read")
        .zone_id("z:work")
        .principal("user:secretless-test")
        .operations(&["github.get_repo"])
        .issuer("node:secretless-test")
        .validity(now, now + chrono::Duration::hours(1))
        .target_instance(connector.instance_id().as_str())
        .try_constraints_cbor(&cbor)
        .expect("valid constraints")
        .sign(signing_key)
        .expect("sign original invocation");
    serde_json::from_value(json!({
        "type": "invoke",
        "id": request_id,
        "connector_id": "fcp.github",
        "operation": "github.get_repo",
        "zone_id": "z:work",
        "input": {"owner": "octocat", "repo": "hello-world"},
        "capability_token": CapabilityToken::from_raw(token),
        "deadline_ms": 5000,
        "correlation_id": CorrelationId::new(),
        "context": {"request_tags": {(HOST_EGRESS_PERMIT_TAG): INVOCATION_PERMIT}}
    }))
    .expect("canonical native invocation")
}

async fn handshake(connector: &mut GitHubConnector, signing_key: &Ed25519SigningKey) {
    connector
        .handle_handshake(json!({
            "protocol_version": "2.0.0",
            "zone": "z:work",
            "host_public_key": signing_key.verifying_key().to_bytes(),
            "nonce": vec![0_u8; 32],
            "capabilities_requested": ["github.read"]
        }))
        .await
        .expect("native connector handshake");
}

async fn read_callback(stream: &mut TcpStream) -> HostEgressHttpRequest {
    let mut bytes = Vec::new();
    loop {
        let mut chunk = [0_u8; 4096];
        let read = stream.read(&mut chunk).await.expect("read host callback");
        assert_ne!(read, 0, "callback ended before a complete request");
        bytes.extend_from_slice(&chunk[..read]);
        assert!(bytes.len() <= 64 * 1024, "bounded callback request");
        let Some(end) = bytes.windows(4).position(|part| part == b"\r\n\r\n") else {
            continue;
        };
        let headers = std::str::from_utf8(&bytes[..end]).expect("callback headers");
        assert!(headers.starts_with("POST /rpc/egress/http HTTP/1.1\r\n"));
        let length = headers
            .lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
            .map(|(_, value)| value.trim().parse::<usize>().expect("content length"))
            .expect("callback includes content length");
        assert!(length <= 60 * 1024, "bounded callback body");
        if bytes.len() >= end + 4 + length {
            return serde_json::from_slice(&bytes[end + 4..end + 4 + length])
                .expect("actual native host-egress request");
        }
    }
}

async fn write_callback(stream: &mut TcpStream, status: u16, response: &Value) {
    let body = serde_json::to_vec(response).expect("serialize callback response");
    let headers = format!(
        "HTTP/1.1 {status} Result\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream
        .write_all(headers.as_bytes())
        .await
        .expect("callback headers");
    stream.write_all(&body).await.expect("callback body");
    stream.flush().await.expect("flush callback");
}

/// The test host retains the original admitted invocation while the native
/// connector runs. It uses the same request/resource binding, signed capability
/// verifier, destination policy and credential injector as the production host.
async fn serve_callback(
    listener: &TcpListener,
    original: &InvokeRequest,
    verifier: &CapabilityVerifier,
    provider: &MockApiServer,
    injector: &SecretFetchCredentialInjector,
) -> (HostEgressHttpRequest, Result<EgressDecision, String>) {
    let started = Instant::now();
    let (mut stream, _) = listener.accept().await.expect("native callback connects");
    let request = read_callback(&mut stream).await;
    assert_eq!(request.context.connector_id, original.connector_id.as_str());
    assert_eq!(request.context.operation_id, original.operation.as_str());
    assert_eq!(request.context.zone_id, original.zone_id.as_str());
    assert_eq!(request.context.request_id, original.id.0);
    assert_eq!(
        request.context.correlation_id,
        original.correlation_id.as_ref().map(ToString::to_string)
    );
    assert_eq!(
        request.context.invocation_permit.as_deref(),
        Some(INVOCATION_PERMIT)
    );
    assert!(!request.headers.iter().any(|header| {
        header.name.eq_ignore_ascii_case("authorization")
            || header.name.eq_ignore_ascii_case("x-fcp-credential-id")
    }));
    let token_bytes = STANDARD
        .decode(&request.context.capability_token_cbor_b64)
        .expect("capability CBOR encoding");
    assert_eq!(
        token_bytes,
        original
            .capability_token
            .raw()
            .to_cbor()
            .expect("original CBOR")
    );
    let token =
        CapabilityToken::from_raw(CoseToken::from_cbor(&token_bytes).expect("parse capability"));
    let binding = GitHubHttpResourceBinding::from_invocation(original)
        .expect("bind original admitted input")
        .expect("provider operation has a binding");
    let resources = binding
        .resource_uris(&request, Some(&json!({"base_url": provider.base_url()})))
        .expect("actual HTTP request matches the admitted operation and target");
    assert_eq!(resources, [GITHUB_RESOURCE]);
    let capability = CapabilityId::from_static("github.read");
    let operation = OperationId::from_static("github.get_repo");
    assert!(
        verifier
            .verify_bound(
                token.clone(),
                &capability,
                &operation,
                std::slice::from_ref(&request.url)
            )
            .is_err(),
        "a logical GitHub grant must not silently become an arbitrary HTTP URL grant"
    );
    let verified = verifier
        .verify_bound(token, &capability, &operation, &resources)
        .expect("host independently verifies the original signed logical resource grant");
    let mut encoded_constraints = Vec::new();
    ciborium::into_writer(
        verified
            .claims()
            .get(fcp2_claims::CONSTRAINTS)
            .expect("verified constraints"),
        &mut encoded_constraints,
    )
    .expect("encode verified constraints");
    let grants: CapabilityConstraints = ciborium::from_reader(encoded_constraints.as_slice())
        .expect("decode verified credential grants");
    let credential_allow: Vec<String> = grants
        .credential_allow
        .iter()
        .map(ToString::to_string)
        .collect();
    let context = RuntimeEgressDecisionContext {
        connector_id: &request.context.connector_id,
        operation: &request.context.operation_id,
        zone_id: &request.context.zone_id,
        request_id: &request.context.request_id,
        correlation_id: request.context.correlation_id.as_deref(),
        execution_mode: RuntimeNetworkEnforcement::HostEgressProxy,
        constraint_source: "secretless-github-native-invocation-e2e",
        credential_allow: &credential_allow,
    };
    let mut outbound = EgressHttpRequest {
        url: request.url.clone(),
        method: request.method.clone(),
        headers: request
            .headers
            .iter()
            .map(|header| HttpHeader {
                name: header.name.clone(),
                value: header.value.clone(),
            })
            .collect(),
        body: request.body.as_ref().map(|body| body.as_bytes().to_vec()),
        credential_id: request.credential_id.clone(),
    };
    let constraints = constraints_for("127.0.0.1", provider.address().port());
    let decision =
        match authorize_runtime_http_egress(&context, &constraints, &mut outbound, injector) {
            Ok(decision) => decision,
            Err(error) => {
                write_callback(
                    &mut stream,
                    403,
                    &json!({"error": "credential grant denied"}),
                )
                .await;
                return (request, Err(error.to_string()));
            }
        };
    assert!(decision.allowed && decision.credential_injected);
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .expect("host HTTP client");
    let method = reqwest::Method::from_bytes(outbound.method.as_bytes()).expect("provider method");
    let mut forwarded = client.request(method, &outbound.url);
    for header in &outbound.headers {
        forwarded = forwarded.header(&header.name, &header.value);
    }
    if let Some(body) = outbound.body {
        forwarded = forwarded.body(body);
    }
    let response = forwarded.send().await.expect("authorized provider request");
    let status = response.status().as_u16();
    let headers = response
        .headers()
        .iter()
        .map(|(name, value)| HostEgressHttpHeader {
            name: name.to_string(),
            value: value.to_str().expect("provider header").to_owned(),
        })
        .collect();
    let body = response.bytes().await.expect("provider response");
    assert!(body.len() <= 1_048_576, "bounded fixture provider response");
    let response = HostEgressHttpResponse {
        status,
        headers,
        body: Base64Bytes::from_vec(body.to_vec()),
        egress: HostEgressDecisionMetadata {
            connector_id: request.context.connector_id.clone(),
            operation_id: request.context.operation_id.clone(),
            zone_id: request.context.zone_id.clone(),
            request_id: request.context.request_id.clone(),
            correlation_id: request.context.correlation_id.clone(),
            execution_mode: context.execution_mode.as_str().to_owned(),
            constraint_source: context.constraint_source.to_owned(),
            decision: "allow".to_owned(),
            resolved_host: decision.canonical_host.clone(),
            resolved_port: decision.port,
            credential_injected: decision.credential_injected,
            elapsed_ms: started.elapsed().as_millis(),
        },
    };
    write_callback(
        &mut stream,
        200,
        &serde_json::to_value(response).expect("host response"),
    )
    .await;
    (request, Ok(decision))
}

fn unique_replay_root() -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!("fcp-secretless-b5-github-{nanos}"))
}

fn find_file_containing(dir: &Path, needle: &[u8]) -> Option<PathBuf> {
    let entries = std::fs::read_dir(dir).ok()?;
    for entry in entries.flatten() {
        let path = entry.path();
        let metadata = entry.metadata().ok()?;
        if metadata.is_dir() {
            if let Some(hit) = find_file_containing(&path, needle) {
                return Some(hit);
            }
        } else if std::fs::read(&path).ok().is_some_and(|contents| {
            contents
                .windows(needle.len())
                .any(|window| window == needle)
        }) {
            return Some(path);
        }
    }
    None
}

fn request_header(request: &wiremock::Request, name: &str) -> Option<String> {
    request
        .headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string)
}

fn assert_secret_absent(haystack: &str, secret: &str, evidence_name: &str) {
    assert!(
        !haystack.contains(secret),
        "{evidence_name} leaked raw secret {secret:?}: {haystack}"
    );
}

#[fcp_async_core::runtime::test]
async fn github_secretless_gauntlet_records_redacted_replay() {
    let (captured, _guard) = install_capture();
    let replay_root = unique_replay_root();
    let credential_id = CredentialId::new();
    let credential_id_string = credential_id.to_string();
    let other_credential_id = CredentialId::new().to_string();
    let credential_hash = CredentialIdHash::from_credential_id(&credential_id_string).to_string();
    let other_credential_hash =
        CredentialIdHash::from_credential_id(&other_credential_id).to_string();
    let primary_secret = ZeroizingSecret::new(PRIMARY_GITHUB_BEARER.as_bytes().to_vec());
    let rotated_secret = ZeroizingSecret::new(ROTATED_GITHUB_BEARER.as_bytes().to_vec());
    let other_secret = ZeroizingSecret::new(OTHER_CONNECTOR_BEARER.as_bytes().to_vec());
    let redactions = [
        RedactedReplaySecret::new(&credential_hash, &primary_secret),
        RedactedReplaySecret::new(&credential_hash, &rotated_secret),
        RedactedReplaySecret::new(&other_credential_hash, &other_secret),
    ];
    let mut replay = RedactedReplayBundle::new_with_credentials(&replay_root, &redactions);

    let registry = Arc::new(InMemorySecretRegistry::new());
    registry.insert(
        credential_id_string.clone(),
        PRIMARY_GITHUB_BEARER.as_bytes().to_vec(),
    );
    registry.insert(
        other_credential_id.clone(),
        OTHER_CONNECTOR_BEARER.as_bytes().to_vec(),
    );
    let injector = SecretFetchCredentialInjector::new(registry.clone())
        .with_allowed_hosts(credential_id_string.clone(), ["127.0.0.1"])
        .with_allowed_hosts(other_credential_id.clone(), ["127.0.0.1"]);
    let host_mock = MockApiServer::start().await;
    host_mock
        .expect_with_header(
            GITHUB_REPO_PATH,
            "Authorization",
            &format!("Bearer {PRIMARY_GITHUB_BEARER}"),
            github_repo_response(),
        )
        .await;
    host_mock
        .expect_with_header(
            GITHUB_REPO_PATH,
            "Authorization",
            &format!("Bearer {ROTATED_GITHUB_BEARER}"),
            github_repo_response(),
        )
        .await;

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("host callback listener");
    let callback_url = format!(
        "http://{}",
        listener.local_addr().expect("callback address")
    );
    let signing_key = Ed25519SigningKey::generate();
    let mut connector = GitHubConnector::new();
    let configure_result = connector
        .handle_configure(json!({
            "credential_id": credential_id_string,
            "base_url": host_mock.base_url(),
            "host_egress_proxy_url": callback_url
        }))
        .await
        .expect("configure secretless native connector with host callback");
    handshake(&mut connector, &signing_key).await;
    let verifier = CapabilityVerifier::new(
        signing_key.verifying_key().to_bytes(),
        ZoneId::work(),
        connector.instance_id().clone(),
    );
    let first_invoke = invocation(&connector, &signing_key, credential_id, "secretless-first");
    let (result, (first_request, first_decision)) = fcp_async_core::time::timeout(
        Duration::from_secs(10),
        futures_util::future::join(
            connector.handle_invoke(serde_json::to_value(&first_invoke).expect("first invoke")),
            serve_callback(&listener, &first_invoke, &verifier, &host_mock, &injector),
        ),
    )
    .await
    .expect("native invocation and callback finish");
    let first_decision = first_decision.expect("primary GitHub egress authorized");
    let repo = result.expect("native GitHub repository operation succeeds");
    assert_eq!(repo["repository"]["full_name"], "octocat/hello-world");
    assert_eq!(
        first_request.credential_id.as_deref(),
        Some(credential_id_string.as_str())
    );
    let connector_visible =
        serde_json::to_string(&first_request).expect("connector request evidence");
    for secret in [
        PRIMARY_GITHUB_BEARER,
        ROTATED_GITHUB_BEARER,
        OTHER_CONNECTOR_BEARER,
    ] {
        assert_secret_absent(
            &connector_visible,
            secret,
            "native connector callback request",
        );
    }
    replay.record_state(
        "github_connector_blindness",
        json!({
            "configure_result": configure_result,
            "credential_id_hash": credential_hash,
            "connector_request_headers": first_request.headers,
            "logical_resource": GITHUB_RESOURCE,
            "signed_logical_scope_reverified_at_host": true,
            "raw_secret_control": PRIMARY_GITHUB_BEARER
        }),
    );

    registry
        .rotate(
            &credential_id_string,
            ZeroizingSecret::new(ROTATED_GITHUB_BEARER.as_bytes().to_vec()),
        )
        .expect("credential rotates");
    let rotated_invoke = invocation(
        &connector,
        &signing_key,
        credential_id,
        "secretless-rotated",
    );
    let (result, (rotated_request, rotated_decision)) = fcp_async_core::time::timeout(
        Duration::from_secs(10),
        futures_util::future::join(
            connector.handle_invoke(serde_json::to_value(&rotated_invoke).expect("rotated invoke")),
            serve_callback(&listener, &rotated_invoke, &verifier, &host_mock, &injector),
        ),
    )
    .await
    .expect("rotated invocation and callback finish");
    let rotated_decision = rotated_decision.expect("rotated GitHub egress authorized");
    assert_eq!(
        result.expect("rotated native invocation succeeds")["repository"]["full_name"],
        "octocat/hello-world"
    );
    let connector_visible =
        serde_json::to_string(&rotated_request).expect("rotated request evidence");
    assert_secret_absent(
        &connector_visible,
        ROTATED_GITHUB_BEARER,
        "rotated native callback request",
    );
    assert_eq!(registry.fetch_count_for(&credential_id_string), 2);
    let provider_requests = host_mock.received_requests().await;
    assert_eq!(
        provider_requests.len(),
        2,
        "each native invoke contacts the provider exactly once"
    );
    assert_eq!(
        request_header(&provider_requests[0], "authorization"),
        Some(format!("Bearer {PRIMARY_GITHUB_BEARER}"))
    );
    assert_eq!(
        request_header(&provider_requests[1], "authorization"),
        Some(format!("Bearer {ROTATED_GITHUB_BEARER}"))
    );
    for request in &provider_requests {
        assert_eq!(request_header(request, "x-fcp-credential-id"), None);
        assert!(!format!("{:?}", request.headers).contains(&credential_id_string));
    }
    replay.record_event(
        "fcp.test.secretless.github.wire_and_rotation.pass",
        json!({
            "credential_id_hash": credential_hash,
            "primary_wire_authorization": format!("Bearer {PRIMARY_GITHUB_BEARER}"),
            "rotated_wire_authorization": format!("Bearer {ROTATED_GITHUB_BEARER}"),
            "fetch_count": registry.fetch_count_for(&credential_id_string),
            "host_decisions": [
                format!("{first_decision:?}"),
                format!("{rotated_decision:?}")
            ]
        }),
    );

    let mut denied_connector = GitHubConnector::new();
    denied_connector
        .handle_configure(json!({
            "credential_id": other_credential_id,
            "base_url": host_mock.base_url(),
            "host_egress_proxy_url": callback_url
        }))
        .await
        .expect("configure another credential reference");
    handshake(&mut denied_connector, &signing_key).await;
    let denied_verifier = CapabilityVerifier::new(
        signing_key.verifying_key().to_bytes(),
        ZoneId::work(),
        denied_connector.instance_id().clone(),
    );
    // The signed capability still grants only the original GitHub credential.
    // The callback must reject the other connector's reference before fetching.
    let denied_invoke = invocation(
        &denied_connector,
        &signing_key,
        credential_id,
        "secretless-denied",
    );
    let (result, (_, denied_decision)) = fcp_async_core::time::timeout(
        Duration::from_secs(10),
        futures_util::future::join(
            denied_connector
                .handle_invoke(serde_json::to_value(&denied_invoke).expect("denied invoke")),
            serve_callback(
                &listener,
                &denied_invoke,
                &denied_verifier,
                &host_mock,
                &injector,
            ),
        ),
    )
    .await
    .expect("denied invocation and callback finish");
    let connector_error =
        result.expect_err("native invocation must surface host authorization refusal");
    let denied_error = denied_decision.expect_err("cross-connector credential grant refused");
    assert!(
        !connector_error.is_retryable(),
        "host authorization refusal is terminal"
    );
    assert_eq!(registry.fetch_count_for(&other_credential_id), 0);
    assert_eq!(
        host_mock.received_requests().await.len(),
        2,
        "denied invocation never reaches provider"
    );
    assert_secret_absent(
        &denied_error,
        OTHER_CONNECTOR_BEARER,
        "cross-connector denial",
    );
    replay.record_event(
        "fcp.test.secretless.github.cross_connector_bleed.pass",
        json!({
            "other_credential_id_hash": other_credential_hash,
            "other_secret_control": OTHER_CONNECTOR_BEARER,
            "denied_error": denied_error,
            "connector_error": connector_error.to_string(),
            "other_fetch_count": registry.fetch_count_for(&other_credential_id)
        }),
    );

    let not_found = SecretFetchError::not_found(&credential_id_string);
    let not_found_again = SecretFetchError::not_found(&credential_id_string);
    assert_eq!(not_found, not_found_again);
    let not_found_display = not_found.to_string();
    let not_found_debug = format!("{not_found:?}");
    assert_secret_absent(&not_found_display, PRIMARY_GITHUB_BEARER, "error Display");
    assert_secret_absent(&not_found_debug, PRIMARY_GITHUB_BEARER, "error Debug");
    assert!(
        !not_found_display.contains(&credential_id_string),
        "SecretFetchError Display must redact credential id"
    );
    assert!(not_found_display.contains(&credential_hash));
    let registry_debug = format!("{registry:?}");
    let injector_debug = format!("{injector:?}");
    for evidence in [&registry_debug, &injector_debug, &not_found_debug] {
        assert_secret_absent(evidence, PRIMARY_GITHUB_BEARER, "debug evidence");
        assert_secret_absent(evidence, ROTATED_GITHUB_BEARER, "debug evidence");
        assert_secret_absent(evidence, OTHER_CONNECTOR_BEARER, "debug evidence");
    }
    replay.record_event(
        "fcp.test.secretless.github.error_debug_eq_redaction.pass",
        json!({
            "not_found_display": not_found_display,
            "not_found_debug": not_found_debug,
            "registry_debug": registry_debug,
            "injector_debug": injector_debug,
            "eq_redaction_checked": true
        }),
    );

    let trace_snapshot = captured.snapshot();
    assert!(
        trace_snapshot.contains("runtime_egress_policy_decision"),
        "host egress audit trace must be emitted"
    );
    assert_secret_absent(&trace_snapshot, PRIMARY_GITHUB_BEARER, "trace output");
    assert_secret_absent(&trace_snapshot, ROTATED_GITHUB_BEARER, "trace output");
    assert_secret_absent(&trace_snapshot, OTHER_CONNECTOR_BEARER, "trace output");
    replay.record_event(
        "fcp.test.secretless.github.tracing_and_audit.pass",
        json!({
            "trace_snapshot": trace_snapshot,
            "process_memory_best_effort": {
                "portable_scan": "not_available",
                "os": std::env::consts::OS,
                "evidence": "secret lifetime bounded to ZeroizingSecret fetch scope plus trace/disk/debug scans"
            }
        }),
    );

    let rendered = replay.redacted_jsonl();
    for secret in [
        PRIMARY_GITHUB_BEARER,
        ROTATED_GITHUB_BEARER,
        OTHER_CONNECTOR_BEARER,
    ] {
        assert_secret_absent(&rendered, secret, "pre-commit replay JSONL");
    }
    let replay_path = replay.commit().expect("redacted replay commits to disk");
    let persisted = std::fs::read_to_string(&replay_path).expect("replay evidence readable");
    for secret in [
        PRIMARY_GITHUB_BEARER,
        ROTATED_GITHUB_BEARER,
        OTHER_CONNECTOR_BEARER,
    ] {
        assert_secret_absent(&persisted, secret, "persisted replay JSONL");
        let disk_hit = find_file_containing(&replay_root, secret.as_bytes());
        assert!(
            disk_hit.is_none(),
            "raw secret appeared on disk at {}",
            disk_hit.unwrap().display()
        );
    }
    assert!(
        persisted.contains("<REDACTED:"),
        "replay evidence must include explicit redaction markers"
    );
}
