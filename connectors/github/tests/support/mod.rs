//! Loopback host fixture: verify invocation attribution, inject a test credential,
//! and forward the actual provider request. This does not replace host policy tests.

#![allow(dead_code)]

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::ops::{Deref, DerefMut};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use fcp_github::connector::GitHubConnector;
use fcp_manifest::{
    Base64Bytes, HOST_EGRESS_PERMIT_TAG, HostEgressDecisionMetadata, HostEgressHttpHeader,
    HostEgressHttpRequest, HostEgressHttpResponse,
};
use serde_json::{Value, json};

pub const PROVIDER_AUTHORIZATION: &str = "Bearer host-injected-test-credential";
pub const PERMIT: &str = "github-loopback-host-permit-for-an-active-invocation";
const MAX_HTTP_BYTES: usize = 16 * 1024 * 1024;

/// Preserve the existing signed capability fixtures while supplying the real
/// host callback and canonical attribution that provider execution now requires.
pub struct HostBackedConnector {
    inner: GitHubConnector,
    proxy: Option<HostProxy>,
    request_sequence: AtomicU64,
}

impl Default for HostBackedConnector {
    fn default() -> Self {
        Self::new()
    }
}

impl HostBackedConnector {
    pub fn new() -> Self {
        Self {
            inner: GitHubConnector::new(),
            proxy: None,
            request_sequence: AtomicU64::new(1),
        }
    }

    /// Use the unwrapped connector for tests that deliberately omit authority.
    pub const fn raw(&self) -> &GitHubConnector {
        &self.inner
    }

    pub async fn handle_configure(&mut self, mut config: Value) -> fcp_core::FcpResult<Value> {
        let proxy = match (
            config.get("base_url").and_then(Value::as_str),
            config.get("credential_id").and_then(Value::as_str),
        ) {
            (Some(provider), Some(credential))
                if config.get("host_egress_proxy_url").is_none()
                    && loopback_address(provider).is_some() =>
            {
                Some(HostProxy::start(provider, credential))
            }
            _ => None,
        };
        if let Some(proxy) = &proxy {
            config["host_egress_proxy_url"] = json!(proxy.url());
        }
        let result = self.inner.handle_configure(config).await?;
        self.proxy = proxy;
        Ok(result)
    }

    pub async fn handle_invoke(&self, mut params: Value) -> fcp_core::FcpResult<Value> {
        if self.proxy.is_some() {
            if let Some(object) = params.as_object_mut() {
                object.entry("type").or_insert_with(|| json!("invoke"));
                object.entry("id").or_insert_with(|| {
                    json!(format!(
                        "loopback-{}",
                        self.request_sequence.fetch_add(1, Ordering::Relaxed)
                    ))
                });
                object
                    .entry("connector_id")
                    .or_insert_with(|| json!("fcp.github"));
                object.entry("zone_id").or_insert_with(|| json!("z:work"));
                object.entry("context").or_insert_with(|| {
                    json!({
                        "request_tags": {(HOST_EGRESS_PERMIT_TAG): PERMIT}
                    })
                });
            }
        }
        self.inner.handle_invoke(params).await
    }
}

impl Deref for HostBackedConnector {
    type Target = GitHubConnector;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl DerefMut for HostBackedConnector {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.inner
    }
}

pub struct HostProxy {
    url: String,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl HostProxy {
    pub fn start(provider: &str, credential: &str) -> Self {
        let address = loopback_address(provider).expect("fixture provider must be HTTP loopback");
        let origin = reqwest::Url::parse(provider).unwrap().origin();
        let credential = credential.to_owned();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop);
        let worker = thread::spawn(move || {
            while !worker_stop.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut callback, _)) => {
                        set_timeouts(&callback);
                        let (request_line, _, body) = read_request(&mut callback);
                        assert_eq!(request_line, "POST /rpc/egress/http HTTP/1.1");
                        let request: HostEgressHttpRequest = serde_json::from_slice(&body).unwrap();
                        assert_eq!(request.context.connector_id, "fcp.github");
                        assert_eq!(request.context.zone_id, "z:work");
                        assert!(!request.context.request_id.is_empty());
                        assert!(!request.context.capability_token_cbor_b64.is_empty());
                        assert_eq!(request.context.invocation_permit.as_deref(), Some(PERMIT));
                        assert_eq!(request.credential_id.as_deref(), Some(credential.as_str()));
                        let target = reqwest::Url::parse(&request.url).unwrap();
                        assert_eq!(
                            target.origin(),
                            origin,
                            "fixture cannot dispatch to another origin"
                        );
                        let (status, headers, body) = forward(&request, &target, address);
                        let response = HostEgressHttpResponse {
                            status,
                            headers,
                            body: Base64Bytes::from_vec(body),
                            egress: HostEgressDecisionMetadata {
                                connector_id: request.context.connector_id,
                                operation_id: request.context.operation_id,
                                zone_id: request.context.zone_id,
                                request_id: request.context.request_id,
                                correlation_id: request.context.correlation_id,
                                execution_mode: "host_egress_proxy".into(),
                                constraint_source: "manifest".into(),
                                decision: "allow".into(),
                                resolved_host: address.ip().to_string(),
                                resolved_port: address.port(),
                                credential_injected: true,
                                elapsed_ms: 0,
                            },
                        };
                        let body = serde_json::to_vec(&response).unwrap();
                        // Cancellation may close the callback while the provider finishes.
                        let _ = write!(callback, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len())
                            .and_then(|()| callback.write_all(&body));
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("host fixture listener failed: {error}"),
                }
            }
        });
        Self {
            url,
            stop,
            worker: Some(worker),
        }
    }

    pub fn url(&self) -> &str {
        &self.url
    }
}

impl Drop for HostProxy {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let result = worker.join();
            if !thread::panicking() {
                result.expect("host fixture worker");
            }
        }
    }
}

fn loopback_address(url: &str) -> Option<SocketAddr> {
    let url = reqwest::Url::parse(url).ok()?;
    if url.scheme() != "http" || !url.username().is_empty() || url.password().is_some() {
        return None;
    }
    let ip = url
        .host_str()?
        .trim_matches(['[', ']'])
        .parse::<std::net::IpAddr>()
        .ok()?;
    ip.is_loopback()
        .then(|| SocketAddr::new(ip, url.port_or_known_default().unwrap_or(80)))
}

fn set_timeouts(stream: &TcpStream) {
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
}

fn read_headers(stream: &mut TcpStream) -> (String, HashMap<String, String>, Vec<u8>) {
    let mut buffer = Vec::new();
    let mut temp = [0_u8; 4096];
    let header_end = loop {
        let count = stream.read(&mut temp).expect("read fixture HTTP headers");
        assert!(count > 0, "EOF before HTTP headers");
        buffer.extend_from_slice(&temp[..count]);
        if let Some(end) = buffer.windows(4).position(|part| part == b"\r\n\r\n") {
            assert!(end < 64 * 1024);
            break end + 4;
        }
        assert!(buffer.len() < 64 * 1024, "fixture header limit");
    };
    let text = std::str::from_utf8(&buffer[..header_end]).unwrap();
    let mut lines = text.split("\r\n");
    let first = lines.next().unwrap().to_owned();
    let headers = lines
        .filter(|line| !line.is_empty())
        .map(|line| {
            let (name, value) = line.split_once(':').unwrap();
            (name.to_ascii_lowercase(), value.trim().to_owned())
        })
        .collect();
    (first, headers, buffer[header_end..].to_vec())
}

fn read_request(stream: &mut TcpStream) -> (String, HashMap<String, String>, Vec<u8>) {
    let (line, headers, mut body) = read_headers(stream);
    let length = headers
        .get("content-length")
        .map_or(0, |length| length.parse::<usize>().unwrap());
    assert!(length <= MAX_HTTP_BYTES);
    let mut temp = [0_u8; 4096];
    while body.len() < length {
        let count = stream.read(&mut temp).expect("read fixture request body");
        assert!(count > 0);
        body.extend_from_slice(&temp[..count]);
        assert!(body.len() <= MAX_HTTP_BYTES);
    }
    body.truncate(length);
    (line, headers, body)
}

fn forward(
    request: &HostEgressHttpRequest,
    url: &reqwest::Url,
    address: SocketAddr,
) -> (u16, Vec<HostEgressHttpHeader>, Vec<u8>) {
    let mut provider = TcpStream::connect_timeout(&address, Duration::from_secs(5)).unwrap();
    set_timeouts(&provider);
    let path = url.query().map_or_else(
        || url.path().to_owned(),
        |query| format!("{}?{query}", url.path()),
    );
    let body = request.body.as_ref().map_or(&[][..], Base64Bytes::as_bytes);
    write!(provider, "{} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nAuthorization: {}\r\nContent-Length: {}\r\n", request.method, path, address, PROVIDER_AUTHORIZATION, body.len()).unwrap();
    for header in &request.headers {
        let name = header.name.to_ascii_lowercase();
        assert!(
            !matches!(name.as_str(), "authorization" | "x-fcp-credential-id"),
            "connector must not forward credentials or handles to provider"
        );
        assert!(!header.value.contains(PERMIT));
        if matches!(
            name.as_str(),
            "accept" | "x-github-api-version" | "user-agent" | "content-type"
        ) {
            write!(provider, "{}: {}\r\n", header.name, header.value).unwrap();
        }
    }
    provider.write_all(b"\r\n").unwrap();
    provider.write_all(body).unwrap();
    let (line, headers, mut body) = read_headers(&mut provider);
    let status = line.split_whitespace().nth(1).unwrap().parse().unwrap();
    let mut temp = [0_u8; 4096];
    loop {
        let count = provider
            .read(&mut temp)
            .expect("read fixture provider response");
        if count == 0 {
            break;
        }
        body.extend_from_slice(&temp[..count]);
        assert!(body.len() <= MAX_HTTP_BYTES);
    }
    if headers
        .get("transfer-encoding")
        .is_some_and(|value| value.eq_ignore_ascii_case("chunked"))
    {
        body = decode_chunked(&body);
    }
    let headers = headers
        .into_iter()
        .filter(|(name, _)| !matches!(name.as_str(), "transfer-encoding" | "connection"))
        .map(|(name, value)| HostEgressHttpHeader { name, value })
        .collect();
    (status, headers, body)
}

fn decode_chunked(mut encoded: &[u8]) -> Vec<u8> {
    let mut decoded = Vec::new();
    loop {
        let end = encoded
            .windows(2)
            .position(|part| part == b"\r\n")
            .expect("chunk size");
        let size = std::str::from_utf8(&encoded[..end])
            .unwrap()
            .split(';')
            .next()
            .unwrap();
        let size = usize::from_str_radix(size.trim(), 16).unwrap();
        encoded = &encoded[end + 2..];
        if size == 0 {
            break;
        }
        assert!(size <= encoded.len().saturating_sub(2));
        decoded.extend_from_slice(&encoded[..size]);
        assert!(decoded.len() <= MAX_HTTP_BYTES);
        assert_eq!(&encoded[size..size + 2], b"\r\n");
        encoded = &encoded[size + 2..];
    }
    decoded
}
