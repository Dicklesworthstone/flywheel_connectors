use std::collections::{BTreeMap, VecDeque};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::CliExitCode;

const CONNECTOR: &str = "fcp.github:enterprise:v1";
const TOKEN: &str = "lifecycle-owner-fixture-secret";
const CATALOG: &str = "GET /rpc/lifecycle";
const RECORD: &str = "GET /rpc/lifecycle/fcp.github:enterprise:v1";
const TRANSITION: &str = "POST /rpc/lifecycle/fcp.github:enterprise:v1";

#[derive(Clone, Debug)]
struct CapturedRequest {
    target: String,
    headers: BTreeMap<String, String>,
    body: Value,
}

enum Reply {
    Json(u16, Value),
    Redirect(String),
    Disconnect,
}

struct TestHost {
    endpoint: String,
    requests: Arc<Mutex<Vec<CapturedRequest>>>,
    stop: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<()>>,
}

impl TestHost {
    fn start(routes: Vec<(&'static str, Reply)>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let requests = Arc::new(Mutex::new(Vec::new()));
        let captured = Arc::clone(&requests);
        let stop = Arc::new(AtomicBool::new(false));
        let cancelled = Arc::clone(&stop);
        let worker = thread::spawn(move || {
            let mut routes = VecDeque::from(routes);
            let deadline = Instant::now() + Duration::from_secs(10);
            while !cancelled.load(Ordering::Acquire) && Instant::now() < deadline {
                let mut stream = match listener.accept() {
                    Ok((stream, _)) => stream,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                        continue;
                    }
                    Err(error) => panic!("lifecycle test host accept failed: {error}"),
                };
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                stream
                    .set_write_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let request = read_request(&stream);
                let target = request.target.clone();
                captured.lock().unwrap().push(request);
                let reply = match routes.pop_front() {
                    Some((expected, reply)) => {
                        assert_eq!(target, expected, "unexpected lifecycle HTTP request");
                        reply
                    }
                    None => Reply::Json(500, json!({ "error": "unexpected extra request" })),
                };
                match reply {
                    Reply::Json(status, body) => {
                        let body = body.to_string();
                        write!(
                            stream,
                            "HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len(),
                        )
                        .unwrap();
                        stream.flush().unwrap();
                    }
                    Reply::Redirect(location) => {
                        write!(
                            stream,
                            "HTTP/1.1 307 Temporary Redirect\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .unwrap();
                        stream.flush().unwrap();
                    }
                    Reply::Disconnect => {}
                }
            }
        });
        Self {
            endpoint,
            requests,
            stop,
            worker: Some(worker),
        }
    }

    fn finish(mut self) -> Vec<CapturedRequest> {
        self.stop.store(true, Ordering::Release);
        self.worker.take().unwrap().join().unwrap();
        self.requests.lock().unwrap().clone()
    }
}

impl Drop for TestHost {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn read_request(stream: &TcpStream) -> CapturedRequest {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut line = String::new();
    assert!(reader.read_line(&mut line).unwrap() > 0);
    let target = line
        .split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ");
    let mut headers = BTreeMap::new();
    loop {
        line.clear();
        assert!(reader.read_line(&mut line).unwrap() > 0);
        if line == "\r\n" {
            break;
        }
        let (name, value) = line.split_once(':').unwrap();
        headers.insert(name.to_ascii_lowercase(), value.trim().to_owned());
    }
    let length = headers
        .get("content-length")
        .map_or(0, |value| value.parse::<usize>().unwrap());
    assert!(length <= 65_536, "unexpectedly large lifecycle request");
    let mut body = vec![0; length];
    reader.read_exact(&mut body).unwrap();
    CapturedRequest {
        target,
        headers,
        body: if body.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&body).unwrap()
        },
    }
}

fn credential() -> (tempfile::TempDir, std::path::PathBuf) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("owner.token");
    std::fs::write(&path, format!("{TOKEN}\n")).unwrap();
    (directory, path)
}

fn catalog() -> Value {
    json!({
        "connectors": [{
            "id": CONNECTOR,
            "name": "GitHub Enterprise",
            "description": "Lifecycle HTTP fixture",
            "version": "1.2.3",
            "categories": ["code"],
            "tool_count": 0,
            "max_safety_tier": "safe",
            "enabled": true,
            "health": { "status": "healthy" },
            "last_health_check": "2026-03-10T00:00:00Z"
        }],
        "registry_version": 7,
        "supports_streaming": true,
        "supports_batching": true,
        "timestamp": "2026-03-10T00:00:00Z"
    })
}

fn record(desired: &str) -> Value {
    json!({
        "connector_id": CONNECTOR,
        "desired_state": desired,
        "observed_state": if desired == "disabled" { "stopped" } else { "running" },
        "config_revision_count": 0,
        "last_journal_sequence": 18,
        "evaluated_at": "2026-03-10T00:00:00Z"
    })
}

fn receipt(action: &str, desired: &str, observed: &str, dry_run: bool) -> Value {
    json!({
        "connector_id": CONNECTOR,
        "action": action,
        "dry_run": dry_run,
        "previous_desired_state": if action == "enable" { "disabled" } else { "enabled" },
        "current_desired_state": desired,
        "observed_state": observed,
        "journal_sequence": if dry_run { 18 } else { 19 },
        "transitioned_at": "2026-03-10T00:00:01Z"
    })
}

fn routes(previous: Value, reply: Reply) -> Vec<(&'static str, Reply)> {
    vec![
        (CATALOG, Reply::Json(200, catalog())),
        (RECORD, Reply::Json(200, previous)),
        (TRANSITION, reply),
    ]
}

fn execute(host: &str, token: &Path, selector: &str, options: &[&str]) -> crate::ExecutionOutcome {
    let mut arguments = vec![
        "fwc".to_owned(),
        "--json".to_owned(),
        "--host".to_owned(),
        host.to_owned(),
        "lifecycle".to_owned(),
        selector.to_owned(),
        "--admin-token-file".to_owned(),
        token.to_string_lossy().into_owned(),
    ];
    arguments.extend(options.iter().map(|argument| (*argument).to_owned()));
    crate::execute(&arguments).expect("lifecycle failures must produce a structured CLI result")
}

fn payload(outcome: &crate::ExecutionOutcome) -> Value {
    assert!(
        !outcome.text.contains(TOKEN),
        "owner bearer leaked to CLI output"
    );
    serde_json::from_str(&outcome.text).expect("lifecycle JSON output")
}

fn assert_owner_request(request: &CapturedRequest) {
    assert_eq!(request.headers["authorization"], format!("Bearer {TOKEN}"));
    assert_eq!(request.headers["x-fcp-zone"], "z:owner");
}

#[test]
fn explicit_lifecycle_actions_submit_one_authenticated_transition_for_the_resolved_connector() {
    for (requested, action, desired, observed) in [
        ("enable", "enable", "enabled", "running"),
        ("start", "enable", "enabled", "running"),
        ("disable", "disable", "disabled", "stopped"),
        ("stop", "disable", "disabled", "stopped"),
        ("restart", "restart", "enabled", "running"),
        ("reload", "reload", "enabled", "running"),
        ("promote", "promote", "enabled", "running"),
        ("uninstall", "uninstall", "uninstalled", "missing"),
    ] {
        let previous = if action == "enable" {
            "disabled"
        } else {
            "enabled"
        };
        let host = TestHost::start(routes(
            record(previous),
            Reply::Json(200, receipt(action, desired, observed, false)),
        ));
        let (_directory, token) = credential();
        let outcome = execute(
            &host.endpoint,
            &token,
            "github",
            &["--action", requested, "--reason", "operator maintenance"],
        );
        let result = payload(&outcome);
        let endpoint = host.endpoint.clone();
        let requests = host.finish();
        assert_eq!(
            outcome.exit_code,
            ExitCode::SUCCESS,
            "{requested}: {result}"
        );
        assert_eq!(requests.len(), 3, "no replay or follow-up mutation");
        assert_eq!(requests[0].target, CATALOG);
        assert_owner_request(&requests[0]);
        assert!(
            requests
                .iter()
                .all(|request| request.target != "POST /rpc/discover")
        );
        assert_eq!(requests[1].target, RECORD);
        assert_owner_request(&requests[1]);
        assert_eq!(requests[2].target, TRANSITION);
        assert_owner_request(&requests[2]);
        let submitted: fcp_host::LifecycleTransitionRequest =
            serde_json::from_value(requests[2].body.clone()).unwrap();
        assert_eq!(serde_json::to_value(submitted.action).unwrap(), action);
        assert!(!submitted.dry_run);
        assert_eq!(submitted.reason.as_deref(), Some("operator maintenance"));
        assert_eq!(result["connector"]["canonical_id"], CONNECTOR);
        assert_eq!(result["action"], requested);
        assert_eq!(result["host_action"], action);
        assert_eq!(result["transition"]["current_desired_state"], desired);
        assert_eq!(result["transition"]["observed_state"], observed);
        assert_eq!(result["transition"]["journal_sequence"], 19);
        assert_eq!(result["mutated"], true);
        assert_eq!(result["converged"], true);
        assert_eq!(result["provenance"]["endpoint"], endpoint);
    }
}

#[test]
fn lifecycle_dry_run_and_preflight_only_submit_host_previews() {
    for preview in ["--dry-run", "--preflight"] {
        let host = TestHost::start(routes(
            record("enabled"),
            Reply::Json(200, receipt("disable", "disabled", "running", true)),
        ));
        let (_directory, token) = credential();
        let outcome = execute(
            &host.endpoint,
            &token,
            "github",
            &["--action", "disable", preview],
        );
        let result = payload(&outcome);
        let requests = host.finish();
        assert_eq!(outcome.exit_code, ExitCode::SUCCESS, "{preview}: {result}");
        assert_eq!(requests.len(), 3);
        assert_eq!(requests[2].target, TRANSITION);
        assert_owner_request(&requests[2]);
        assert_eq!(requests[2].body["dry_run"], true);
        assert_eq!(result["transition"]["dry_run"], true);
        assert_eq!(result["mutated"], false);
        assert_ne!(
            result["converged"], true,
            "preview must not claim the live runtime stopped"
        );
        assert_eq!(result["provenance"]["live_host_mutated"], false);
    }
}

#[test]
fn invalid_or_unsupported_lifecycle_requests_do_not_contact_the_host() {
    for options in [
        vec!["--action", "teleport"],
        vec!["--action", "force-stop"],
        vec!["--action", "restart", "--force"],
        vec!["--preflight"],
        vec!["--dry-run"],
        vec!["--action", "disable", "--preflight", "--dry-run"],
        vec!["--action", "disable", "--valid-actions"],
    ] {
        let host = TestHost::start(Vec::new());
        let (_directory, token) = credential();
        let outcome = execute(&host.endpoint, &token, "github", &options);
        let result = payload(&outcome);
        assert_ne!(
            outcome.exit_code,
            ExitCode::SUCCESS,
            "{options:?}: {result}"
        );
        assert!(
            host.finish().is_empty(),
            "invalid arguments admitted an HTTP request"
        );
        assert_ne!(result["mutated"], true);
    }
}

#[test]
fn lifecycle_refuses_a_status_record_for_another_connector_before_mutation() {
    let mut previous = record("enabled");
    previous["connector_id"] = json!("fcp.slack:enterprise:v1");
    let host = TestHost::start(vec![
        (CATALOG, Reply::Json(200, catalog())),
        (RECORD, Reply::Json(200, previous)),
    ]);
    let (_directory, token) = credential();
    let outcome = execute(&host.endpoint, &token, "github", &["--action", "disable"]);
    let result = payload(&outcome);
    let requests = host.finish();
    assert_ne!(outcome.exit_code, ExitCode::SUCCESS, "{result}");
    assert_eq!(requests.len(), 2);
    assert!(requests.iter().all(|request| request.target != TRANSITION));
    assert_ne!(result["mutated"], true);
}

#[test]
fn mismatched_lifecycle_receipts_never_report_success_or_replay_the_action() {
    for (field, value) in [
        ("connector_id", json!("fcp.slack:enterprise:v1")),
        ("action", json!("enable")),
        ("dry_run", json!(true)),
        ("current_desired_state", json!("enabled")),
        ("journal_sequence", json!(0)),
        ("journal_sequence", json!(17)),
        ("journal_sequence", json!(18)),
    ] {
        let mut response = receipt("disable", "disabled", "stopped", false);
        response[field] = value;
        let host = TestHost::start(routes(record("enabled"), Reply::Json(200, response)));
        let (_directory, token) = credential();
        let outcome = execute(&host.endpoint, &token, "github", &["--action", "disable"]);
        let result = payload(&outcome);
        let requests = host.finish();
        assert_ne!(outcome.exit_code, ExitCode::SUCCESS, "{field}: {result}");
        assert_eq!(requests.len(), 3);
        assert_eq!(
            requests
                .iter()
                .filter(|request| request.target == TRANSITION)
                .count(),
            1
        );
        assert!(
            result["mutated"].is_null(),
            "an unconfirmed live POST is not proof of no change"
        );
        assert_eq!(result["outcome_unknown"], true);
        assert_eq!(result["automatic_retry"], false);
        assert_ne!(result["converged"], true);
    }
}

#[test]
fn lifecycle_http_failure_and_disconnect_leave_outcome_unconfirmed_without_replay() {
    for reply in [
        Reply::Json(
            503,
            json!({ "error": TOKEN, "diagnostic": "provider-private-detail" }),
        ),
        Reply::Disconnect,
    ] {
        let host = TestHost::start(routes(record("enabled"), reply));
        let (_directory, token) = credential();
        let outcome = execute(&host.endpoint, &token, "github", &["--action", "uninstall"]);
        let result = payload(&outcome);
        let requests = host.finish();
        assert_ne!(outcome.exit_code, ExitCode::SUCCESS, "{result}");
        assert_eq!(requests.len(), 3);
        assert_eq!(
            requests
                .iter()
                .filter(|request| request.target == TRANSITION)
                .count(),
            1
        );
        assert!(
            result["mutated"].is_null(),
            "an unconfirmed live POST is not proof of no change"
        );
        assert_eq!(result["outcome_unknown"], true);
        assert_eq!(result["automatic_retry"], false);
        assert_ne!(result["converged"], true);
        assert!(!outcome.text.contains("provider-private-detail"));
    }
}

#[test]
fn lifecycle_owner_request_is_never_redirected_to_another_host() {
    let destination = TestHost::start(Vec::new());
    let host = TestHost::start(routes(
        record("enabled"),
        Reply::Redirect(format!(
            "{}/rpc/lifecycle/{CONNECTOR}",
            destination.endpoint
        )),
    ));
    let (_directory, token) = credential();
    let outcome = execute(&host.endpoint, &token, "github", &["--action", "disable"]);
    let result = payload(&outcome);
    assert_ne!(outcome.exit_code, ExitCode::SUCCESS, "{result}");
    assert_eq!(host.finish().len(), 3);
    assert!(
        destination.finish().is_empty(),
        "owner credential or action followed a redirect"
    );
}

#[test]
fn lifecycle_reports_retained_running_observation_without_claiming_stop_convergence() {
    let host = TestHost::start(routes(
        record("enabled"),
        Reply::Json(200, receipt("disable", "disabled", "running", false)),
    ));
    let (_directory, token) = credential();
    let outcome = execute(&host.endpoint, &token, "github", &["--action", "disable"]);
    let result = payload(&outcome);
    assert_eq!(host.finish().len(), 3);
    assert_eq!(result["transition"]["current_desired_state"], "disabled");
    assert_eq!(result["transition"]["observed_state"], "running");
    assert_eq!(result["mutated"], true);
    assert_eq!(result["converged"], false);
    assert_eq!(result["status"], "warning");
    assert_ne!(outcome.exit_code, CliExitCode::Validation.into());
}
