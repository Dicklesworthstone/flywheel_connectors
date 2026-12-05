//! Exercise compiled lifecycle plans through the real primitive dispatcher.

use std::fs;
use std::path::Path;
use std::time::Duration;

use serde_json::{Value, json};
use tempfile::TempDir;

use crate::intent::{self, CompiledIntent, IntentMode, IntentRequest};
use crate::workflow::{self, TaskExecutionState, TaskStore, WorkflowRequest};
use crate::{compiled_task_resume_binding, materialize_compiled_steps};

use super::{
    mock_connector_admin_status_json, mock_discovery_response_json,
    spawn_mock_host_sequence_with_body_log, spawn_mock_host_sequence_with_observer,
    task_journal_fixture_path,
};

const CONNECTOR: &str = "fcp.github:enterprise:v1";
const LIFECYCLE_PATH: &str = "/rpc/lifecycle/fcp.github:enterprise:v1";

fn status(desired: &str, observed: &str, sequence: u64) -> Value {
    let mut record = mock_connector_admin_status_json();
    record["desired_state"] = json!(desired);
    record["observed_state"] = json!(observed);
    record["last_journal_sequence"] = json!(sequence);
    record["artifact"] = Value::Null;
    record["drift"] = Value::Null;
    record
}

fn transition(action: &str, preview: bool, desired: &str, observed: &str) -> Value {
    json!({
        "connector_id": CONNECTOR,
        "action": action,
        "dry_run": preview,
        "previous_desired_state": "enabled",
        "current_desired_state": desired,
        "observed_state": observed,
        "lifecycle_status": null,
        "journal_sequence": if preview { 9 } else { 11 },
        "transitioned_at": "2026-11-28T00:00:00Z",
    })
}

fn reads(record: Value) -> Vec<(String, Value)> {
    vec![
        (
            "GET /rpc/lifecycle".to_owned(),
            mock_discovery_response_json(),
        ),
        (format!("GET {LIFECYCLE_PATH}"), record),
    ]
}

fn preflight_routes(preview: Value) -> Vec<(String, Value)> {
    let before = status("enabled", "running", 9);
    let mut routes = reads(before.clone());
    routes.extend(reads(before));
    routes.push((format!("POST {LIFECYCLE_PATH}"), preview));
    routes
}

fn add_credential(compiled: &mut CompiledIntent, file: &Path) {
    for step in &mut compiled.steps {
        assert_eq!(step.command, "lifecycle");
        step.argv.extend([
            "--admin-token-file".to_owned(),
            file.to_str().unwrap().to_owned(),
        ]);
        step.command_line = intent::shell_join(&step.argv);
    }
}

fn plan(directory: &TempDir, action: &str, mode: IntentMode) -> CompiledIntent {
    let token = directory.path().join("workflow-owner-token");
    fs::write(&token, "workflow-lifecycle-owner-secret").unwrap();
    let mut compiled = intent::compile(&IntentRequest {
        intent: format!("{action} the github connector"),
        connector_override: None,
        zone_override: None,
        mode,
        host_url: None,
    });
    assert_eq!(compiled.status, "ready");
    assert_eq!(compiled.steps.len(), 4);
    add_credential(&mut compiled, &token);
    compiled
}

#[test]
fn compiled_lifecycle_simulation_only_previews_and_withholds_the_mutation() {
    let directory = TempDir::new().unwrap();
    let compiled = plan(&directory, "disable", IntentMode::DoSimulate);
    let (host, server, requests) = spawn_mock_host_sequence_with_body_log(preflight_routes(
        transition("disable", true, "disabled", "running"),
    ));
    let outcome = materialize_compiled_steps(&compiled, false, None, Some(&host), None, None);
    server.join().unwrap();
    assert!(outcome.exit_code.is_success(), "{}", outcome.payload);
    assert_eq!(outcome.payload["status"], "simulated");
    assert_eq!(outcome.payload["executed_count"], 2);
    assert_eq!(outcome.payload["withheld_count"], 2);
    assert_eq!(outcome.payload["withheld_steps"][0]["side_effecting"], true);
    assert_eq!(
        outcome.payload["withheld_steps"][0]["approval_required"],
        true
    );
    assert_eq!(outcome.payload["stopped_before_side_effect"], true);
    let requests = requests.lock().unwrap();
    assert_eq!(requests.len(), 5);
    let posts = requests
        .iter()
        .filter(|(route, _)| route.starts_with("POST "))
        .collect::<Vec<_>>();
    assert_eq!(posts.len(), 1);
    let body: Value = serde_json::from_str(&posts[0].1).unwrap();
    assert_eq!(body["action"], "disable");
    assert_eq!(body["dry_run"], true);
}

#[test]
fn approved_lifecycle_plan_mutates_once_and_verifies_the_selected_host_record() {
    let directory = TempDir::new().unwrap();
    let compiled = plan(&directory, "disable", IntentMode::DoApprove);
    let mut routes = preflight_routes(transition("disable", true, "disabled", "running"));
    routes.extend(reads(status("enabled", "running", 9)));
    routes.push((
        format!("POST {LIFECYCLE_PATH}"),
        transition("disable", false, "disabled", "stopped"),
    ));
    // Keep the metadata summary's enabled=true deliberately stale: verification
    // must use the durable record, not derive state from catalog health.
    routes.extend(reads(status("disabled", "stopped", 11)));
    let (host, server, requests) = spawn_mock_host_sequence_with_body_log(routes);
    let outcome = materialize_compiled_steps(&compiled, true, None, Some(&host), None, None);
    server.join().unwrap();
    assert!(outcome.exit_code.is_success(), "{}", outcome.payload);
    assert_eq!(outcome.payload["status"], "materialized");
    assert_eq!(outcome.payload["executed_count"], 4);
    assert_eq!(outcome.payload["withheld_count"], 0);
    let mutation = &outcome.payload["executed_steps"][2]["result"];
    assert_eq!(mutation["mutated"], true);
    assert_eq!(mutation["transition"]["journal_sequence"], 11);
    let verification = &outcome.payload["executed_steps"][3]["result"];
    assert_eq!(verification["desired_state"], "disabled");
    assert_eq!(verification["observed_state"], "stopped");
    assert_eq!(verification["journal_sequence"], 11);
    assert_eq!(verification["mutated"], false);
    for step in outcome.payload["executed_steps"].as_array().unwrap() {
        assert_eq!(step["argv"][1], "--host");
        assert_eq!(step["argv"][2], host);
        assert_eq!(step["command"], "lifecycle");
    }
    let requests = requests.lock().unwrap();
    assert_eq!(requests.len(), 10);
    assert_eq!(requests.last().unwrap().0, format!("GET {LIFECYCLE_PATH}"));
    let posts = requests
        .iter()
        .filter(|(route, _)| route.starts_with("POST "))
        .map(|(_, body)| serde_json::from_str::<Value>(body).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(posts.len(), 2);
    assert_eq!(posts[0]["dry_run"], true);
    assert_ne!(posts[1]["dry_run"], true);
    assert_eq!(posts[1]["action"], "disable");
    let serialized = outcome.payload.to_string();
    assert!(!serialized.contains("workflow-lifecycle-owner-secret"));
    assert!(!serialized.contains(directory.path().to_str().unwrap()));
}

#[test]
fn approved_uninstall_plan_confirms_missing_runtime_with_one_live_post() {
    let directory = TempDir::new().unwrap();
    let compiled = plan(&directory, "uninstall", IntentMode::DoApprove);
    assert_eq!(compiled.raw_intent, "uninstall the github connector");
    let mut routes = preflight_routes(transition("uninstall", true, "uninstalled", "running"));
    routes.extend(reads(status("enabled", "running", 9)));
    routes.push((
        format!("POST {LIFECYCLE_PATH}"),
        transition("uninstall", false, "uninstalled", "missing"),
    ));
    routes.extend(reads(status("uninstalled", "missing", 11)));
    let (host, server, requests) = spawn_mock_host_sequence_with_body_log(routes);
    let outcome = materialize_compiled_steps(&compiled, true, None, Some(&host), None, None);
    server.join().unwrap();
    assert!(outcome.exit_code.is_success(), "{}", outcome.payload);
    assert_eq!(outcome.payload["status"], "materialized");
    assert_eq!(outcome.payload["executed_count"], 4);
    assert_eq!(outcome.payload["withheld_count"], 0);
    let mutation = &outcome.payload["executed_steps"][2]["result"];
    assert_eq!(mutation["host_action"], "uninstall");
    assert_eq!(mutation["accepted"], true);
    assert_eq!(mutation["mutated"], true);
    assert_eq!(mutation["converged"], true);
    assert_eq!(
        mutation["transition"]["current_desired_state"],
        "uninstalled"
    );
    assert_eq!(mutation["transition"]["observed_state"], "missing");
    assert_eq!(mutation["transition"]["journal_sequence"], 11);
    let verification = &outcome.payload["executed_steps"][3]["result"];
    assert_eq!(verification["desired_state"], "uninstalled");
    assert_eq!(verification["observed_state"], "missing");
    assert_eq!(verification["journal_sequence"], 11);
    assert_eq!(verification["converged"], true);
    assert_eq!(verification["mutated"], false);
    for step in outcome.payload["executed_steps"].as_array().unwrap() {
        assert_eq!(step["argv"][1], "--host");
        assert_eq!(step["argv"][2], host);
        assert_eq!(step["command"], "lifecycle");
    }
    let requests = requests.lock().unwrap();
    assert_eq!(requests.len(), 10);
    assert_eq!(requests.last().unwrap().0, format!("GET {LIFECYCLE_PATH}"));
    let posts = requests
        .iter()
        .filter(|(route, _)| route.starts_with("POST "))
        .map(|(_, body)| serde_json::from_str::<Value>(body).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(posts.len(), 2);
    assert_eq!(posts[0]["action"], "uninstall");
    assert_eq!(posts[0]["dry_run"], true);
    assert_eq!(posts[1]["action"], "uninstall");
    assert_ne!(posts[1]["dry_run"], true);
    let serialized = outcome.payload.to_string();
    assert!(!serialized.contains("workflow-lifecycle-owner-secret"));
    assert!(!serialized.contains(directory.path().to_str().unwrap()));
}

#[test]
fn compiled_lifecycle_rejects_an_unbound_preview_before_any_live_post() {
    let directory = TempDir::new().unwrap();
    let compiled = plan(&directory, "disable", IntentMode::DoApprove);
    let mut preview = transition("disable", true, "disabled", "running");
    preview["connector_id"] = json!("fcp.other:utility:1.0.0");
    let (host, server, requests) =
        spawn_mock_host_sequence_with_body_log(preflight_routes(preview));
    let outcome = materialize_compiled_steps(&compiled, true, None, Some(&host), None, None);
    server.join().unwrap();
    assert!(!outcome.exit_code.is_success());
    assert_eq!(outcome.payload["status"], "stopped-on-primitive-error");
    assert_eq!(outcome.payload["executed_count"], 2);
    assert_eq!(outcome.payload["automatic_retry_allowed"], false);
    assert_eq!(
        outcome.payload["executed_steps"][1]["result"]["preflight"]["can_proceed"],
        false
    );
    let requests = requests.lock().unwrap();
    assert_eq!(requests.len(), 5);
    for (route, body) in requests
        .iter()
        .filter(|(route, _)| route.starts_with("POST "))
    {
        assert_eq!(route, &format!("POST {LIFECYCLE_PATH}"));
        assert_eq!(
            serde_json::from_str::<Value>(body).unwrap()["dry_run"],
            true
        );
    }
}

#[test]
fn saved_lifecycle_task_fences_an_unconfirmed_restart_before_dispatch_and_after_reopen() {
    let directory = TempDir::new().unwrap();
    let store = TaskStore::at_path(directory.path().join("tasks"));
    let task = store
        .create(WorkflowRequest {
            intent: "restart the github connector".to_owned(),
            connector_override: None,
            zone_override: None,
        })
        .unwrap();
    assert!(workflow::ready_for_execution(&task));
    {
        let lease = store.lock_task(&task.id).unwrap();
        assert!(lease.begin_execution("run", "approve").is_err());
    }
    let task = store.approve(&task.id).unwrap().unwrap();
    let token = directory.path().join("task-owner-token");
    fs::write(&token, "task-lifecycle-owner-secret").unwrap();
    let mut compiled = task.compiled.clone();
    add_credential(&mut compiled, &token);
    let task_path = task_journal_fixture_path(&store, &task.id);
    let mut routes = preflight_routes(transition("restart", true, "enabled", "running"));
    routes.extend(reads(status("enabled", "running", 9)));
    let mut unbound = transition("restart", false, "enabled", "running");
    unbound["connector_id"] = json!("fcp.other:utility:1.0.0");
    routes.push((format!("POST {LIFECYCLE_PATH}"), unbound));
    let (host, server, requests, stop) = spawn_mock_host_sequence_with_observer(
        routes
            .into_iter()
            .map(|(route, body)| (route, body, Duration::ZERO))
            .collect(),
        move |route, body| {
            if route != format!("POST {LIFECYCLE_PATH}") {
                return;
            }
            let request: Value = serde_json::from_str(body).unwrap();
            if request["dry_run"] == true {
                return;
            }
            let saved: Value = serde_json::from_slice(&fs::read(&task_path).unwrap()).unwrap();
            assert_eq!(saved["execution_fence"]["state"], "pending");
            let mutation = &saved["execution_fence"]["journal"]["steps"][2];
            assert_eq!(mutation["command"], "lifecycle");
            assert_eq!(mutation["side_effecting"], true);
            assert!(mutation["started_at"].is_string());
            assert!(mutation["receipt"].is_null());
        },
    );
    let destination = workflow::resolve_task_destination(&compiled, Some(&host))
        .unwrap()
        .expect("explicit host resolves a task destination");
    assert!(
        compiled_task_resume_binding(&compiled, None, &destination, None).is_none(),
        "a lifecycle POST must not acquire automatic invocation replay"
    );
    let lease = store.lock_task(&task.id).unwrap();
    let ticket = lease.begin_execution("run", "approve").unwrap();
    let outcome = materialize_compiled_steps(
        &compiled,
        true,
        None,
        Some(&host),
        None,
        Some((&lease, &ticket)),
    );
    drop(stop);
    server.join().unwrap();
    assert!(!outcome.exit_code.is_success());
    assert_eq!(outcome.payload["executed_count"], 3);
    assert_eq!(outcome.payload["automatic_retry_allowed"], false);
    let mutation = &outcome.payload["executed_steps"][2]["result"];
    assert_eq!(mutation["outcome_unknown"], true);
    assert!(mutation["mutated"].is_null());
    let finished = lease
        .finish_execution(&ticket, outcome.payload.clone())
        .unwrap()
        .unwrap();
    assert_eq!(
        finished.execution_blocker(),
        Some(TaskExecutionState::NeedsReview)
    );
    drop(lease);
    let reopened = TaskStore::at_path(store.root_dir().to_path_buf());
    let retained = reopened.load(&task.id).unwrap().unwrap();
    assert_eq!(
        retained.execution_blocker(),
        Some(TaskExecutionState::NeedsReview)
    );
    assert!(reopened.approve(&task.id).is_err());
    let lease = reopened.lock_task(&task.id).unwrap();
    assert!(lease.begin_execution("run", "approve").is_err());
    let requests = requests.lock().unwrap();
    assert_eq!(requests.len(), 8);
    assert_eq!(
        requests
            .iter()
            .filter(|(route, body)| {
                route.starts_with("POST ")
                    && serde_json::from_str::<Value>(body).unwrap()["dry_run"] != true
            })
            .count(),
        1
    );
}
