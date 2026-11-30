//! Integration tests for the FCP Cron connector.

#![allow(
    clippy::cast_possible_truncation,
    clippy::future_not_send,
    clippy::missing_errors_doc,
    clippy::missing_fields_in_debug,
    clippy::must_use_candidate,
    clippy::too_many_lines,
    clippy::unreadable_literal,
    clippy::unused_async
)]

use chrono::Utc;
use fcp_core::{CapabilityConstraints, CapabilityToken, FcpResult, InvokeResponse};
use fcp_crypto::{cose::CapabilityTokenBuilder, ed25519::Ed25519SigningKey};
use serde_json::{Value, json};
use uuid::Uuid;

use fcp_cron::connector::CronConnector;

fn signing_key() -> Ed25519SigningKey {
    Ed25519SigningKey::from_bytes(&[7; 32]).unwrap()
}

fn handshake_request_json() -> Value {
    json!({
        "protocol_version": "2.0",
        "zone": "z:work",
        "host_public_key": signing_key().verifying_key().to_bytes(),
        "nonce": vec![9u8; 32],
        "capabilities_requested": [
            "cron.schedules.read",
            "cron.schedules.write",
            "cron.executions.read"
        ]
    })
}

fn signed(
    instance: &str,
    operation: &str,
    input: Value,
    constraints: CapabilityConstraints,
) -> Value {
    let capability = match operation {
        "cron.schedules.list" | "cron.schedules.occurrences" => "cron.schedules.read",
        "cron.executions.list" => "cron.executions.read",
        _ => "cron.schedules.write",
    };
    let now = Utc::now();
    let mut encoded = Vec::new();
    ciborium::into_writer(&constraints, &mut encoded).unwrap();
    let token = CapabilityTokenBuilder::new()
        .token_id(Uuid::new_v4().as_bytes())
        .capability_id(capability)
        .zone_id("z:work")
        .principal("user:cron-test")
        .operations(&[operation])
        .issuer("node:cron-test")
        .validity(now, now + chrono::Duration::hours(1))
        .target_instance(instance)
        .try_constraints_cbor(&encoded)
        .unwrap()
        .sign(&signing_key())
        .unwrap();
    json!({
        "type": "invoke", "id": Uuid::new_v4().to_string(), "operation": operation,
        "input": input, "connector_id": "fcp.cron", "zone_id": "z:work", "lease_seq": 1,
        "capability_token": CapabilityToken::from_raw(token),
    })
}

async fn invoke(connector: &mut CronConnector, descriptor: Value) -> FcpResult<Value> {
    let request = signed(
        connector.instance_id().as_str(),
        descriptor["operation"].as_str().unwrap(),
        descriptor["input"].clone(),
        CapabilityConstraints::default(),
    );
    let id = request["id"].clone();
    let response: InvokeResponse =
        serde_json::from_value(connector.handle_invoke(request).await?).unwrap();
    assert_eq!(id, json!(response.id));
    Ok(response.result.expect("successful cron payload"))
}

async fn simulate(connector: &CronConnector, operation: &str, input: Value) -> FcpResult<Value> {
    let mut request = signed(
        connector.instance_id().as_str(),
        operation,
        input,
        CapabilityConstraints::default(),
    );
    request["type"] = json!("simulate");
    connector.handle_simulate(request).await
}

async fn setup_connector() -> CronConnector {
    let mut c = CronConnector::new();
    c.handle_configure(json!({})).await.unwrap();
    c.handle_handshake(handshake_request_json()).await.unwrap();
    c
}

// ==========================================================================
// Lifecycle tests
// ==========================================================================

#[fcp_async_core::runtime::test]
async fn lifecycle_health_unconfigured() {
    let c = CronConnector::new();
    let h = c.handle_health().await.unwrap();
    assert_eq!(h["status"]["state"], "degraded");
    assert_eq!(h["status"]["reason"], "not configured");
    assert_eq!(h["details"]["configured"], false);
    assert_eq!(h["details"]["handshaken"], false);
    assert!(h["uptime_ms"].as_u64().is_some());
}

#[fcp_async_core::runtime::test]
async fn lifecycle_configure() {
    let mut c = CronConnector::new();
    let result = c.handle_configure(json!({})).await;
    assert!(result.is_ok());
    let configured = result.unwrap();
    assert_eq!(configured["status"], "configured");
    assert_eq!(configured["state_store"]["backend"], "memory");
    assert_eq!(configured["state_store"]["persist_to_disk"], false);
    assert_eq!(configured["clock"]["source"], "system_utc");
    assert_eq!(configured["clock"]["timezone"], "UTC");
    let h = c.handle_health().await.unwrap();
    assert_eq!(h["status"]["state"], "degraded"); // configured but not handshaken
    assert_eq!(h["status"]["reason"], "handshake not completed");
    assert_eq!(h["details"]["configured"], true);
    assert_eq!(h["details"]["handshaken"], false);
}

#[fcp_async_core::runtime::test]
async fn lifecycle_configure_with_custom_policy() {
    let mut c = CronConnector::new();
    let configured = c
        .handle_configure(json!({
            "state_store": {
                "backend": "memory",
                "max_schedules": 123,
                "max_executions": 456,
                "persist_to_disk": false
            },
            "clock": {
                "source": "system_utc",
                "timezone": "utc",
                "max_clock_skew_seconds": 120
            }
        }))
        .await
        .unwrap();

    assert_eq!(configured["state_store"]["max_schedules"], 123);
    assert_eq!(configured["state_store"]["max_executions"], 456);
    assert_eq!(configured["clock"]["timezone"], "UTC");
    assert_eq!(configured["clock"]["max_clock_skew_seconds"], 120);
}

#[fcp_async_core::runtime::test]
async fn lifecycle_configure_rejects_disk_persistence() {
    let mut c = CronConnector::new();
    let result = c
        .handle_configure(json!({
            "state_store": {
                "backend": "memory",
                "persist_to_disk": true
            }
        }))
        .await;
    assert!(result.is_err());
}

#[fcp_async_core::runtime::test]
async fn lifecycle_configure_rejects_non_utc_timezone() {
    let mut c = CronConnector::new();
    let result = c
        .handle_configure(json!({
            "clock": {
                "source": "system_utc",
                "timezone": "America/New_York",
                "max_clock_skew_seconds": 30
            }
        }))
        .await;
    assert!(result.is_err());
}

#[fcp_async_core::runtime::test]
async fn lifecycle_full() {
    let c = setup_connector().await;
    let h = c.handle_health().await.unwrap();
    assert_eq!(h["status"]["state"], "ready");
    assert_eq!(h["details"]["configured"], true);
    assert_eq!(h["details"]["handshaken"], true);
    assert!(h["details"]["session_id"].as_str().is_some());
}

#[fcp_async_core::runtime::test]
async fn lifecycle_handshake_before_configure_fails() {
    let mut c = CronConnector::new();
    assert!(c.handle_handshake(json!({})).await.is_err());
}

#[fcp_async_core::runtime::test]
async fn lifecycle_handshake_returns_canonical_response() {
    let mut c = CronConnector::new();
    c.handle_configure(json!({})).await.unwrap();

    let request = handshake_request_json();
    let response = c.handle_handshake(request.clone()).await.unwrap();

    assert_eq!(response["status"], "accepted");
    assert!(response["session_id"].as_str().is_some());
    assert_eq!(response["nonce"], request["nonce"]);
    assert_eq!(
        response["capabilities_granted"].as_array().unwrap().len(),
        request["capabilities_requested"].as_array().unwrap().len()
    );
    assert_eq!(response["event_caps"]["streaming"], false);
    assert!(
        response["manifest_hash"]
            .as_str()
            .unwrap()
            .starts_with("sha256:")
    );
}

#[fcp_async_core::runtime::test]
async fn lifecycle_shutdown() {
    let mut c = setup_connector().await;
    c.handle_shutdown(json!({})).await.unwrap();
    let h = c.handle_health().await.unwrap();
    assert_eq!(h["status"]["state"], "degraded");
    assert_eq!(h["status"]["reason"], "not configured");
}

#[fcp_async_core::runtime::test]
async fn lifecycle_self_check_configured() {
    let c = setup_connector().await;
    let check = c.handle_self_check().await.unwrap();
    assert_eq!(check["status"], "ok");
    assert_eq!(check["connector_id"], "fcp.cron");
}

#[fcp_async_core::runtime::test]
async fn lifecycle_self_check_unconfigured() {
    let c = CronConnector::new();
    let check = c.handle_self_check().await.unwrap();
    assert_eq!(check["status"], "degraded");
}

#[fcp_async_core::runtime::test]
async fn lifecycle_doctor_healthy() {
    let c = setup_connector().await;
    let doc = c.handle_doctor().await.unwrap();
    assert_eq!(doc["status"], "healthy");
    let checks = doc["checks"].as_array().unwrap();
    assert!(checks.iter().any(|c| c["name"] == "state_store"));
    assert!(checks.iter().any(|c| c["name"] == "clock_policy"));
}

#[fcp_async_core::runtime::test]
async fn lifecycle_doctor_unconfigured() {
    let c = CronConnector::new();
    let doc = c.handle_doctor().await.unwrap();
    assert_eq!(doc["status"], "unhealthy");
}

#[fcp_async_core::runtime::test]
async fn lifecycle_doctor_configured_not_handshaken() {
    let mut c = CronConnector::new();
    c.handle_configure(json!({})).await.unwrap();
    let doc = c.handle_doctor().await.unwrap();
    assert_eq!(doc["status"], "degraded");
}

#[fcp_async_core::runtime::test]
async fn lifecycle_introspect() {
    let c = setup_connector().await;
    let intro = c.handle_introspect().await.unwrap();
    let ops = intro["operations"].as_array().expect("operations array");
    assert!(!ops.is_empty(), "introspect should list operations");
    assert!(ops[0]["id"].is_string());
}

#[fcp_async_core::runtime::test]
async fn lifecycle_health_shows_counts() {
    let c = setup_connector().await;
    let h = c.handle_health().await.unwrap();
    assert_eq!(h["details"]["schedules"], 0);
    assert_eq!(h["details"]["executions"], 0);
    assert_eq!(h["details"]["requests"], 0);
    assert_eq!(h["details"]["errors"], 0);
}

// ==========================================================================
// Simulate tests
// ==========================================================================

#[fcp_async_core::runtime::test]
async fn simulate_known_operation() {
    let c = setup_connector().await;
    assert_eq!(
        simulate(&c, "cron.schedules.list", json!({}))
            .await
            .unwrap()["would_succeed"],
        true
    );
}

#[fcp_async_core::runtime::test]
async fn simulate_unknown_operation() {
    let c = setup_connector().await;
    assert_eq!(
        simulate(&c, "unknown.op", json!({})).await.unwrap()["would_succeed"],
        false
    );
}

#[fcp_async_core::runtime::test]
async fn simulate_validates_mutations_without_changing_state() {
    let mut c = setup_connector().await;
    let input = json!({"name":"hourly", "expression":"0 * * * *","target_operation":"op.test"});
    assert_eq!(
        simulate(&c, "cron.schedules.create", input.clone())
            .await
            .unwrap()["would_succeed"],
        true
    );
    assert_eq!(c.schedule_count(), 0);
    let schedule = invoke(
        &mut c,
        json!({"operation":"cron.schedules.create","input":input}),
    )
    .await
    .unwrap();
    for op in ["cron.schedules.delete", "cron.trigger"] {
        assert_eq!(
            simulate(&c, op, schedule.clone()).await.unwrap()["would_succeed"],
            true
        );
        assert_eq!(
            simulate(&c, op, json!({"schedule_id":"absent"}))
                .await
                .unwrap()["would_succeed"],
            false
        );
    }
    assert_eq!(c.execution_count(), 0);
}

// ==========================================================================
// Invoke: schedules.create
// ==========================================================================

#[fcp_async_core::runtime::test]
async fn invoke_create_schedule() {
    let mut c = setup_connector().await;
    let result = invoke(
        &mut c,
        json!({
            "operation": "cron.schedules.create",
            "input": {
                "name": "hourly-sync",
                "expression": "0 * * * *",
                "target_operation": "slack.channels.list"
            }
        }),
    )
    .await
    .unwrap();
    assert!(
        result["schedule_id"]
            .as_str()
            .unwrap()
            .starts_with("sched_")
    );
    assert_eq!(c.schedule_count(), 1);
}

#[fcp_async_core::runtime::test]
async fn invoke_create_schedule_with_payload() {
    let mut c = setup_connector().await;
    let result = invoke(
        &mut c,
        json!({
            "operation": "cron.schedules.create",
            "input": {
                "name": "payload-job",
                "expression": "*/5 * * * *",
                "target_operation": "slack.channels.list",
                "payload": {"channel": "general"}
            }
        }),
    )
    .await
    .unwrap();
    assert!(result["schedule_id"].as_str().is_some());
}

#[fcp_async_core::runtime::test]
async fn invoke_create_schedule_disabled() {
    let mut c = setup_connector().await;
    invoke(
        &mut c,
        json!({
                "operation": "cron.schedules.create",
            "input": {
                "name": "disabled-job",
                "expression": "0 0 * * *",
                "target_operation": "op.test",
                "enabled": false
            }
        }),
    )
    .await
    .unwrap();
    assert_eq!(c.schedule_count(), 1);
}

#[fcp_async_core::runtime::test]
async fn invoke_create_schedule_invalid_expression() {
    let mut c = setup_connector().await;
    let err = invoke(
        &mut c,
        json!({
            "operation": "cron.schedules.create",
            "input": {
                "name": "bad",
                "expression": "not valid",
                "target_operation": "op.test"
            }
        }),
    )
    .await;
    assert!(err.is_err());
}

#[fcp_async_core::runtime::test]
async fn invoke_create_schedule_duplicate_name() {
    let mut c = setup_connector().await;
    invoke(
        &mut c,
        json!({
                "operation": "cron.schedules.create",
            "input": {
                "name": "dup",
                "expression": "0 * * * *",
                "target_operation": "op.a"
            }
        }),
    )
    .await
    .unwrap();

    let err = invoke(
        &mut c,
        json!({
            "operation": "cron.schedules.create",
            "input": {
                "name": "dup",
                "expression": "0 0 * * *",
                "target_operation": "op.b"
            }
        }),
    )
    .await;
    assert!(err.is_err());
}

#[fcp_async_core::runtime::test]
async fn invoke_create_schedule_missing_name() {
    let mut c = setup_connector().await;
    let err = invoke(
        &mut c,
        json!({
            "operation": "cron.schedules.create",
            "input": {
                "expression": "0 * * * *",
                "target_operation": "op.test"
            }
        }),
    )
    .await;
    assert!(err.is_err());
}

#[fcp_async_core::runtime::test]
async fn invoke_create_schedule_missing_expression() {
    let mut c = setup_connector().await;
    let err = invoke(
        &mut c,
        json!({
            "operation": "cron.schedules.create",
            "input": {
                "name": "test",
                "target_operation": "op.test"
            }
        }),
    )
    .await;
    assert!(err.is_err());
}

#[fcp_async_core::runtime::test]
async fn invoke_create_schedule_missing_target_operation() {
    let mut c = setup_connector().await;
    let err = invoke(
        &mut c,
        json!({
            "operation": "cron.schedules.create",
            "input": {
                "name": "test",
                "expression": "0 * * * *"
            }
        }),
    )
    .await;
    assert!(err.is_err());
}

// ==========================================================================
// Invoke: schedules.list
// ==========================================================================

#[fcp_async_core::runtime::test]
async fn invoke_list_schedules_empty() {
    let mut c = setup_connector().await;
    let result = invoke(
        &mut c,
        json!({
            "operation": "cron.schedules.list",
            "input": {}
        }),
    )
    .await
    .unwrap();
    assert_eq!(result["schedules"].as_array().unwrap().len(), 0);
}

#[fcp_async_core::runtime::test]
async fn invoke_list_schedules_after_create() {
    let mut c = setup_connector().await;
    invoke(
        &mut c,
        json!({
                "operation": "cron.schedules.create",
            "input": {
                "name": "a",
                "expression": "0 * * * *",
                "target_operation": "op.a"
            }
        }),
    )
    .await
    .unwrap();
    invoke(
        &mut c,
        json!({
                "operation": "cron.schedules.create",
            "input": {
                "name": "b",
                "expression": "0 0 * * *",
                "target_operation": "op.b"
            }
        }),
    )
    .await
    .unwrap();

    let result = invoke(
        &mut c,
        json!({
            "operation": "cron.schedules.list",
            "input": {}
        }),
    )
    .await
    .unwrap();
    let schedules = result["schedules"].as_array().unwrap();
    assert_eq!(schedules.len(), 2);
    assert!(schedules.iter().any(|s| s["name"] == "a"));
    assert!(schedules.iter().any(|s| s["name"] == "b"));
}

// ==========================================================================
// Invoke: schedules.delete
// ==========================================================================

#[fcp_async_core::runtime::test]
async fn invoke_delete_schedule() {
    let mut c = setup_connector().await;
    let created = invoke(
        &mut c,
        json!({
            "operation": "cron.schedules.create",
            "input": {
                "name": "to-delete",
                "expression": "0 * * * *",
                "target_operation": "op.test"
            }
        }),
    )
    .await
    .unwrap();
    let sched_id = created["schedule_id"].as_str().unwrap();

    invoke(
        &mut c,
        json!({
                "operation": "cron.schedules.delete",
            "input": { "schedule_id": sched_id }
        }),
    )
    .await
    .unwrap();
    assert_eq!(c.schedule_count(), 0);
}

#[fcp_async_core::runtime::test]
async fn invoke_delete_schedule_not_found() {
    let mut c = setup_connector().await;
    let err = invoke(
        &mut c,
        json!({
            "operation": "cron.schedules.delete",
            "input": { "schedule_id": "nonexistent" }
        }),
    )
    .await;
    assert!(err.is_err());
}

// ==========================================================================
// Invoke: cron.trigger
// ==========================================================================

#[fcp_async_core::runtime::test]
async fn invoke_trigger() {
    let mut c = setup_connector().await;
    let created = invoke(
        &mut c,
        json!({
            "operation": "cron.schedules.create",
            "input": {
                "name": "trigger-me",
                "expression": "0 * * * *",
                "target_operation": "op.test"
            }
        }),
    )
    .await
    .unwrap();
    let sched_id = created["schedule_id"].as_str().unwrap();

    let result = invoke(
        &mut c,
        json!({
            "operation": "cron.trigger",
            "input": { "schedule_id": sched_id }
        }),
    )
    .await
    .unwrap();
    assert!(
        result["execution_id"]
            .as_str()
            .unwrap()
            .starts_with("exec_")
    );
    assert_eq!(c.execution_count(), 1);
}

#[fcp_async_core::runtime::test]
async fn invoke_trigger_nonexistent() {
    let mut c = setup_connector().await;
    let err = invoke(
        &mut c,
        json!({
            "operation": "cron.trigger",
            "input": { "schedule_id": "sched_nonexistent" }
        }),
    )
    .await;
    assert!(err.is_err());
}

#[fcp_async_core::runtime::test]
async fn invoke_trigger_multiple_times() {
    let mut c = setup_connector().await;
    let created = invoke(
        &mut c,
        json!({
            "operation": "cron.schedules.create",
            "input": {
                "name": "multi-trigger",
                "expression": "0 * * * *",
                "target_operation": "op.test"
            }
        }),
    )
    .await
    .unwrap();
    let sched_id = created["schedule_id"].as_str().unwrap();

    for _ in 0..5 {
        invoke(
            &mut c,
            json!({
                "operation": "cron.trigger",
                "input": { "schedule_id": sched_id }
            }),
        )
        .await
        .unwrap();
    }
    assert_eq!(c.execution_count(), 5);
}

// ==========================================================================
// Invoke: executions.list
// ==========================================================================

#[fcp_async_core::runtime::test]
async fn invoke_executions_list_empty() {
    let mut c = setup_connector().await;
    let result = invoke(
        &mut c,
        json!({
            "operation": "cron.executions.list",
            "input": {}
        }),
    )
    .await
    .unwrap();
    assert_eq!(result["executions"].as_array().unwrap().len(), 0);
}

#[fcp_async_core::runtime::test]
async fn invoke_executions_list_after_triggers() {
    let mut c = setup_connector().await;
    let created = invoke(
        &mut c,
        json!({
            "operation": "cron.schedules.create",
            "input": {
                "name": "test",
                "expression": "0 * * * *",
                "target_operation": "op.test"
            }
        }),
    )
    .await
    .unwrap();
    let sched_id = created["schedule_id"].as_str().unwrap();

    invoke(
        &mut c,
        json!({
                "operation": "cron.trigger",
            "input": { "schedule_id": sched_id }
        }),
    )
    .await
    .unwrap();
    invoke(
        &mut c,
        json!({
                "operation": "cron.trigger",
            "input": { "schedule_id": sched_id }
        }),
    )
    .await
    .unwrap();

    let result = invoke(
        &mut c,
        json!({
            "operation": "cron.executions.list",
            "input": {}
        }),
    )
    .await
    .unwrap();
    assert_eq!(result["executions"].as_array().unwrap().len(), 2);
}

#[fcp_async_core::runtime::test]
async fn invoke_executions_list_filter_by_schedule() {
    let mut c = setup_connector().await;

    let s1 = invoke(
        &mut c,
        json!({
            "operation": "cron.schedules.create",
            "input": {
                "name": "a",
                "expression": "0 * * * *",
                "target_operation": "op.a"
            }
        }),
    )
    .await
    .unwrap();
    let s2 = invoke(
        &mut c,
        json!({
            "operation": "cron.schedules.create",
            "input": {
                "name": "b",
                "expression": "0 0 * * *",
                "target_operation": "op.b"
            }
        }),
    )
    .await
    .unwrap();

    let sid1 = s1["schedule_id"].as_str().unwrap();
    let sid2 = s2["schedule_id"].as_str().unwrap();

    invoke(
        &mut c,
        json!({
                "operation": "cron.trigger",
            "input": { "schedule_id": sid1 }
        }),
    )
    .await
    .unwrap();
    invoke(
        &mut c,
        json!({
                "operation": "cron.trigger",
            "input": { "schedule_id": sid1 }
        }),
    )
    .await
    .unwrap();
    invoke(
        &mut c,
        json!({
                "operation": "cron.trigger",
            "input": { "schedule_id": sid2 }
        }),
    )
    .await
    .unwrap();

    let filtered = invoke(
        &mut c,
        json!({
            "operation": "cron.executions.list",
            "input": { "schedule_id": sid1 }
        }),
    )
    .await
    .unwrap();
    assert_eq!(filtered["executions"].as_array().unwrap().len(), 2);

    let filtered2 = invoke(
        &mut c,
        json!({
            "operation": "cron.executions.list",
            "input": { "schedule_id": sid2 }
        }),
    )
    .await
    .unwrap();
    assert_eq!(filtered2["executions"].as_array().unwrap().len(), 1);
}

#[fcp_async_core::runtime::test]
async fn invoke_executions_list_with_limit() {
    let mut c = setup_connector().await;
    let created = invoke(
        &mut c,
        json!({
            "operation": "cron.schedules.create",
            "input": {
                "name": "test",
                "expression": "0 * * * *",
                "target_operation": "op.test"
            }
        }),
    )
    .await
    .unwrap();
    let sched_id = created["schedule_id"].as_str().unwrap();

    for _ in 0..10 {
        invoke(
            &mut c,
            json!({
                "operation": "cron.trigger",
                "input": { "schedule_id": sched_id }
            }),
        )
        .await
        .unwrap();
    }

    let result = invoke(
        &mut c,
        json!({
            "operation": "cron.executions.list",
            "input": { "limit": 3 }
        }),
    )
    .await
    .unwrap();
    assert_eq!(result["executions"].as_array().unwrap().len(), 3);
}

// ==========================================================================
// Invoke: unknown operation
// ==========================================================================

#[fcp_async_core::runtime::test]
async fn invoke_unknown_operation() {
    let mut c = setup_connector().await;
    let err = invoke(
        &mut c,
        json!({
            "operation": "unknown.op",
            "input": {}
        }),
    )
    .await;
    assert!(err.is_err());
}

#[fcp_async_core::runtime::test]
async fn invoke_missing_operation_id() {
    let mut c = setup_connector().await;
    let err = c.handle_invoke(json!({"input": {}})).await;
    assert!(err.is_err());
}

// ==========================================================================
// Invoke: not ready
// ==========================================================================

#[fcp_async_core::runtime::test]
async fn invoke_before_configure_fails() {
    let mut c = CronConnector::new();
    let err = invoke(
        &mut c,
        json!({
            "operation": "cron.schedules.list",
            "input": {}
        }),
    )
    .await;
    assert!(err.is_err());
}

#[fcp_async_core::runtime::test]
async fn invoke_after_configure_but_before_handshake_fails() {
    let mut c = CronConnector::new();
    c.handle_configure(json!({})).await.unwrap();
    let err = invoke(
        &mut c,
        json!({
            "operation": "cron.schedules.list",
            "input": {}
        }),
    )
    .await;
    assert!(err.is_err());
}

// ==========================================================================
// End-to-end workflow
// ==========================================================================

#[fcp_async_core::runtime::test]
async fn e2e_create_trigger_list_delete() {
    let mut c = setup_connector().await;

    // Create a schedule
    let created = invoke(
        &mut c,
        json!({
            "operation": "cron.schedules.create",
            "input": {
                "name": "e2e-test",
                "expression": "0 * * * *",
                "target_operation": "op.test",
                "payload": {"key": "value"}
            }
        }),
    )
    .await
    .unwrap();
    let sched_id = created["schedule_id"].as_str().unwrap();

    // List schedules
    let list = invoke(
        &mut c,
        json!({
            "operation": "cron.schedules.list",
            "input": {}
        }),
    )
    .await
    .unwrap();
    assert_eq!(list["schedules"].as_array().unwrap().len(), 1);

    // Trigger the schedule
    let triggered = invoke(
        &mut c,
        json!({
            "operation": "cron.trigger",
            "input": { "schedule_id": sched_id }
        }),
    )
    .await
    .unwrap();
    let exec_id = triggered["execution_id"].as_str().unwrap();
    assert!(exec_id.starts_with("exec_"));

    // List executions
    let execs = invoke(
        &mut c,
        json!({
            "operation": "cron.executions.list",
            "input": { "schedule_id": sched_id }
        }),
    )
    .await
    .unwrap();
    let exec_list = execs["executions"].as_array().unwrap();
    assert_eq!(exec_list.len(), 1);
    assert_eq!(exec_list[0]["status"], "triggered");
    assert_eq!(exec_list[0]["schedule_id"], sched_id);

    // Delete the schedule
    invoke(
        &mut c,
        json!({
                "operation": "cron.schedules.delete",
            "input": { "schedule_id": sched_id }
        }),
    )
    .await
    .unwrap();
    assert_eq!(c.schedule_count(), 0);

    // Executions persist after schedule delete
    let execs_after = invoke(
        &mut c,
        json!({
            "operation": "cron.executions.list",
            "input": {}
        }),
    )
    .await
    .unwrap();
    assert_eq!(execs_after["executions"].as_array().unwrap().len(), 1);
}

#[fcp_async_core::runtime::test]
async fn e2e_shutdown_clears_state_flags() {
    let mut c = setup_connector().await;

    // Create and trigger
    invoke(
        &mut c,
        json!({
                "operation": "cron.schedules.create",
            "input": {
                "name": "shutdown-test",
                "expression": "0 * * * *",
                "target_operation": "op.test"
            }
        }),
    )
    .await
    .unwrap();

    // Shutdown
    c.handle_shutdown(json!({})).await.unwrap();

    // Should not be able to invoke
    let err = invoke(
        &mut c,
        json!({
            "operation": "cron.schedules.list",
            "input": {}
        }),
    )
    .await;
    assert!(err.is_err());
}

#[fcp_async_core::runtime::test]
async fn e2e_reconfigure_after_shutdown() {
    let mut c = setup_connector().await;

    // Create schedule
    invoke(
        &mut c,
        json!({
                "operation": "cron.schedules.create",
            "input": {
                "name": "test",
                "expression": "0 * * * *",
                "target_operation": "op.test"
            }
        }),
    )
    .await
    .unwrap();

    // Shutdown
    c.handle_shutdown(json!({})).await.unwrap();

    // Reconfigure
    c.handle_configure(json!({})).await.unwrap();
    c.handle_handshake(handshake_request_json()).await.unwrap();

    // Should work again, but schedules from before shutdown still present in memory
    let list = invoke(
        &mut c,
        json!({
            "operation": "cron.schedules.list",
            "input": {}
        }),
    )
    .await
    .unwrap();
    // Schedules persist through shutdown (in-memory state not cleared)
    assert_eq!(list["schedules"].as_array().unwrap().len(), 1);
}

#[fcp_async_core::runtime::test]
async fn health_counts_increment() {
    let mut c = setup_connector().await;

    // Create a schedule
    invoke(
        &mut c,
        json!({
                "operation": "cron.schedules.create",
            "input": {
                "name": "counter-test",
                "expression": "0 * * * *",
                "target_operation": "op.test"
            }
        }),
    )
    .await
    .unwrap();

    let h = c.handle_health().await.unwrap();
    assert_eq!(h["details"]["schedules"], 1);
    assert_eq!(h["details"]["requests"], 1);
}

#[fcp_async_core::runtime::test]
async fn unsigned_stale_and_cross_scope_requests_preserve_the_catalog() {
    let mut c = setup_connector().await;
    let input = json!({"name":"hourly","expression":"0 * * * *","target_operation":"op.test"});
    let operation = "cron.schedules.create";
    let req = signed(
        c.instance_id().as_str(),
        operation,
        input.clone(),
        CapabilityConstraints::default(),
    );
    assert!(
        c.handle_invoke(json!({"operation_id":operation, "input":input}))
            .await
            .is_err()
    );
    let mut wrong_operation = req.clone();
    wrong_operation["operation"] = json!("cron.schedules.list");
    assert!(c.handle_invoke(wrong_operation).await.is_err());
    let mut wrong_zone = req.clone();
    wrong_zone["zone_id"] = json!("z:private");
    assert!(c.handle_invoke(wrong_zone).await.is_err());
    let restricted = signed(
        c.instance_id().as_str(),
        operation,
        input.clone(),
        CapabilityConstraints {
            resource_allow: vec!["cron:schedule:some-other-id".into()],
            ..Default::default()
        },
    );
    assert!(c.handle_invoke(restricted).await.is_err());
    assert!(c.handle_handshake(json!({})).await.is_err());
    assert!(c.handle_invoke(req.clone()).await.is_err());
    c.handle_handshake(handshake_request_json()).await.unwrap();
    assert!(c.handle_invoke(req).await.is_err());
    assert_eq!(c.schedule_count(), 0);
}

#[fcp_async_core::runtime::test]
async fn singleton_fence_and_signed_usage_apply_to_typed_and_wire_invokes() {
    use fcp_core::FcpConnector;
    let mut c = setup_connector().await;
    let mut read = signed(
        c.instance_id().as_str(),
        "cron.schedules.list",
        json!({}),
        CapabilityConstraints {
            max_calls: Some(1),
            ..Default::default()
        },
    );
    read["lease_seq"] = json!(2);
    let mut preview = read.clone();
    preview["type"] = json!("simulate");
    assert_eq!(
        c.handle_simulate(preview).await.unwrap()["would_succeed"],
        true
    );
    let typed = c
        .invoke(serde_json::from_value(read.clone()).unwrap())
        .await
        .unwrap();
    assert_eq!(json!(typed.id), read["id"]);
    assert!(c.handle_invoke(read).await.is_err());
    let mut write = signed(
        c.instance_id().as_str(),
        "cron.schedules.create",
        json!({"name":"hourly","expression":"0 * * * *","target_operation":"op.test"}),
        CapabilityConstraints::default(),
    );
    assert!(c.handle_invoke(write.clone()).await.is_err());
    assert_eq!(c.schedule_count(), 0);
    write["lease_seq"] = json!(2);
    let typed = c
        .invoke(serde_json::from_value(write).unwrap())
        .await
        .unwrap();
    assert!(typed.result.unwrap()["schedule_id"].is_string());
    assert_eq!(c.schedule_count(), 1);
}

#[test]
fn native_stdio_authenticates_a_create_and_returns_its_correlated_payload() {
    use std::io::{BufRead, BufReader, Write};
    use std::process::{Command, Stdio};

    let mut child = Command::new(env!("CARGO_BIN_EXE_fcp-cron"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn native cron");
    let mut input = child.stdin.take().unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap());
    let mut exchange = |id: u32, method: &str, params: Value| {
        writeln!(
            input,
            "{}",
            json!({"jsonrpc":"2.0","id":id,"method":method,"params":params})
        )
        .unwrap();
        input.flush().unwrap();
        let mut line = String::new();
        assert!(output.read_line(&mut line).unwrap() > 0);
        let reply: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(reply["id"], id);
        reply
    };
    assert!(exchange(1, "configure", json!({}))["result"].is_object());
    let session = exchange(2, "handshake", handshake_request_json());
    assert_eq!(session["result"]["connector_id"], "fcp.cron");
    let health = exchange(6, "health", json!({}));
    let details = &health["result"]["details"];
    assert_eq!(health["result"]["status"]["state"], "ready");
    assert_eq!(details["configured"], true);
    assert_eq!(details["handshaken"], true);
    assert_eq!(details["instance_id"], session["result"]["instance_id"]);
    let instance = details["instance_id"].as_str().unwrap();
    let schedule = json!({"name":"hourly","expression":"0 * * * *","target_operation":"op.test"});
    assert!(
        exchange(
            3,
            "invoke",
            json!({"operation_id":"cron.schedules.create","input":schedule})
        )["error"]
            .is_object()
    );
    let create = signed(
        instance,
        "cron.schedules.create",
        schedule,
        CapabilityConstraints::default(),
    );
    let reply = exchange(4, "invoke", create.clone());
    assert_eq!(reply["result"]["id"], create["id"]);
    assert!(reply["result"]["result"]["schedule_id"].is_string());
    let list = signed(
        instance,
        "cron.schedules.list",
        json!({}),
        CapabilityConstraints::default(),
    );
    let reply = exchange(5, "invoke", list);
    assert_eq!(
        reply["result"]["result"]["schedules"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let shutdown = exchange(7, "shutdown", json!({
        "type": "shutdown", "drain": true, "deadline_ms": 1_000, "reason": "test complete"
    }));
    assert_eq!(shutdown["result"]["status"], "shutdown_accepted");
    assert_eq!(shutdown["result"]["quiescent"], true);
    // Successful drain flushes its reply and exits even with stdin still open.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert!(status.success());
            break;
        }
        if std::time::Instant::now() >= deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("cron did not exit after acknowledging shutdown");
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    drop(input);
}

#[fcp_async_core::runtime::test]
async fn unsuccessful_response_settlement_does_not_publish_a_schedule() {
    let mut connector = setup_connector().await;
    let constraints = CapabilityConstraints {
        max_bytes: Some(20_000),
        ..Default::default()
    };
    let mut request = signed(
        connector.instance_id().as_str(),
        "cron.schedules.create",
        json!({"name":"hourly", "expression":"0 * * * *", "target_operation":"op.test"}),
        constraints,
    );
    // Leave a positive reservation too small for the correlated response.
    request["id"] = json!("x");
    let typed: fcp_core::InvokeRequest = serde_json::from_value(request.clone()).unwrap();
    let length = serde_json::to_vec(&typed).unwrap().len();
    request["id"] = json!("x".repeat(20_000 - length - 20));
    assert!(connector.handle_invoke(request).await.is_err());
    assert_eq!(connector.schedule_count(), 0);
}

#[fcp_async_core::runtime::test]
async fn occurrence_queries_bind_the_resource_and_page_utc_times_without_triggering() {
    let mut c = setup_connector().await;
    let op = "cron.schedules.occurrences";
    for enabled in [true, false] {
        let created = invoke(&mut c, json!({
            "operation": "cron.schedules.create",
            "input": {"name": format!("daily-{enabled}"), "expression": "0 9 * * MON-FRI",
                "target_operation": "op.test", "enabled": enabled}
        })).await.unwrap();
        let id = created["schedule_id"].as_str().unwrap();
        let query = json!({"schedule_id": id, "after": "2026-01-01T09:00:00Z",
            "through": "2026-01-05T10:00:00+01:00", "limit": 1});
        assert_eq!(simulate(&c, op, query.clone()).await.unwrap()["would_succeed"], true);
        let scoped = |scope: String| CapabilityConstraints {
            resource_allow: vec![scope],
            ..Default::default()
        };
        let denied = signed(c.instance_id().as_str(), op, query.clone(), scoped("cron:schedule:other".into()));
        assert!(c.handle_invoke(denied).await.is_err());
        let allowed = signed(c.instance_id().as_str(), op, query.clone(), scoped(format!("cron:schedule:{id}")));
        let page: InvokeResponse = serde_json::from_value(c.handle_invoke(allowed).await.unwrap()).unwrap();
        let result = page.result.unwrap();
        assert_eq!(result["schedule_id"], id);
        assert_eq!(result["enabled"], enabled);
        if enabled {
            assert_eq!(result["occurrences"], json!(["2026-01-02T09:00:00Z"]));
            let mut next = query.clone();
            next["after"] = result["occurrences"][0].clone();
            let next_page = invoke(&mut c, json!({"operation": op, "input": next})).await.unwrap();
            assert_eq!(next_page["occurrences"], json!(["2026-01-05T09:00:00Z"]));
        } else {
            assert_eq!(result["occurrences"], json!([]));
        }
        for (key, bad) in [("limit", json!(0)), ("through", json!("2025-12-31T00:00:00Z")),
            ("after", json!("not a timestamp"))] {
            let mut invalid = query.clone();
            invalid[key] = bad;
            assert!(invoke(&mut c, json!({"operation": op, "input": invalid})).await.is_err());
        }
    }
    assert_eq!(c.execution_count(), 0);
}
