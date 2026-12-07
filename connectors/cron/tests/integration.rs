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
use fcp_core::{
    CONNECTOR_HANDOFF_DEPLOYMENT_DIGEST_ENV, CONNECTOR_HANDOFF_RESTORE_ID_ENV,
    CapabilityConstraints, CapabilityToken, ConnectorCheckpoint, ConnectorCheckpointBinding,
    ConnectorCheckpointRequest, ConnectorId, ConnectorRestoreReceipt, ConnectorRestoreRequest,
    FcpResult, InstanceId, InvokeResponse, ObjectId, ZoneId,
};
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

#[fcp_async_core::runtime::test]
async fn update_schedule_preserves_identity_and_refuses_stale_or_unscoped_edits() {
    let mut connector = setup_connector().await;
    let created = invoke(
        &mut connector,
        json!({"operation":"cron.schedules.create","input":{
            "name":"morning","expression":"0 8 * * *","target_operation":"example.read",
            "payload":{"version":1}
        }}),
    )
    .await
    .unwrap();
    let id = created["schedule_id"].as_str().unwrap();
    let list = json!({"operation":"cron.schedules.list","input":{}});
    let original = invoke(&mut connector, list.clone()).await.unwrap();
    let trigger = json!({"operation":"cron.trigger","input":{"schedule_id":id}});
    invoke(&mut connector, trigger).await.unwrap();

    let op = "cron.schedules.update";
    let edit = json!({"schedule_id":id,"expected_revision":0,"changes":{
        "name":"evening","expression":"0 18 * * *","payload":null,"enabled":false
    }});
    let wrong = signed(
        connector.instance_id().as_str(),
        op,
        edit.clone(),
        CapabilityConstraints {
            resource_allow: vec!["cron:schedule:other".into()],
            ..Default::default()
        },
    );
    assert!(connector.handle_invoke(wrong).await.is_err());
    let scoped = signed(
        connector.instance_id().as_str(),
        op,
        edit.clone(),
        CapabilityConstraints {
            resource_allow: vec![format!("cron:schedule:{id}")],
            ..Default::default()
        },
    );
    let result = connector.handle_invoke(scoped).await.unwrap();
    assert_eq!(result["result"], json!({"schedule_id":id,"revision":1}));
    assert!(
        invoke(&mut connector, json!({"operation":op,"input":edit}))
            .await
            .is_err()
    );
    for changes in [
        json!({}),
        json!({"expression":"invalid"}),
        json!({"id":"wrong"}),
    ] {
        let request = json!({"schedule_id":id,"expected_revision":1,"changes":changes});
        assert!(
            invoke(&mut connector, json!({"operation":op,"input":request}))
                .await
                .is_err()
        );
    }
    let after = invoke(&mut connector, list).await.unwrap();
    let schedule = &after["schedules"][0];
    assert_eq!(schedule["id"], id);
    assert_eq!(
        schedule["created_at"],
        original["schedules"][0]["created_at"]
    );
    assert_eq!(schedule["revision"], 1);
    assert_eq!(schedule["target_operation"], "example.read");
    assert_eq!(schedule["expression"], "0 18 * * *");
    assert_eq!(schedule["enabled"], false);
    assert!(schedule.get("payload").is_none());
    let history = invoke(
        &mut connector,
        json!({"operation":"cron.executions.list","input":{"schedule_id":id}}),
    )
    .await
    .unwrap();
    assert_eq!(history["executions"].as_array().unwrap().len(), 1);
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

struct NativeCron {
    child: std::process::Child,
    input: std::process::ChildStdin,
    replies: std::sync::mpsc::Receiver<std::io::Result<String>>,
    reader: Option<std::thread::JoinHandle<()>>,
    next_id: u32,
}

impl NativeCron {
    fn spawn(root: Option<&std::path::Path>) -> Self {
        Self::spawn_with_handoff(root, None, None)
    }

    fn spawn_with_handoff(
        root: Option<&std::path::Path>,
        deployment: Option<&str>,
        restore_id: Option<ObjectId>,
    ) -> Self {
        use std::io::{BufRead, BufReader};
        use std::process::{Command, Stdio};
        let mut command = Command::new(env!("CARGO_BIN_EXE_fcp-cron"));
        command
            .env_remove(CONNECTOR_HANDOFF_DEPLOYMENT_DIGEST_ENV)
            .env_remove(CONNECTOR_HANDOFF_RESTORE_ID_ENV)
            .env("RUST_LOG", "off");
        if let Some(deployment) = deployment {
            command.env(CONNECTOR_HANDOFF_DEPLOYMENT_DIGEST_ENV, deployment);
        }
        if let Some(restore_id) = restore_id {
            command.env(CONNECTOR_HANDOFF_RESTORE_ID_ENV, restore_id.to_string());
        }
        if let Some(root) = root {
            command.env("FCP_CONNECTOR_STATE", root);
        } else {
            command.env_remove("FCP_CONNECTOR_STATE");
        }
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("spawn native cron");
        let input = child.stdin.take().unwrap();
        let output = BufReader::new(child.stdout.take().unwrap());
        let (send, replies) = std::sync::mpsc::channel();
        let reader = std::thread::spawn(move || {
            for line in output.lines() {
                if send.send(line).is_err() {
                    break;
                }
            }
        });
        Self {
            child,
            input,
            replies,
            reader: Some(reader),
            next_id: 1,
        }
    }

    fn exchange(&mut self, method: &str, params: Value) -> Value {
        use std::io::Write;
        let id = self.next_id;
        self.next_id += 1;
        writeln!(
            self.input,
            "{}",
            json!({
                "jsonrpc": "2.0", "id": id, "method": method, "params": params,
            })
        )
        .unwrap();
        self.input.flush().unwrap();
        let line = self
            .replies
            .recv_timeout(std::time::Duration::from_secs(15))
            .unwrap_or_else(|error| panic!("{method} reply unavailable: {error}"))
            .unwrap();
        let reply: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(reply["id"], id);
        reply
    }

    fn ready(&mut self, config: Value) -> String {
        let configured = self.exchange("configure", config);
        assert!(configured["result"].is_object(), "{configured}");
        self.exchange("handshake", handshake_request_json())["result"]["instance_id"]
            .as_str()
            .expect("handshaken instance")
            .to_owned()
    }

    fn invoke(
        &mut self,
        instance: &str,
        lease: u64,
        op: &str,
        input: Value,
    ) -> Result<Value, Value> {
        let mut request = signed(instance, op, input, CapabilityConstraints::default());
        request["lease_seq"] = json!(lease);
        let reply = self.exchange("invoke", request.clone());
        if let Some(error) = reply.get("error").filter(|error| !error.is_null()) {
            return Err(error.clone());
        }
        assert_eq!(reply["result"]["id"], request["id"]);
        Ok(reply["result"]["result"].clone())
    }

    fn shutdown(&mut self) {
        let reply = self.exchange(
            "shutdown",
            json!({
                "type": "shutdown", "drain": true, "deadline_ms": 1_000, "reason": "test complete",
            }),
        );
        assert_eq!(reply["result"]["status"], "shutdown_accepted");
        assert_eq!(reply["result"]["quiescent"], true);
        // The connector must exit even while the caller's stdin remains open.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                assert!(status.success());
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "cron did not exit after drain"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        self.reader.take().unwrap().join().unwrap();
    }
}

impl Drop for NativeCron {
    fn drop(&mut self) {
        // Also reap a child when a test fails or deliberately skips shutdown.
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }
}

#[test]
fn native_stdio_authenticates_a_create_and_returns_its_correlated_payload() {
    let mut process = NativeCron::spawn(None);
    assert!(process.exchange("configure", json!({}))["result"].is_object());
    let session = process.exchange("handshake", handshake_request_json());
    assert_eq!(session["result"]["connector_id"], "fcp.cron");
    let health = process.exchange("health", json!({}));
    let details = &health["result"]["details"];
    assert_eq!(health["result"]["status"]["state"], "ready");
    assert_eq!(details["configured"], true);
    assert_eq!(details["handshaken"], true);
    assert_eq!(details["instance_id"], session["result"]["instance_id"]);
    let instance = details["instance_id"].as_str().unwrap();
    let schedule = json!({"name":"hourly","expression":"0 * * * *","target_operation":"op.test"});
    assert!(
        process.exchange(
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
    let reply = process.exchange("invoke", create.clone());
    assert_eq!(reply["result"]["id"], create["id"]);
    assert!(reply["result"]["result"]["schedule_id"].is_string());
    let list = signed(
        instance,
        "cron.schedules.list",
        json!({}),
        CapabilityConstraints::default(),
    );
    let reply = process.exchange("invoke", list);
    assert_eq!(
        reply["result"]["result"]["schedules"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    process.shutdown();
}

fn unsettled_create(instance: &str, lease: u64) -> Value {
    const LIMIT: usize = 20_000;
    let constraints = CapabilityConstraints {
        max_bytes: Some(LIMIT as u64),
        ..Default::default()
    };
    let mut request = signed(
        instance,
        "cron.schedules.create",
        json!({
            "name":"unsettled", "expression":"0 * * * *", "target_operation":"op.test",
            "payload": {"padding": ""},
        }),
        constraints,
    );
    request["lease_seq"] = json!(lease);
    request["id"] = json!("x");

    // The SDK admits a reservation that fits the minimum correlated response.
    // Pad only the request body: the real schedule ID and resource URIs make
    // the create response larger than this reservation at settlement.
    let typed: fcp_core::InvokeRequest = serde_json::from_value(request.clone()).unwrap();
    let minimum = InvokeResponse::ok(typed.id.clone(), json!(0));
    let response_bytes = serde_json::to_vec(&minimum).unwrap().len();
    let request_bytes = serde_json::to_vec(&typed).unwrap().len();
    request["input"]["payload"]["padding"] =
        json!("x".repeat(LIMIT - response_bytes - request_bytes));
    let padded: fcp_core::InvokeRequest = serde_json::from_value(request.clone()).unwrap();
    assert_eq!(
        serde_json::to_vec(&padded).unwrap().len() + response_bytes,
        LIMIT
    );
    request
}

#[fcp_async_core::runtime::test]
async fn unsuccessful_response_settlement_does_not_publish_a_schedule() {
    let mut connector = setup_connector().await;
    let request = unsettled_create(connector.instance_id().as_str(), 1);
    assert!(connector.handle_invoke(request).await.is_err());
    assert_eq!(connector.schedule_count(), 0);
}

fn sqlite_config(max_schedules: usize, max_executions: usize) -> Value {
    json!({"state_store": {
        "backend": "sqlite",
        "persist_to_disk": true,
        "max_schedules": max_schedules,
        "max_executions": max_executions,
    }})
}

fn private_state_dir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    dir
}

fn schedule_input(name: &str) -> Value {
    json!({
        "name": name, "expression": "*/5 * * * *", "target_operation": "op.test",
        "payload": {"queue": "work", "batch": 7},
    })
}

#[test]
fn native_sqlite_recovers_after_abrupt_exit_and_excludes_a_second_writer() {
    let root = private_state_dir();
    let config = sqlite_config(3, 2);
    let mut owner = NativeCron::spawn(Some(root.path()));
    let first = owner.ready(config.clone());
    let schedule = owner
        .invoke(&first, 7, "cron.schedules.create", schedule_input("daily"))
        .unwrap();
    let target = json!({"schedule_id": schedule["schedule_id"]});
    for _ in 0..3 {
        owner
            .invoke(&first, 7, "cron.trigger", target.clone())
            .unwrap();
    }
    let schedules = owner
        .invoke(&first, 7, "cron.schedules.list", json!({}))
        .unwrap();
    // Only this read advances the lease. The successor must honor it too.
    let history = owner
        .invoke(&first, 91, "cron.executions.list", target.clone())
        .unwrap();
    assert_eq!(history["executions"].as_array().unwrap().len(), 2);
    assert_eq!(
        schedules["schedules"][0]["payload"],
        json!({"queue":"work","batch":7})
    );

    let mut successor = NativeCron::spawn(Some(root.path()));
    assert!(successor.exchange("configure", config.clone())["error"].is_object());
    drop(owner); // Kill and reap without sending the shutdown RPC.
    let second = successor.ready(config.clone());
    assert_ne!(second, first);
    assert!(
        successor
            .invoke(&second, 90, "cron.schedules.delete", target.clone())
            .is_err()
    );
    assert_eq!(
        successor
            .invoke(&second, 91, "cron.schedules.list", json!({}))
            .unwrap(),
        schedules
    );
    assert_eq!(
        successor
            .invoke(&second, 91, "cron.executions.list", target.clone())
            .unwrap(),
        history
    );
    successor
        .invoke(&second, 92, "cron.schedules.delete", target.clone())
        .unwrap();
    successor.shutdown();

    let mut reopened = NativeCron::spawn(Some(root.path()));
    let third = reopened.ready(config);
    assert_eq!(
        reopened
            .invoke(&third, 92, "cron.schedules.list", json!({}))
            .unwrap()["schedules"],
        json!([])
    );
    assert_eq!(
        reopened
            .invoke(&third, 92, "cron.executions.list", target)
            .unwrap(),
        history
    );
}

#[test]
fn native_sqlite_refused_settlement_and_reconfiguration_preserve_committed_state() {
    let root = private_state_dir();
    let config = sqlite_config(3, 3);
    let mut owner = NativeCron::spawn(Some(root.path()));
    let first = owner.ready(config.clone());
    let created = owner
        .invoke(&first, 1, "cron.schedules.create", schedule_input("one"))
        .unwrap();
    let target = json!({"schedule_id": created["schedule_id"]});
    for _ in 0..3 {
        owner
            .invoke(&first, 1, "cron.trigger", target.clone())
            .unwrap();
    }
    let history = owner
        .invoke(&first, 1, "cron.executions.list", json!({}))
        .unwrap();
    owner
        .invoke(&first, 1, "cron.schedules.create", schedule_input("two"))
        .unwrap();
    let schedules = owner
        .invoke(&first, 1, "cron.schedules.list", json!({}))
        .unwrap();
    assert_eq!(schedules["schedules"].as_array().unwrap().len(), 2);
    assert_eq!(history["executions"].as_array().unwrap().len(), 3);
    let first_page = owner
        .invoke(&first, 1, "cron.schedules.list", json!({"limit":1}))
        .unwrap();
    assert_eq!(first_page["next_cursor"], schedules["schedules"][0]["id"]);
    // Admission of a newer writer fences the old one even when settlement
    // refuses the response; the proposed third schedule must never appear.
    let unpaid = unsettled_create(&first, 29);
    assert!(owner.exchange("invoke", unpaid)["error"].is_object());
    // This would trim history if the invalid schedule limit were partially applied.
    assert!(owner.exchange("configure", sqlite_config(1, 1))["error"].is_object());
    drop(owner);

    let mut reopened = NativeCron::spawn(Some(root.path()));
    let second = reopened.ready(config.clone());
    assert!(
        reopened
            .invoke(&second, 28, "cron.trigger", target)
            .is_err()
    );
    let resumed = reopened
        .invoke(
            &second,
            29,
            "cron.schedules.list",
            json!({
                "cursor": first_page["next_cursor"], "limit": 1,
            }),
        )
        .unwrap();
    assert_eq!(resumed, json!({"schedules": [schedules["schedules"][1]]}));
    assert_eq!(
        reopened
            .invoke(&second, 29, "cron.schedules.list", json!({}))
            .unwrap(),
        schedules
    );
    assert_eq!(
        reopened
            .invoke(&second, 29, "cron.executions.list", json!({}))
            .unwrap(),
        history
    );
    let third = reopened.ready(sqlite_config(3, 1));
    assert_ne!(third, second);
    drop(reopened);
    let mut trimmed = NativeCron::spawn(Some(root.path()));
    let fourth = trimmed.ready(config);
    let retained = trimmed
        .invoke(&fourth, 29, "cron.executions.list", json!({}))
        .unwrap();
    assert_eq!(retained["executions"], json!([history["executions"][0]]));
}

#[test]
fn native_sqlite_requires_a_usable_state_root_while_default_memory_remains_ephemeral() {
    let mut memory = NativeCron::spawn(None);
    assert!(memory.exchange("configure", sqlite_config(2, 2))["error"].is_object());
    let first = memory.ready(json!({}));
    memory
        .invoke(
            &first,
            7,
            "cron.schedules.create",
            schedule_input("ephemeral"),
        )
        .unwrap();
    drop(memory);
    let mut replacement = NativeCron::spawn(None);
    let second = replacement.ready(json!({}));
    assert_eq!(
        replacement
            .invoke(&second, 1, "cron.schedules.list", json!({}))
            .unwrap()["schedules"],
        json!([])
    );

    let root = private_state_dir();
    let path = root.path().join("cron.sqlite3");
    let original = b"not a SQLite database";
    std::fs::write(&path, original).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let mut rejected = NativeCron::spawn(Some(root.path()));
    assert!(rejected.exchange("configure", sqlite_config(2, 2))["error"].is_object());
    assert!(rejected.exchange("handshake", handshake_request_json())["error"].is_object());
    assert_eq!(std::fs::read(path).unwrap().as_slice(), original);
}

const NATIVE_DEPLOYMENT: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

fn native_checkpoint_request(instance: &str) -> ConnectorCheckpointRequest {
    ConnectorCheckpointRequest {
        binding: ConnectorCheckpointBinding {
            connector_id: ConnectorId::from_static("fcp.cron"),
            zone_id: ZoneId::work(),
            deployment_digest: NATIVE_DEPLOYMENT.to_owned(),
        },
        custody_id: Uuid::new_v4(),
        source_instance_id: instance.parse().unwrap(),
        deadline_ms: 30_000,
    }
}

fn native_checkpoint(
    process: &mut NativeCron,
    request: &ConnectorCheckpointRequest,
) -> ConnectorCheckpoint {
    let reply = process.exchange("checkpoint", json!(request));
    assert!(reply.get("error").is_none(), "{reply}");
    let checkpoint = ConnectorCheckpoint::from_value(reply["result"].clone()).unwrap();
    checkpoint.validate_for(request).unwrap();
    assert_eq!(checkpoint.state_schema, "fcp.cron.sqlite.v1");
    checkpoint
}

#[test]
fn native_checkpoint_handoff_keeps_catalog_history_and_requires_fresh_authority() {
    let root = private_state_dir();
    let config = sqlite_config(4, 2);
    let mut source =
        NativeCron::spawn_with_handoff(Some(root.path()), Some(NATIVE_DEPLOYMENT), None);
    let source_instance = source.ready(config.clone());
    let mut input = schedule_input("private-checkpoint-schedule");
    input["payload"] = json!({"private": "payload-stays-in-local-sqlite"});
    let created = source
        .invoke(&source_instance, 7, "cron.schedules.create", input)
        .unwrap();
    source
        .invoke(
            &source_instance,
            7,
            "cron.schedules.create",
            schedule_input("second-schedule"),
        )
        .unwrap();
    let schedule = json!({"schedule_id": created["schedule_id"]});
    for _ in 0..3 {
        source
            .invoke(&source_instance, 7, "cron.trigger", schedule.clone())
            .unwrap();
    }
    let schedules = source
        .invoke(&source_instance, 7, "cron.schedules.list", json!({}))
        .unwrap();
    let page = source
        .invoke(
            &source_instance,
            7,
            "cron.schedules.list",
            json!({"limit": 1}),
        )
        .unwrap();
    let history = source
        .invoke(&source_instance, 91, "cron.executions.list", json!({}))
        .unwrap();
    assert_eq!(history["executions"].as_array().unwrap().len(), 2);
    let mut old_read = signed(
        &source_instance,
        "cron.schedules.list",
        json!({}),
        CapabilityConstraints::default(),
    );
    old_read["lease_seq"] = json!(91);
    assert_eq!(
        source.exchange("invoke", old_read.clone())["result"]["status"],
        "ok"
    );

    let request = native_checkpoint_request(&source_instance);
    let checkpoint = native_checkpoint(&mut source, &request);
    let wire = serde_json::to_string(&checkpoint).unwrap();
    for private in [
        "private-checkpoint-schedule",
        "payload-stays-in-local-sqlite",
    ] {
        assert!(!wire.contains(private), "checkpoint exposed catalog data");
    }
    assert!(!wire.contains(root.path().to_str().unwrap()));
    assert_eq!(
        source.exchange("health", json!({}))["result"]["details"]["native_checkpoint"],
        "quiesced",
    );
    let mut retry = request.clone();
    retry.deadline_ms = 10_000;
    assert_eq!(native_checkpoint(&mut source, &retry), checkpoint);
    let mut other_custody = request.clone();
    other_custody.custody_id = Uuid::new_v4();
    assert!(source.exchange("checkpoint", json!(other_custody))["error"].is_object());
    assert!(source.exchange("invoke", old_read.clone())["error"].is_object());
    let mut simulation = old_read.clone();
    simulation["type"] = json!("simulate");
    assert_eq!(
        source.exchange("simulate", simulation)["result"]["would_succeed"],
        false
    );
    assert!(source.exchange("configure", config.clone())["error"].is_object());
    assert!(source.exchange("handshake", handshake_request_json())["error"].is_object());
    assert_eq!(native_checkpoint(&mut source, &request), checkpoint);

    // Quiescence retains the source writer lock until the exact child exits.
    let mut contender = NativeCron::spawn_with_handoff(
        Some(root.path()),
        Some(NATIVE_DEPLOYMENT),
        Some(checkpoint.checkpoint_id),
    );
    assert!(contender.exchange("configure", config.clone())["error"].is_object());
    assert!(source.child.try_wait().unwrap().is_none());
    drop(contender);
    source.shutdown();

    let mut target = NativeCron::spawn_with_handoff(
        Some(root.path()),
        Some(NATIVE_DEPLOYMENT),
        Some(checkpoint.checkpoint_id),
    );
    let target_instance = target.ready(config.clone());
    assert_ne!(source_instance, target_instance);
    assert_eq!(
        target.exchange("health", json!({}))["result"]["details"]["native_checkpoint"],
        "awaiting_restore",
    );
    // A refused read must not advance the durable lease before restoration.
    assert!(
        target
            .invoke(&target_instance, 92, "cron.schedules.list", json!({}))
            .is_err()
    );
    let mut simulation = signed(
        &target_instance,
        "cron.schedules.list",
        json!({}),
        CapabilityConstraints::default(),
    );
    simulation["type"] = json!("simulate");
    assert_eq!(
        target.exchange("simulate", simulation)["result"]["would_succeed"],
        false
    );
    let restore = ConnectorRestoreRequest {
        checkpoint: checkpoint.clone(),
        target_instance_id: target_instance.parse().unwrap(),
        deadline_ms: 30_000,
    };
    let mut wrong_target = restore.clone();
    wrong_target.target_instance_id = InstanceId::new();
    assert!(target.exchange("restore", json!(wrong_target))["error"].is_object());
    let reply = target.exchange("restore", json!(restore));
    assert!(reply.get("error").is_none(), "{reply}");
    let receipt = ConnectorRestoreReceipt::from_value(reply["result"].clone()).unwrap();
    receipt.validate_for(&restore).unwrap();
    assert!(receipt.paused && receipt.writer_exclusive);
    assert_eq!(
        target.exchange("restore", json!(restore))["result"],
        json!(receipt)
    );
    assert_eq!(
        target.exchange("health", json!({}))["result"]["details"]["native_checkpoint"],
        "restored_paused",
    );
    assert!(target.exchange("configure", config.clone())["error"].is_object());
    assert!(target.exchange("handshake", handshake_request_json())["error"].is_object());
    let mut contender = NativeCron::spawn(Some(root.path()));
    assert!(contender.exchange("configure", config.clone())["error"].is_object());
    drop(contender);
    assert!(target.exchange("invoke", old_read)["error"].is_object());
    assert!(
        target
            .invoke(&target_instance, 90, "cron.schedules.list", json!({}))
            .is_err()
    );
    assert_eq!(
        target
            .invoke(&target_instance, 91, "cron.schedules.list", json!({}))
            .unwrap(),
        schedules,
    );
    assert_eq!(
        target
            .invoke(
                &target_instance,
                91,
                "cron.schedules.list",
                json!({
                    "cursor": page["next_cursor"], "limit": 1,
                })
            )
            .unwrap(),
        json!({"schedules": [schedules["schedules"][1]]}),
    );
    assert_eq!(
        target
            .invoke(&target_instance, 91, "cron.executions.list", json!({}))
            .unwrap(),
        history,
    );
    assert!(target.exchange("restore", json!(restore))["error"].is_object());
    target
        .invoke(&target_instance, 92, "cron.schedules.delete", schedule)
        .unwrap();
    let next = native_checkpoint(&mut target, &native_checkpoint_request(&target_instance));
    assert_ne!(next.state, checkpoint.state);
    target.shutdown();

    let mut reopened = NativeCron::spawn(Some(root.path()));
    let instance = reopened.ready(config);
    assert!(
        reopened
            .invoke(&instance, 91, "cron.schedules.list", json!({}))
            .is_err()
    );
    assert_eq!(
        reopened
            .invoke(&instance, 92, "cron.schedules.list", json!({}))
            .unwrap(),
        json!({"schedules": [schedules["schedules"][1]]}),
    );
    assert_eq!(
        reopened
            .invoke(&instance, 92, "cron.executions.list", json!({}))
            .unwrap(),
        history,
    );
    reopened.shutdown();
}

#[test]
fn native_checkpoint_restore_refuses_history_pruning_without_changing_durable_state() {
    let root = private_state_dir();
    let config = sqlite_config(3, 3);
    let mut source =
        NativeCron::spawn_with_handoff(Some(root.path()), Some(NATIVE_DEPLOYMENT), None);
    let source_instance = source.ready(config.clone());
    let created = source
        .invoke(
            &source_instance,
            7,
            "cron.schedules.create",
            schedule_input("retained-history"),
        )
        .unwrap();
    for _ in 0..3 {
        source
            .invoke(
                &source_instance,
                7,
                "cron.trigger",
                json!({
                    "schedule_id": created["schedule_id"],
                }),
            )
            .unwrap();
    }
    let history = source
        .invoke(&source_instance, 7, "cron.executions.list", json!({}))
        .unwrap();
    assert_eq!(history["executions"].as_array().unwrap().len(), 3);
    let checkpoint = native_checkpoint(&mut source, &native_checkpoint_request(&source_instance));
    source.shutdown();
    let database = root.path().join("cron.sqlite3");
    let committed = std::fs::read(&database).unwrap();

    let mut rejected = NativeCron::spawn_with_handoff(
        Some(root.path()),
        Some(NATIVE_DEPLOYMENT),
        Some(checkpoint.checkpoint_id),
    );
    assert!(rejected.exchange("configure", sqlite_config(3, 1))["error"].is_object());
    assert!(rejected.exchange("handshake", handshake_request_json())["error"].is_object());
    rejected.shutdown();
    assert_eq!(std::fs::read(&database).unwrap(), committed);

    let mut target = NativeCron::spawn_with_handoff(
        Some(root.path()),
        Some(NATIVE_DEPLOYMENT),
        Some(checkpoint.checkpoint_id),
    );
    let target_instance = target.ready(config);
    let restore = ConnectorRestoreRequest {
        checkpoint,
        target_instance_id: target_instance.parse().unwrap(),
        deadline_ms: 30_000,
    };
    let reply = target.exchange("restore", json!(restore));
    ConnectorRestoreReceipt::from_value(reply["result"].clone())
        .unwrap()
        .validate_for(&restore)
        .unwrap();
    assert_eq!(
        target
            .invoke(&target_instance, 7, "cron.executions.list", json!({}))
            .unwrap(),
        history,
    );
    target.shutdown();
}

#[test]
fn native_checkpoint_restore_refuses_intervening_writes_without_rolling_them_back() {
    let root = private_state_dir();
    let config = sqlite_config(3, 3);
    let mut source =
        NativeCron::spawn_with_handoff(Some(root.path()), Some(NATIVE_DEPLOYMENT), None);
    let source_instance = source.ready(config.clone());
    source
        .invoke(
            &source_instance,
            7,
            "cron.schedules.create",
            schedule_input("checkpoint-source"),
        )
        .unwrap();
    let checkpoint = native_checkpoint(&mut source, &native_checkpoint_request(&source_instance));
    source.shutdown();

    // A writer that intervenes after source exit changes the exact frontier.
    // The old checkpoint must neither erase it nor authorize the candidate.
    let mut intervening = NativeCron::spawn(Some(root.path()));
    let instance = intervening.ready(config.clone());
    intervening
        .invoke(
            &instance,
            8,
            "cron.schedules.create",
            schedule_input("intervening-commit"),
        )
        .unwrap();
    let schedules = intervening
        .invoke(&instance, 8, "cron.schedules.list", json!({}))
        .unwrap();
    intervening.shutdown();
    let database = root.path().join("cron.sqlite3");
    let committed = std::fs::read(&database).unwrap();

    let mut rejected = NativeCron::spawn_with_handoff(
        Some(root.path()),
        Some(NATIVE_DEPLOYMENT),
        Some(checkpoint.checkpoint_id),
    );
    let instance = rejected.ready(config.clone());
    let restore = ConnectorRestoreRequest {
        checkpoint,
        target_instance_id: instance.parse().unwrap(),
        deadline_ms: 30_000,
    };
    assert!(rejected.exchange("restore", json!(restore))["error"].is_object());
    assert!(
        rejected
            .invoke(&instance, 9, "cron.schedules.list", json!({}))
            .is_err()
    );
    assert!(
        rejected.exchange("checkpoint", json!(native_checkpoint_request(&instance)))["error"]
            .is_object()
    );
    assert_eq!(
        rejected.exchange("health", json!({}))["result"]["details"]["native_checkpoint"],
        "awaiting_restore",
    );
    rejected.shutdown();
    assert_eq!(std::fs::read(&database).unwrap(), committed);
    let mut reopened = NativeCron::spawn(Some(root.path()));
    let instance = reopened.ready(config);
    assert_eq!(
        reopened
            .invoke(&instance, 8, "cron.schedules.list", json!({}))
            .unwrap(),
        schedules
    );
    reopened.shutdown();
}

#[fcp_async_core::runtime::test]
async fn occurrence_queries_bind_the_resource_and_page_utc_times_without_triggering() {
    let mut c = setup_connector().await;
    let op = "cron.schedules.occurrences";
    for enabled in [true, false] {
        let created = invoke(
            &mut c,
            json!({
                "operation": "cron.schedules.create",
                "input": {"name": format!("daily-{enabled}"), "expression": "0 9 * * MON-FRI",
                    "target_operation": "op.test", "enabled": enabled,
                    "payload": {"message": "scheduled", "count": 7}}
            }),
        )
        .await
        .unwrap();
        let id = created["schedule_id"].as_str().unwrap();
        let query = json!({"schedule_id": id, "after": "2026-01-01T09:00:00Z",
            "through": "2026-01-05T10:00:00+01:00", "limit": 1});
        assert_eq!(
            simulate(&c, op, query.clone()).await.unwrap()["would_succeed"],
            true
        );
        let scoped = |scope: String| CapabilityConstraints {
            resource_allow: vec![scope],
            ..Default::default()
        };
        let denied = signed(
            c.instance_id().as_str(),
            op,
            query.clone(),
            scoped("cron:schedule:other".into()),
        );
        assert!(c.handle_invoke(denied).await.is_err());
        let allowed = signed(
            c.instance_id().as_str(),
            op,
            query.clone(),
            scoped(format!("cron:schedule:{id}")),
        );
        let page: InvokeResponse =
            serde_json::from_value(c.handle_invoke(allowed).await.unwrap()).unwrap();
        let result = page.result.unwrap();
        assert_eq!(result["schedule_id"], id);
        assert_eq!(result["enabled"], enabled);
        assert!(result.get("schedule").is_none());
        let mut pinned_query = query.clone();
        pinned_query["include_schedule"] = json!(true);
        let pinned = invoke(&mut c, json!({"operation": op, "input": pinned_query}))
            .await
            .unwrap();
        assert_eq!(pinned["schedule_id"], pinned["schedule"]["id"]);
        assert_eq!(pinned["enabled"], pinned["schedule"]["enabled"]);
        assert_eq!(pinned["occurrences"], result["occurrences"]);
        assert_eq!(pinned["schedule"]["expression"], "0 9 * * MON-FRI");
        assert_eq!(pinned["schedule"]["target_operation"], "op.test");
        assert_eq!(
            pinned["schedule"]["payload"],
            json!({"message": "scheduled", "count": 7})
        );
        let catalog = invoke(
            &mut c,
            json!({"operation": "cron.schedules.list", "input": {}}),
        )
        .await
        .unwrap();
        assert_eq!(
            catalog["schedules"]
                .as_array()
                .unwrap()
                .iter()
                .find(|schedule| schedule["id"] == id)
                .unwrap(),
            &pinned["schedule"]
        );
        if enabled {
            assert_eq!(result["occurrences"], json!(["2026-01-02T09:00:00Z"]));
            let mut next = query.clone();
            next["after"] = result["occurrences"][0].clone();
            let next_page = invoke(&mut c, json!({"operation": op, "input": next}))
                .await
                .unwrap();
            assert_eq!(next_page["occurrences"], json!(["2026-01-05T09:00:00Z"]));
        } else {
            assert_eq!(result["occurrences"], json!([]));
        }
        for (key, bad) in [
            ("limit", json!(0)),
            ("through", json!("2025-12-31T00:00:00Z")),
            ("after", json!("not a timestamp")),
            ("include_schedule", json!("true")),
        ] {
            let mut invalid = query.clone();
            invalid[key] = bad;
            assert!(
                invoke(&mut c, json!({"operation": op, "input": invalid}))
                    .await
                    .is_err()
            );
        }
    }
    assert_eq!(c.execution_count(), 0);
}

#[fcp_async_core::runtime::test]
async fn schedule_pages_preserve_complete_legacy_lists_and_bound_explicit_pages() {
    let mut connector = setup_connector().await;
    for i in 0..6 {
        let mut input = schedule_input(&format!("job-{i}"));
        // Escaped bytes on the wire count even when the in-memory string is shorter.
        input["payload"] = json!({"body": "\"".repeat(110_000)});
        invoke(
            &mut connector,
            json!({"operation": "cron.schedules.create", "input": input}),
        )
        .await
        .unwrap();
    }
    let op = "cron.schedules.list";
    let all = invoke(&mut connector, json!({"operation": op, "input": {}}))
        .await
        .unwrap();
    let expected = all["schedules"].as_array().unwrap();
    assert_eq!(expected.len(), 6);
    assert!(all.get("next_cursor").is_none());
    assert!(serde_json::to_vec(&all).unwrap().len() > 1024 * 1024);

    let request = signed(
        connector.instance_id().as_str(),
        op,
        json!({"limit": 100}),
        CapabilityConstraints::default(),
    );
    let envelope = connector.handle_invoke(request).await.unwrap();
    assert!(serde_json::to_vec(&envelope).unwrap().len() <= 1024 * 1024);
    let first = envelope["result"]["schedules"].as_array().unwrap();
    assert_eq!(first.len(), 4);
    assert_eq!(first.as_slice(), &expected[..4]);
    let cursor = &envelope["result"]["next_cursor"];
    assert_eq!(cursor, &expected[3]["id"]);
    let last = invoke(
        &mut connector,
        json!({"operation": op, "input": {"cursor": cursor}}),
    )
    .await
    .unwrap();
    assert_eq!(
        last["schedules"].as_array().unwrap().as_slice(),
        &expected[4..]
    );
    assert!(last.get("next_cursor").is_none());

    invoke(
        &mut connector,
        json!({"operation": "cron.schedules.delete", "input": {"schedule_id": cursor}}),
    )
    .await
    .unwrap();
    assert!(
        invoke(
            &mut connector,
            json!({"operation": op, "input": {"cursor": cursor}})
        )
        .await
        .is_err()
    );
    assert_eq!(
        simulate(&connector, op, json!({"cursor": cursor}))
            .await
            .unwrap()["would_succeed"],
        false
    );
}

#[fcp_async_core::runtime::test]
async fn schedule_page_uses_the_signed_byte_allowance_and_keeps_catalog_scope() {
    let mut connector = setup_connector().await;
    let mut ids = Vec::new();
    for i in 0..6 {
        let mut input = schedule_input(&format!("small-{i}"));
        input["payload"] = json!({"body": "x".repeat(3000)});
        let created = invoke(
            &mut connector,
            json!({"operation": "cron.schedules.create", "input": input}),
        )
        .await
        .unwrap();
        ids.push(created["schedule_id"].clone());
    }
    let op = "cron.schedules.list";
    let grant = 10_000;
    let unpaged = signed(
        connector.instance_id().as_str(),
        op,
        json!({}),
        CapabilityConstraints {
            max_bytes: Some(grant),
            ..Default::default()
        },
    );
    let refusal = connector.handle_invoke(unpaged).await.unwrap_err();
    assert!(refusal.to_string().contains("specify a limit"));
    let request = signed(
        connector.instance_id().as_str(),
        op,
        json!({"limit": 100}),
        CapabilityConstraints {
            max_bytes: Some(grant),
            ..Default::default()
        },
    );
    let typed: fcp_core::InvokeRequest = serde_json::from_value(request.clone()).unwrap();
    let request_bytes = serde_json::to_vec(&typed).unwrap().len();
    let response = connector.handle_invoke(request).await.unwrap();
    let charged = request_bytes + serde_json::to_vec(&response).unwrap().len();
    assert!(u64::try_from(charged).unwrap() <= grant);
    let count = response["result"]["schedules"].as_array().unwrap().len();
    assert!((1..ids.len()).contains(&count));
    assert_eq!(response["result"]["next_cursor"], ids[count - 1]);
    assert_eq!(response["resource_uris"], json!(["cron:schedules"]));

    let ids_page = invoke(
        &mut connector,
        json!({"operation": op, "input": {
            "limit": 2, "view": "ids", "cursor": ids[2],
        }}),
    )
    .await
    .unwrap();
    assert_eq!(
        ids_page,
        json!({
            "schedules": [{"id": ids[3]}, {"id": ids[4]}], "next_cursor": ids[4],
        })
    );
    let last = invoke(
        &mut connector,
        json!({"operation": op, "input": {
            "view": "ids", "cursor": ids[5],
        }}),
    )
    .await
    .unwrap();
    assert_eq!(last, json!({"schedules":[]}));

    let denied = signed(
        connector.instance_id().as_str(),
        op,
        json!({"cursor": ids[0]}),
        CapabilityConstraints {
            resource_allow: vec![format!("cron:schedule:{}", ids[0].as_str().unwrap())],
            ..Default::default()
        },
    );
    assert!(connector.handle_invoke(denied).await.is_err());
    for invalid in [
        json!({"limit":0}),
        json!({"limit":101}),
        json!({"view":"unknown"}),
        json!({"cursor":""}),
    ] {
        assert!(
            invoke(&mut connector, json!({"operation":op,"input":invalid}))
                .await
                .is_err()
        );
    }
}

#[fcp_async_core::runtime::test]
async fn ids_view_can_enumerate_a_row_larger_than_a_page() {
    let mut connector = setup_connector().await;
    let mut input = schedule_input("oversize");
    input["payload"] = json!({"body":"x".repeat(1024 * 1024)});
    let created = invoke(
        &mut connector,
        json!({"operation":"cron.schedules.create","input":input}),
    )
    .await
    .unwrap();
    let op = "cron.schedules.list";
    let error = invoke(&mut connector, json!({"operation":op,"input":{"limit":1}}))
        .await
        .unwrap_err();
    assert!(error.to_string().contains("view=ids"));
    let ids = invoke(
        &mut connector,
        json!({"operation":op,"input":{"view":"ids"}}),
    )
    .await
    .unwrap();
    assert_eq!(ids, json!({"schedules":[{"id":created["schedule_id"]}]}));
}
