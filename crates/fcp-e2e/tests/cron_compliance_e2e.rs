//! E2E cron connector compliance tests (flywheel_connectors-lszk.27.4).
//!
//! Exercises the cron connector through the E2E compliance harness:
//! - Default deny path (unsupported invoke is denied)
//! - Allow path for schedule creation
//! - Execution envelope correctness for trigger/list flows
//! - Structured JSON evidence logging validation
//!
//! All tests are deterministic -- no real API calls.
//! Run: `cargo test --package fcp-e2e --features cron`

#![cfg(feature = "cron")]
#![allow(clippy::too_many_lines)]

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use fcp_conformance::DynamicSuite;
use fcp_crypto::{cose::CapabilityTokenBuilder, ed25519::Ed25519SigningKey};
use fcp_e2e::{
    ComplianceSuite, ConnectorSuite, E2eRunner, InvokeExpectations, validate_log_entry_value,
};
use fcp_cron::connector::CronConnector;
use fcp_prelude::{
    CapabilityId, CapabilityToken, ConnectorId, FcpConnector, HandshakeRequest, InstanceId,
    InvokeRequest, InvokeStatus, OperationId, RequestId, ZoneId,
};
use serde_json::json;

const MANIFEST: &str = include_str!("../../../connectors/cron/manifest.toml");

fn handshake_request(host_public_key: [u8; 32], capabilities: &[&str]) -> HandshakeRequest {
    HandshakeRequest {
        protocol_version: "2.0".to_string(),
        zone: ZoneId::work(),
        zone_dir: None,
        host_public_key,
        nonce: [19u8; 32],
        capabilities_requested: capabilities
            .iter()
            .map(|cap| cap.parse::<CapabilityId>().expect("capability id parse"))
            .collect(),
        host: None,
        transport_caps: None,
        requested_instance_id: Some(InstanceId::new()),
    }
}

fn build_token(
    signing_key: &Ed25519SigningKey,
    instance: &InstanceId,
    capability: &str,
    operations: &[&str],
) -> CapabilityToken {
    let now = Utc::now();
    let constraints = fcp_core::CapabilityConstraints {
        resource_allow: vec!["*".to_string()],
        ..Default::default()
    };
    let mut constraints_cbor = Vec::new();
    ciborium::into_writer(&constraints, &mut constraints_cbor).expect("serialize test constraints");
    let cose = CapabilityTokenBuilder::new()
        .target_instance(instance.as_str())
        .capability_id(capability)
        .zone_id("z:work")
        .principal("user:test")
        .operations(operations)
        .issuer("node:test")
        .validity(now, now + ChronoDuration::hours(1))
        .try_constraints_cbor(&constraints_cbor)
        .expect("valid constraints")
        .sign(signing_key)
        .expect("capability token sign");
    CapabilityToken::from_raw(cose)
}

fn signed_create(
    connector: &CronConnector,
    signer: &Ed25519SigningKey,
    request_id: &'static str,
    name: &str,
) -> InvokeRequest {
    let token = build_token(
        signer,
        connector.instance_id(),
        "cron.schedules.write",
        &["cron.schedules.create"],
    );
    invoke_request(
        request_id,
        "cron.schedules.create",
        json!({"name": name, "expression": "0 * * * *", "target_operation": "slack.channels.list"}),
        token,
    )
}

fn invoke_request(
    request_id: &'static str,
    operation: &'static str,
    input: serde_json::Value,
    token: CapabilityToken,
) -> InvokeRequest {
    InvokeRequest {
        r#type: "invoke".to_string(),
        id: RequestId::from(request_id),
        connector_id: ConnectorId::from_static("fcp.cron"),
        operation: OperationId::from_static(operation),
        zone_id: ZoneId::work(),
        input,
        capability_token: token,
        holder_proof: None,
        context: None,
        idempotency_key: None,
        lease_seq: Some(1),
        deadline_ms: None,
        correlation_id: None,
        provenance: None,
        approval_tokens: Vec::new(),
    }
}

fn cron_config() -> serde_json::Value {
    json!({
        "state_store": {
            "backend": "memory",
            "max_schedules": 128,
            "max_executions": 1024,
            "persist_to_disk": false
        },
        "clock": {
            "source": "system_utc",
            "timezone": "UTC",
            "max_clock_skew_seconds": 30
        }
    })
}

fn cron_manifest_toml() -> toml::Value {
    toml::from_str(MANIFEST)
        .expect("cron manifest toml")
}

fn operation_host_allow_list(manifest: &toml::Value, operation_name: &str) -> Vec<String> {
    manifest
        .get("provides")
        .and_then(toml::Value::as_table)
        .and_then(|provides| provides.get("operations"))
        .and_then(toml::Value::as_table)
        .and_then(|operations| operations.get(operation_name))
        .and_then(toml::Value::as_table)
        .and_then(|operation| operation.get("network_constraints"))
        .and_then(toml::Value::as_table)
        .and_then(|constraints| constraints.get("host_allow"))
        .and_then(toml::Value::as_array)
        .map(|hosts| {
            hosts
                .iter()
                .filter_map(toml::Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .expect("operation host_allow")
}

fn host_allowed(host: &str, host_allow: &[String]) -> bool {
    fcp_sandbox::host_matches_allow_list(host, host_allow)
}

// ============================================================================
// Test 1: Default deny -- compliance suite
// ============================================================================

#[fcp_async_core::runtime::test]
async fn cron_default_deny_compliance_suite_passes() {
    let mut connector = CronConnector::new();
    let signing_key = Ed25519SigningKey::generate();
    let handshake = handshake_request(signing_key.verifying_key().to_bytes(), &["cron.schedules.read"]);
    let token = build_token(&signing_key, connector.instance_id(), "cron.schedules.read", &["cron.schedules.list"]);
    let invoke = invoke_request("cron-default-deny", "cron.unsupported", json!({}), token);

    let dynamic = DynamicSuite {
        config: cron_config(),
        handshake: handshake.clone(),
        invoke: Some(invoke),
        expect_invoke_error: true,
        simulate: None,
        expect_simulate_would_succeed: None,
        require_simulate_denial_details: false,
        require_capability_denial: false,
        require_decision_receipt: false,
    };
    let suite = ComplianceSuite::new("cron_default_deny", MANIFEST, dynamic);

    let mut runner = E2eRunner::new("fcp-e2e-cron");
    let report = runner
        .run_compliance_suite(&mut connector, suite)
        .await
        .expect("compliance suite run");

    assert!(report.passed, "default deny compliance should pass");

    // Also exercise the unsupported operation with a token bound to the
    // negotiated instance, so a stale binding cannot mask an accidental grant.
    let token = build_token(
        &signing_key,
        connector.instance_id(),
        "cron.schedules.read",
        &["cron.unsupported"],
    );
    assert!(connector.invoke(invoke_request(
        "cron-unsupported", "cron.unsupported", json!({}), token,
    )).await.is_err());
}

// ============================================================================
// Test 2: Allow with valid invoke -- connector suite
// ============================================================================

#[fcp_async_core::runtime::test]
async fn cron_allow_create_schedule_connector_suite_passes() {
    let mut connector = CronConnector::new();
    let signing_key = Ed25519SigningKey::generate();
    let handshake = handshake_request(
        signing_key.verifying_key().to_bytes(),
        &["cron.schedules.write"],
    );
    let suite = ConnectorSuite {
        test_name: "cron_allow_create_schedule".to_string(),
        config: cron_config(),
        handshake,
        invoke: None,
        invoke_expectations: InvokeExpectations {
            expect_error: false,
            expect_decision_receipt: false,
            expect_audit_event: false,
            expect_receipt: false,
            expected_reason_code: None,
            rate_limit_pool: None,
        },
    };

    let mut runner = E2eRunner::new("fcp-e2e-cron");
    let report = runner
        .run_connector_suite_with_invoke(&mut connector, suite, |connector, _| {
            Some(signed_create(connector, &signing_key, "cron-allow-create", "hourly-sync"))
        })
        .await
        .expect("connector suite run");

    assert!(report.passed, "allow suite should pass");
    let invoke_entry = report
        .logs
        .iter()
        .find(|entry| entry.context.get("operation") == Some(&json!("invoke")))
        .expect("invoke entry");
    assert_eq!(invoke_entry.result, "pass");
    assert_eq!(
        invoke_entry.context.get("invoke_status"),
        Some(&json!(format!("{:?}", InvokeStatus::Ok)))
    );
}

// ============================================================================
// Test 3: Execution envelope correctness
// ============================================================================

#[fcp_async_core::runtime::test]
async fn cron_execution_envelope_correctness() {
    let mut connector = CronConnector::new();
    let signing_key = Ed25519SigningKey::generate();
    connector.configure(cron_config()).await.expect("configure");
    connector
        .handshake(handshake_request(
            signing_key.verifying_key().to_bytes(),
            &["cron.schedules.write", "cron.executions.read"],
        ))
        .await
        .expect("handshake");

    let create_token = build_token(
        &signing_key,
        connector.instance_id(),
        "cron.schedules.write",
        &["cron.schedules.create", "cron.trigger"],
    );
    let create_response = connector
        .invoke(invoke_request(
            "cron-envelope-create",
            "cron.schedules.create",
            json!({
                "name": "envelope-check",
                "expression": "*/5 * * * *",
                "target_operation": "slack.channels.list"
            }),
            create_token.clone(),
        ))
        .await
        .expect("create schedule");
    let schedule_id = create_response
        .result
        .as_ref()
        .and_then(|value| value.get("schedule_id"))
        .and_then(serde_json::Value::as_str)
        .expect("schedule_id string")
        .to_string();

    connector
        .invoke(invoke_request(
            "cron-envelope-trigger",
            "cron.trigger",
            json!({ "schedule_id": schedule_id }),
            create_token,
        ))
        .await
        .expect("trigger schedule");

    let list_token = build_token(
        &signing_key,
        connector.instance_id(),
        "cron.executions.read",
        &["cron.executions.list"],
    );
    let list_response = connector
        .invoke(invoke_request(
            "cron-envelope-list",
            "cron.executions.list",
            json!({ "schedule_id": schedule_id, "limit": 10 }),
            list_token,
        ))
        .await
        .expect("list executions");

    let executions = list_response
        .result
        .as_ref()
        .and_then(|value| value.get("executions"))
        .and_then(serde_json::Value::as_array)
        .expect("executions array");
    assert!(!executions.is_empty(), "expected at least one execution");
    let envelope = &executions[0];

    let execution_id = envelope["id"].as_str().expect("execution id");
    assert!(
        execution_id.starts_with("exec_"),
        "execution id should use exec_ prefix"
    );
    assert_eq!(
        envelope["schedule_id"].as_str(),
        Some(schedule_id.as_str()),
        "execution should be linked to the triggering schedule"
    );
    assert_eq!(
        envelope["status"].as_str(),
        Some("triggered"),
        "execution status should be triggered"
    );
    let triggered_at = envelope["triggered_at"].as_str().expect("triggered_at");
    DateTime::parse_from_rfc3339(triggered_at).expect("triggered_at should be RFC3339 timestamp");
}

// ============================================================================
// Test 4: Structured evidence logging behavior
// ============================================================================

#[fcp_async_core::runtime::test]
async fn cron_evidence_logs_validate_against_schema() {
    let mut connector = CronConnector::new();
    let signing_key = Ed25519SigningKey::generate();
    let handshake = handshake_request(
        signing_key.verifying_key().to_bytes(),
        &["cron.schedules.write"],
    );
    let suite = ConnectorSuite {
        test_name: "cron_evidence_logging".to_string(),
        config: cron_config(),
        handshake,
        invoke: None,
        invoke_expectations: InvokeExpectations {
            expect_error: false,
            expect_decision_receipt: false,
            expect_audit_event: false,
            expect_receipt: false,
            expected_reason_code: None,
            rate_limit_pool: None,
        },
    };

    let mut runner = E2eRunner::new("fcp-e2e-cron");
    let report = runner
        .run_connector_suite_with_invoke(&mut connector, suite, |connector, _| {
            Some(signed_create(connector, &signing_key, "cron-evidence-create", "evidence-check"))
        })
        .await
        .expect("connector suite run");
    assert!(report.passed, "evidence suite should pass");

    let jsonl = report.to_json_lines();
    assert!(
        !jsonl.trim().is_empty(),
        "report should emit JSONL evidence"
    );
    for line in jsonl.lines() {
        let value: serde_json::Value = serde_json::from_str(line).expect("jsonl line should parse");
        validate_log_entry_value(&value).expect("jsonl line should satisfy E2E schema");
    }
}

// ============================================================================
// Test 5: Network guard constraints
// ============================================================================

#[test]
fn cron_manifest_network_guard_allows_only_localhost_localdomain() {
    let manifest = cron_manifest_toml();
    let operations = [
        "cron.schedules.list",
        "cron.schedules.create",
        "cron.schedules.delete",
        "cron.trigger",
        "cron.executions.list",
    ];

    for operation_name in operations {
        let host_allow = operation_host_allow_list(&manifest, operation_name);
        assert!(
            host_allowed("localhost.localdomain", &host_allow),
            "localhost.localdomain should be allowed for {operation_name}"
        );
        assert!(
            !host_allowed("localhost", &host_allow),
            "localhost should be denied for {operation_name}"
        );
        assert!(
            !host_allowed("api.slack.com", &host_allow),
            "api.slack.com should be denied for {operation_name}"
        );
        assert!(
            !host_allowed("example.com", &host_allow),
            "example.com should be denied for {operation_name}"
        );
    }
}

#[test]
fn cron_occurrence_preview_has_no_network_budget() {
    let manifest = cron_manifest_toml();
    let operation = "cron.schedules.occurrences";
    let constraints = &manifest["provides"]["operations"][operation]["network_constraints"];
    let hosts = operation_host_allow_list(&manifest, operation);
    assert_eq!(hosts, vec!["none.invalid".to_owned()]);
    assert!(!host_allowed("localhost.localdomain", &hosts));
    assert!(!host_allowed("localhost", &hosts));
    assert_eq!(constraints["deny_localhost"].as_bool(), Some(true));
    assert_eq!(constraints["dns_max_ips"].as_integer(), Some(0));
    let ports = constraints["port_allow"].as_array().expect("port_allow array");
    assert_eq!(ports.len(), 1);
    assert_eq!(ports[0].as_integer(), Some(0));
}
