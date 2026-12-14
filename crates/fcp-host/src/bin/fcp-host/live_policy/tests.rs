//! Behavioral coverage of owner activation, live admission, and restart.

#![cfg(unix)]

use std::collections::{BTreeMap, HashMap};
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode};
use axum::middleware::from_fn_with_state;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use chrono::Utc;
use fcp_async_core::{
    channel::{mpsc, oneshot},
    task,
};
use fcp_core::{
    ConnectorId, OperationId, POLICY_BUNDLE_SIGNED_FIELDS, PolicyBundle, PolicyBundlePolicyRef,
    PolicyBundleSignature, PolicyPattern, RequestId, SafetyTier, ZoneId, ZonePolicyObject,
    compute_policy_bundle_hash,
};
use fcp_crypto::{Ed25519SigningKey, canonicalize::to_deterministic_cbor};
use fcp_host::{
    BudgetPolicyEngine, DiscoveryEndpoint, HostAdminStateStore, HostPreflightEnvelope,
    HostPreflightRequest, SignedPolicyActivation, SignedPolicyActivationResult, SignedPolicyConfig,
    SignedPolicyStatus, SignedPolicyStore, SignedPolicyZoneConfig,
};
use fcp_kernel::{
    BudgetEnforcement, InvokeRequest, UsageBudgetLimit, UsageBudgetPolicy, UsageMetric,
    UsageMetricKind,
};
use serde_json::json;
use tower::ServiceExt;

use super::{MAX_REQUEST_BYTES, PolicyRevisionFence, routes};
use crate::{ADMIN_ZONE_HEADER, AppState, ConnectorRpcRequest, admin_auth_middleware};

const CONNECTOR: &str = "fcp.test.live-policy:utility:1.0.0";
const OPERATION: &str = "test.echo";
const CAPABILITY: &str = "cap.test.echo";
const OWNER_AUTHORIZATION: &str = "Bearer signed-policy-test-owner";

fn private_directory() -> tempfile::TempDir {
    tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap()
}

fn config(directory: &std::path::Path, owner: &Ed25519SigningKey) -> SignedPolicyConfig {
    SignedPolicyConfig {
        state_dir: directory.to_path_buf(),
        zones: vec![SignedPolicyZoneConfig {
            zone_id: ZoneId::work(),
            owner_key_id: "test-owner".to_owned(),
            owner_public_key_hex: hex::encode(owner.verifying_key().to_bytes()),
        }],
    }
}

fn policy() -> ZonePolicyObject {
    let mut policy = crate::host_runtime_policy(ZoneId::work());
    policy.header.schema =
        fcp_cbor::SchemaId::new("fcp.core", "ZonePolicy", semver::Version::new(1, 0, 0));
    policy
}

fn activation(
    owner: &Ed25519SigningKey,
    sequence: u64,
    previous: Option<&str>,
    policy: ZonePolicyObject,
) -> SignedPolicyActivation {
    let object_id = format!("policy-{sequence}");
    let references = vec![PolicyBundlePolicyRef {
        object_id: object_id.clone(),
        schema_id: "fcp.core:ZonePolicy@1.0.0".to_owned(),
        object_hash: format!(
            "blake3-256:{}",
            blake3::hash(&to_deterministic_cbor(&policy).unwrap()).to_hex()
        ),
    }];
    let bundle_id = format!("bundle-{sequence}");
    let created_at = Utc::now();
    let bundle_hash = compute_policy_bundle_hash(
        &bundle_id,
        &policy.zone_id,
        sequence,
        Some(created_at),
        previous,
        &references,
    )
    .unwrap();
    let mut builder = PolicyBundle::builder(&bundle_id, policy.zone_id.clone(), sequence)
        .created_at(created_at)
        .bundle_hash(bundle_hash)
        .policies(references)
        .signature(PolicyBundleSignature::new(
            "test-owner",
            STANDARD.encode([0_u8; 64]),
            POLICY_BUNDLE_SIGNED_FIELDS
                .iter()
                .map(|field| (*field).to_owned())
                .collect(),
        ));
    if let Some(previous) = previous {
        builder = builder.previous_bundle(previous);
    }
    let mut bundle = builder.build().unwrap();
    bundle.signature.signature =
        STANDARD.encode(owner.sign(&bundle.signing_bytes().unwrap()).to_bytes());
    SignedPolicyActivation {
        bundle,
        objects: BTreeMap::from([(object_id, serde_json::to_value(policy).unwrap())]),
    }
}

/// Exercise the host's native RPC adapter without a binary or external service.
fn state_with_request(
    source: Arc<SignedPolicyStore>,
    capability_key: &Ed25519SigningKey,
) -> (Arc<AppState>, InvokeRequest) {
    state_with_simulation_queue(source, capability_key, None)
}

struct SimulationQueue {
    queued: oneshot::Sender<()>,
    release: oneshot::Receiver<()>,
    selected: Arc<AtomicBool>,
}

fn state_with_simulation_queue(
    source: Arc<SignedPolicyStore>,
    capability_key: &Ed25519SigningKey,
    mut simulation: Option<SimulationQueue>,
) -> (Arc<AppState>, InvokeRequest) {
    let (sender, mut receiver) = mpsc::channel::<ConnectorRpcRequest>(8);
    let runner = task::spawn(async move {
        while let Some(call) = receiver.recv().await {
            let selected = if call.method == "simulate" {
                let gate = simulation.take().expect("unexpected simulation RPC");
                gate.queued.send(()).unwrap();
                gate.release.await.unwrap();
                Some(gate.selected)
            } else {
                None
            };
            if !call.rpc.try_begin() {
                let _ = call.response_tx.send(Err(call.rpc.stop_error()));
                continue;
            }
            if let Some(selected) = selected {
                selected.store(true, Ordering::Release);
            }
            let result = match call.method.as_str() {
                "introspect" => serde_json::to_value(crate::tests::dispatcher_introspection(
                    OPERATION,
                    CAPABILITY,
                    SafetyTier::Safe,
                ))
                .unwrap(),
                "health" => json!({"status": {"state": "ready"}, "uptime_ms": 0}),
                "simulate" => {
                    let request: fcp_core::SimulateRequest =
                        serde_json::from_value(call.params).unwrap();
                    serde_json::to_value(fcp_core::SimulateResponse::allowed(request.id)).unwrap()
                }
                method => panic!("live policy preview dispatched unexpected RPC {method}"),
            };
            assert!(call.rpc.try_settle_reply());
            let _ = call.response_tx.send(Ok(json!({"result": result})));
        }
    });
    let connector = crate::tests::dispatcher_test_connector(CONNECTOR, sender, runner);
    let registry = crate::tests::dispatcher_registry_with_connector(
        CONNECTOR,
        connector,
        crate::tests::dispatcher_test_config(CONNECTOR),
    );
    let lifecycle = Arc::new(HostAdminStateStore::new());
    let mut state = crate::tests::dispatcher_app_state(
        Arc::clone(&registry),
        Arc::clone(&lifecycle),
        Some(capability_key.verifying_key()),
        HashMap::from([(ZoneId::work(), policy())]),
    );
    let budget = Arc::new(
        BudgetPolicyEngine::with_state_store(HashMap::new(), lifecycle)
            .with_signed_policies(source),
    );
    let unshared = Arc::get_mut(&mut state).unwrap();
    unshared.discovery = Arc::new(DiscoveryEndpoint::new(registry, Arc::clone(&budget)));
    unshared.budget = budget;
    unshared.admin_bearer_token = Some(Arc::from("signed-policy-test-owner"));
    let request = InvokeRequest {
        r#type: "invoke".to_owned(),
        id: RequestId::random(),
        connector_id: ConnectorId::from_static(CONNECTOR),
        operation: OperationId::from_static(OPERATION),
        zone_id: ZoneId::work(),
        input: json!({"message": "live-policy-fixture"}),
        capability_token: crate::tests::test_capability_token(
            capability_key,
            CAPABILITY,
            OPERATION,
            ZoneId::work().as_str(),
        ),
        holder_proof: None,
        context: None,
        idempotency_key: None,
        lease_seq: None,
        deadline_ms: Some(5_000),
        correlation_id: None,
        provenance: None,
        approval_tokens: Vec::new(),
    };
    (state, request)
}

fn app(state: &Arc<AppState>) -> Router {
    routes(state.budget.signed_policies().cloned())
        .unwrap()
        .route_layer(from_fn_with_state(Arc::clone(state), admin_auth_middleware))
        .with_state(Arc::clone(state))
}

fn owner_request(method: Method, uri: &str, body: Vec<u8>) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json")
        .header("authorization", OWNER_AUTHORIZATION)
        .header(ADMIN_ZONE_HEADER, "z:owner")
        .body(Body::from(body))
        .unwrap()
}

async fn apply(app: &Router, package: &SignedPolicyActivation) -> SignedPolicyActivationResult {
    let response = app
        .clone()
        .oneshot(owner_request(
            Method::POST,
            "/rpc/admin/policies/apply",
            serde_json::to_vec(package).unwrap(),
        ))
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), MAX_REQUEST_BYTES)
        .await
        .unwrap();
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&bytes)
    );
    serde_json::from_slice(&bytes).unwrap()
}

async fn active(app: &Router) -> SignedPolicyStatus {
    let response = app
        .clone()
        .oneshot(owner_request(
            Method::GET,
            "/rpc/admin/policies/z:work",
            Vec::new(),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = to_bytes(response.into_body(), MAX_REQUEST_BYTES)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

async fn preflight(state: &AppState, request: &InvokeRequest) -> fcp_host::PreflightResponse {
    crate::local_preflight(
        state,
        &HostPreflightEnvelope::from(HostPreflightRequest {
            request_id: request.id.clone(),
            connector_id: request.connector_id.clone(),
            operation: request.operation.to_string(),
            params: Some(request.input.clone()),
            principal: None,
            zone_id: Some(request.zone_id.clone()),
            capability_token: Some(request.capability_token.clone()),
            holder_proof: None,
            approval_tokens: Vec::new(),
            lease_seq: None,
        }),
        None,
    )
    .await
}

#[fcp_async_core::runtime::test]
async fn live_policy_routes_require_owner_auth_before_reading_or_activating() {
    let directory = private_directory();
    let owner = Ed25519SigningKey::from_bytes(&[0x81; 32]).unwrap();
    let capability_key = Ed25519SigningKey::from_bytes(&[0x82; 32]).unwrap();
    let source = Arc::new(SignedPolicyStore::open(config(directory.path(), &owner)).unwrap());
    let (state, _) = state_with_request(Arc::clone(&source), &capability_key);
    let app = app(&state);
    let package = activation(&owner, 1, None, policy());

    for (authorization, zone) in [
        (None, None),
        (Some("Bearer wrong-owner"), Some("z:owner")),
        (Some(OWNER_AUTHORIZATION), None),
        (Some(OWNER_AUTHORIZATION), Some("z:work")),
    ] {
        for (method, uri) in [
            (Method::GET, "/rpc/admin/policies/z:work"),
            (Method::POST, "/rpc/admin/policies/apply"),
        ] {
            let mut request = Request::builder()
                .method(method)
                .uri(uri)
                .header("content-type", "application/json");
            if let Some(authorization) = authorization {
                request = request.header("authorization", authorization);
            }
            if let Some(zone) = zone {
                request = request.header(ADMIN_ZONE_HEADER, zone);
            }
            let response = app
                .clone()
                .oneshot(
                    request
                        .body(Body::from(serde_json::to_vec(&package).unwrap()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
            assert!(!source.status(&ZoneId::work()).unwrap().initialized);
        }
    }
    assert!(!active(&app).await.initialized);
    assert!(apply(&app, &package).await.status.initialized);
}

#[fcp_async_core::runtime::test]
async fn live_policy_activation_changes_preflight_and_dispatch_and_survives_restart() {
    let directory = private_directory();
    let owner = Ed25519SigningKey::from_bytes(&[0x83; 32]).unwrap();
    let capability_key = Ed25519SigningKey::from_bytes(&[0x84; 32]).unwrap();
    let source = Arc::new(SignedPolicyStore::open(config(directory.path(), &owner)).unwrap());
    let (state, request) = state_with_request(Arc::clone(&source), &capability_key);
    let app = app(&state);
    let allowed = activation(&owner, 1, None, policy());
    let before = apply(&app, &allowed).await;
    assert!(before.changed);
    let response = preflight(&state, &request).await;
    assert!(response.allowed, "{:?}", response.reason);
    crate::invoke_jobs::revalidate_dispatch_authority(&state, &request)
        .await
        .unwrap();

    let mut deny_policy = policy();
    deny_policy.principal_deny.push(PolicyPattern {
        pattern: "user:test".to_owned(),
    });
    let denied = activation(&owner, 2, Some(&allowed.bundle.bundle_id), deny_policy);
    let committed = apply(&app, &denied).await;
    assert!(committed.changed);
    assert_eq!(committed.status.policy_seq, Some(2));
    assert_eq!(committed.status.bundle_id.as_deref(), Some("bundle-2"));
    assert_eq!(
        serde_json::to_value(active(&app).await).unwrap(),
        serde_json::to_value(&committed.status).unwrap()
    );
    assert!(
        state.zone_policies.read().await[&ZoneId::work()]
            .principal_deny
            .is_empty()
    );
    let response = preflight(&state, &request).await;
    assert!(!response.allowed);
    assert!(response.reason.unwrap().contains("policy denied"));
    let dispatch = crate::invoke_jobs::revalidate_dispatch_authority(&state, &request)
        .await
        .unwrap_err();
    assert!(dispatch.to_string().contains("current zone policy"));

    let released = Arc::downgrade(&source);
    drop(app);
    drop(state);
    drop(source);
    // The HTTP worker owns admitted writes until its queue closes. Wait for
    // that ownership to end before modeling another host opening the store.
    fcp_async_core::time::timeout(Duration::from_secs(2), async {
        while released.strong_count() != 0 {
            fcp_async_core::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
    let restarted = Arc::new(SignedPolicyStore::open(config(directory.path(), &owner)).unwrap());
    let (state, request) = state_with_request(Arc::clone(&restarted), &capability_key);
    assert_eq!(
        restarted.status(&ZoneId::work()).unwrap().policy_seq,
        Some(2)
    );
    let response = preflight(&state, &request).await;
    assert!(!response.allowed);
    assert!(response.reason.unwrap().contains("policy denied"));
}

#[fcp_async_core::runtime::test]
async fn budget_only_activation_invalidates_queued_policy_revision() {
    let directory = private_directory();
    let owner = Ed25519SigningKey::from_bytes(&[0x85; 32]).unwrap();
    let capability_key = Ed25519SigningKey::from_bytes(&[0x86; 32]).unwrap();
    let source = Arc::new(SignedPolicyStore::open(config(directory.path(), &owner)).unwrap());
    let (state, request) = state_with_request(Arc::clone(&source), &capability_key);
    let app = app(&state);
    let mut budget_policy = policy();
    budget_policy.usage_budget = Some(UsageBudgetPolicy {
        enforcement: BudgetEnforcement::Deny,
        budgets: vec![UsageBudgetLimit {
            metric: UsageMetricKind::Tokens,
            limit: 100,
            window_seconds: 3_600,
        }],
    });
    let initial = activation(&owner, 1, None, budget_policy.clone());
    apply(&app, &initial).await;
    state
        .budget
        .record_usage(&ZoneId::work(), &[UsageMetric::tokens(75)])
        .await
        .unwrap();
    let admitted = PolicyRevisionFence::capture(&state, &ZoneId::work())
        .unwrap()
        .unwrap();
    admitted.require_current().unwrap();
    assert!(preflight(&state, &request).await.allowed);

    budget_policy.usage_budget.as_mut().unwrap().budgets[0].limit = 50;
    let update = activation(&owner, 2, Some(&initial.bundle.bundle_id), budget_policy);
    apply(&app, &update).await;
    assert!(admitted.require_current().is_err());
    PolicyRevisionFence::capture(&state, &ZoneId::work())
        .unwrap()
        .unwrap()
        .require_current()
        .unwrap();
    let response = preflight(&state, &request).await;
    assert!(!response.allowed);
    assert_eq!(response.reason.as_deref(), Some("usage budget exceeded"));
    let budget = response.budget_status.unwrap();
    assert_eq!(budget.budgets[0].used, 75);
    assert_eq!(budget.budgets[0].limit, 50);
    assert!(
        source
            .policy(&ZoneId::work())
            .unwrap()
            .unwrap()
            .principal_deny
            .is_empty()
    );
}

#[fcp_async_core::runtime::test]
async fn invalid_or_oversized_http_activation_preserves_current_policy() {
    let directory = private_directory();
    let owner = Ed25519SigningKey::from_bytes(&[0x87; 32]).unwrap();
    let capability_key = Ed25519SigningKey::from_bytes(&[0x88; 32]).unwrap();
    let source = Arc::new(SignedPolicyStore::open(config(directory.path(), &owner)).unwrap());
    let (state, request) = state_with_request(source, &capability_key);
    let app = app(&state);
    let initial = activation(&owner, 1, None, policy());
    let committed = apply(&app, &initial).await;
    let mut replacement = activation(&owner, 2, Some(&initial.bundle.bundle_id), policy());
    replacement.objects.values_mut().next().unwrap()["principal_deny"] =
        json!([{"pattern": "user:test"}]);
    let response = app
        .clone()
        .oneshot(owner_request(
            Method::POST,
            "/rpc/admin/policies/apply",
            serde_json::to_vec(&replacement).unwrap(),
        ))
        .await
        .unwrap();
    assert!(!response.status().is_success());
    let oversized = app
        .clone()
        .oneshot(owner_request(
            Method::POST,
            "/rpc/admin/policies/apply",
            vec![b' '; MAX_REQUEST_BYTES + 1],
        ))
        .await
        .unwrap();
    assert_eq!(oversized.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        serde_json::to_value(active(&app).await).unwrap(),
        serde_json::to_value(committed.status).unwrap()
    );
    assert!(preflight(&state, &request).await.allowed);
}

#[fcp_async_core::runtime::test]
async fn queued_native_simulation_cannot_outlive_signed_policy_revision() {
    for change_policy in [false, true] {
        let directory = private_directory();
        let owner = Ed25519SigningKey::from_bytes(&[0x89; 32]).unwrap();
        let capability_key = Ed25519SigningKey::from_bytes(&[0x8a; 32]).unwrap();
        let source = Arc::new(SignedPolicyStore::open(config(directory.path(), &owner)).unwrap());
        let initial = activation(&owner, 1, None, policy());
        source.activate(initial.clone()).unwrap();
        let (queued, waiting) = oneshot::channel();
        let (release, released) = oneshot::channel();
        let selected = Arc::new(AtomicBool::new(false));
        let (state, request) = state_with_simulation_queue(
            Arc::clone(&source),
            &capability_key,
            Some(SimulationQueue {
                queued,
                release: released,
                selected: Arc::clone(&selected),
            }),
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        let guards = crate::SimulationDispatchGuards::admit(&state, &request, None, deadline)
            .await
            .unwrap();
        let mut simulation = fcp_core::SimulateRequest::new(
            request.connector_id.clone(),
            request.operation.clone(),
            request.zone_id.clone(),
            request.input.clone(),
            request.capability_token.clone(),
        );
        simulation.id = request.id.clone();
        let dispatch = state.registry.simulate(simulation, Some(&guards));
        let update = async {
            waiting.await.unwrap();
            if change_policy {
                let mut denied = policy();
                denied.principal_deny.push(PolicyPattern {
                    pattern: "user:test".to_owned(),
                });
                source
                    .activate(activation(
                        &owner,
                        2,
                        Some(&initial.bundle.bundle_id),
                        denied,
                    ))
                    .unwrap();
            }
            release.send(()).unwrap();
        };
        let (result, ()) = fcp_async_core::time::timeout(
            Duration::from_secs(5),
            futures_util::future::join(dispatch, update),
        )
        .await
        .unwrap();
        if change_policy {
            assert!(matches!(
                result,
                Err(fcp_host::HostError::PreflightFailed(_))
            ));
            assert!(!selected.load(Ordering::Acquire));
        } else {
            assert!(result.unwrap().would_succeed);
            assert!(selected.load(Ordering::Acquire));
        }
    }
}
