//! Native session preparation and negotiation tests. A small fake dispatcher
//! drives the production SubprocessConnector path, not a second implementation.

use fcp_core::{AgentHint, CapabilityGrant, IdempotencyClass, OperationInfo, RiskLevel, SessionId};
use fcp_host::DesiredRuntimeState;
use std::sync::atomic::{AtomicBool, Ordering};

use super::*;

fn operation(id: &'static str, capability: &'static str) -> OperationInfo {
    OperationInfo {
        id: OperationId::from_static(id),
        summary: id.into(),
        description: None,
        input_schema: json!({"type": "object"}),
        output_schema: json!({"type": "object"}),
        capability: CapabilityId::from_static(capability),
        risk_level: RiskLevel::Low,
        safety_tier: SafetyTier::Safe,
        idempotency: IdempotencyClass::None,
        ai_hints: AgentHint::default(),
        rate_limit: None,
        requires_approval: None,
    }
}

fn catalog() -> Introspection {
    Introspection {
        operations: vec![
            operation("fixture.get", "fixture.read"),
            operation("fixture.list", "fixture.read"),
            operation("fixture.put", "fixture.write"),
        ],
        events: Vec::new(),
        resource_types: Vec::new(),
        auth_caps: None,
        event_caps: None,
    }
}

fn handshake() -> HandshakeRequest {
    HandshakeRequest {
        protocol_version: "2.0.0".into(),
        zone: ZoneId::work(),
        zone_dir: None,
        host_public_key: [1; 32],
        nonce: [9; 32],
        capabilities_requested: requested_capabilities(&catalog()).unwrap(),
        host: None,
        transport_caps: None,
        requested_instance_id: None,
    }
}

fn reply(request: &HandshakeRequest) -> HandshakeResponse {
    HandshakeResponse {
        status: "accepted".into(),
        capabilities_granted: request
            .capabilities_requested
            .iter()
            .cloned()
            .map(|capability| CapabilityGrant {
                capability,
                operation: None,
            })
            .collect(),
        session_id: SessionId::new(),
        manifest_hash: "sha256:fixture".into(),
        nonce: request.nonce,
        event_caps: None,
        auth_caps: None,
        op_catalog_hash: None,
    }
}

fn health_value() -> Value {
    let instance = InstanceId::new();
    health_value_for(&instance)
}

fn health_value_for(instance: &InstanceId) -> Value {
    json!({
        "status": {"state": "ready"}, "uptime_ms": 10,
        "configured": true, "handshaken": true, "instance_id": instance,
        "details": {"configured": true, "handshaken": true, "instance_id": instance},
    })
}

fn prepare(value: Value) -> Result<PreparedSession, HttpFailure> {
    prepared_from_health(
        ConnectorId::from_static("fcp.fixture"),
        ZoneId::work(),
        value,
    )
}

#[test]
fn capabilities_are_complete_deduplicated_and_stably_ordered() {
    let mut c = catalog();
    let expected = vec![
        CapabilityId::from_static("fixture.read"),
        CapabilityId::from_static("fixture.write"),
    ];
    assert_eq!(requested_capabilities(&c).unwrap(), expected);
    c.operations.reverse();
    assert_eq!(requested_capabilities(&c).unwrap(), expected);
    c.operations.clear();
    assert!(requested_capabilities(&c).is_err());
    c.operations = vec![
        operation("fixture.get", "fixture.read"),
        operation("fixture.get", "fixture.write"),
    ];
    assert!(requested_capabilities(&c).is_err());
}

#[test]
fn negotiation_refuses_extra_capabilities_and_forged_operation_scopes() {
    let request = handshake();
    let mut response = reply(&request);
    response.capabilities_granted.truncate(1);
    validate_negotiated_grants(&request, &response, &catalog()).unwrap();
    response.capabilities_granted.push(CapabilityGrant {
        capability: CapabilityId::from_static("fixture.admin"),
        operation: None,
    });
    assert!(validate_negotiated_grants(&request, &response, &catalog()).is_err());
    response.capabilities_granted.pop();
    response.capabilities_granted[0].operation = Some(OperationId::from_static("fixture.put"));
    assert!(validate_negotiated_grants(&request, &response, &catalog()).is_err());
}

#[test]
fn preparation_is_exactly_zone_scoped() {
    let work = ZoneId::work();
    require_zone(&["z:work".into()], &work).unwrap();
    for allowed in [
        vec![],
        vec!["*".into()],
        vec!["z:private".into()],
        vec![" z:work ".into()],
    ] {
        assert_eq!(
            require_zone(&allowed, &work).unwrap_err().0,
            StatusCode::FORBIDDEN
        );
    }
    serde_json::from_value::<PrepareSessionRequest>(json!({"zone_id": "z:work"})).unwrap();
    let wasi = serde_json::from_value::<PrepareSessionRequest>(json!({
        "zone_id": "z:work", "operation_id": "compute.echo",
    }))
    .unwrap();
    assert_eq!(
        wasi.operation_id,
        Some(OperationId::from_static("compute.echo"))
    );
    for field in [
        "instance_id",
        "host_public_key",
        "protocol_version",
        "allowed_zones",
    ] {
        let mut value = json!({"zone_id": "z:work"});
        value[field] = json!("caller-controlled");
        assert!(serde_json::from_value::<PrepareSessionRequest>(value).is_err());
    }
}

#[test]
fn returns_actual_healthy_instance_not_a_token_or_guess() {
    let health = health_value();
    let expected = health["details"]["instance_id"].clone();
    let response = serde_json::to_value(prepare(health).unwrap()).unwrap();
    assert_eq!(response["instance_id"], expected);
    assert_eq!(response["zone_id"], "z:work");
    assert_eq!(response["protocol_version"], "2.0");
    assert!(response.get("capability_token").is_none());
    assert!(
        response.get("operation_id").is_none(),
        "native preparation shape stays unchanged"
    );
}

#[test]
fn retirement_requires_exact_instance_and_rejects_caller_authority_fields() {
    let valid = json!({"zone_id": "z:work", "operation_id": "fixture.get",
        "expected_instance_id": InstanceId::new()});
    serde_json::from_value::<RetireSessionRequest>(valid.clone()).unwrap();
    for field in ["zone_id", "operation_id", "expected_instance_id"] {
        let mut missing = valid.clone();
        missing.as_object_mut().unwrap().remove(field);
        assert!(serde_json::from_value::<RetireSessionRequest>(missing).is_err());
    }
    let mut extra = valid;
    extra["host_public_key"] = json!("caller-controlled-key");
    assert!(serde_json::from_value::<RetireSessionRequest>(extra).is_err());
}

#[fcp_async_core::runtime::test(flavor = "multi_thread")]
async fn native_session_retirement_is_unsupported_without_connector_io() {
    let fixture = dispatcher();
    let calls = Arc::clone(&fixture.calls);
    let config = crate::tests::dispatcher_test_config("fcp.fixture");
    let registry = crate::tests::dispatcher_registry_with_connector(
        "fcp.fixture",
        Arc::new(fixture.connector),
        config,
    );
    let mut host = crate::tests::dispatcher_app_state(
        registry,
        Arc::new(HostAdminStateStore::new()),
        None,
        HashMap::new(),
    );
    Arc::get_mut(&mut host).unwrap().admin_bearer_token = Some(Arc::from("fixture-admin"));
    let mut headers = HeaderMap::new();
    headers.insert(
        axum::http::header::AUTHORIZATION,
        HeaderValue::from_static("Bearer fixture-admin"),
    );
    let result = retire_handler(
        State(host),
        Path("fcp.fixture".into()),
        headers,
        Json(
            serde_json::from_value(json!({"zone_id": "z:work", "operation_id": "fixture.get",
            "expected_instance_id": InstanceId::new()}))
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(result.unwrap_err().0, StatusCode::CONFLICT);
    assert!(calls.lock().unwrap().is_empty());
}

#[test]
fn refuses_fabricated_readiness_legacy_health_and_conflicting_identity() {
    for state in [
        json!({"state": "starting"}),
        json!({"state": "stopping"}),
        json!({"state": "degraded", "reason": "not ready"}),
        json!("healthy"),
    ] {
        let mut health = health_value();
        health["status"] = state;
        assert_eq!(prepare(health).unwrap_err().0, StatusCode::BAD_GATEWAY);
    }
    for details in [
        Value::Null,
        json!({}),
        json!({"configured": true}),
        json!({"configured": true, "handshaken": false, "instance_id": InstanceId::new()}),
    ] {
        let mut health = health_value();
        health["details"] = details;
        assert!(prepare(health).is_err());
    }
    let mut health = health_value();
    health["instance_id"] = json!(InstanceId::new());
    assert!(prepare(health).is_err());
}

#[test]
fn malformed_identity_and_contradictory_authority_fail_without_payload_echo() {
    for id in [
        Value::Null,
        json!(42),
        json!(""),
        json!("not an instance"),
        json!({}),
    ] {
        let mut health = health_value();
        health["details"]["instance_id"] = id;
        assert!(prepare(health).is_err());
    }
    for field in ["configured", "handshaken"] {
        let mut health = health_value();
        health[field] = json!(false);
        assert!(prepare(health).is_err());
    }
    let error = prepare(json!({
        "status": "private-provider-marker", "details": {"token": "private-token"},
    }))
    .unwrap_err();
    assert!(!error.1.contains("private-provider-marker"));
    assert!(!error.1.contains("private-token"));
}

struct Dispatcher {
    connector: SubprocessConnector,
    instance_id: InstanceId,
    calls: Arc<StdMutex<Vec<(String, Value)>>>,
    reject_handshake: Arc<AtomicBool>,
    reject_configure: Arc<AtomicBool>,
    _state_dir: tempfile::TempDir,
}

fn dispatcher() -> Dispatcher {
    let (runner_tx, mut runner_rx) = mpsc::channel::<ConnectorRpcRequest>(16);
    let calls = Arc::new(StdMutex::new(Vec::new()));
    let reject_handshake = Arc::new(AtomicBool::new(false));
    let reject_configure = Arc::new(AtomicBool::new(false));
    let seen = Arc::clone(&calls);
    let reject_h = Arc::clone(&reject_handshake);
    let reject_c = Arc::clone(&reject_configure);
    let instance_id = InstanceId::new();
    let instance_health = health_value_for(&instance_id);
    let runner_task = task::spawn(async move {
        while let Some(request) = runner_rx.recv().await {
            if !request.rpc.try_begin() {
                continue;
            }
            seen.lock()
                .unwrap()
                .push((request.method.clone(), request.params.clone()));
            let response = match request.method.as_str() {
                "introspect" => json!({"result": catalog()}),
                "handshake" if !reject_h.load(Ordering::SeqCst) => {
                    let value: HandshakeRequest = serde_json::from_value(request.params).unwrap();
                    json!({"result": reply(&value)})
                }
                "health" => json!({"result": instance_health}),
                "configure" if !reject_c.load(Ordering::SeqCst) => json!({"result": {}}),
                _ => json!({"error": {"message": "fixture rejection"}}),
            };
            if request.rpc.try_settle_reply() {
                let _ = request.response_tx.send(Ok(response));
            }
        }
    });
    let summary = ConnectorSummary {
        id: ConnectorId::from_static("fcp.fixture"),
        name: "fixture".into(),
        description: None,
        version: semver::Version::new(1, 0, 0),
        categories: vec![],
        tool_count: 3,
        max_safety_tier: SafetyTier::Safe,
        enabled: true,
        health: ConnectorHealth::healthy(),
        last_health_check: None,
    };
    let resilience = Arc::new(ResilienceLayer::default());
    resilience.ensure_connector(&summary.id);
    let state_dir = tempfile::tempdir().unwrap();
    let connector = SubprocessConnector {
        summary,
        admitted_executable: None,
        runner_tx,
        event_transport: None,
        _runner_task: runner_task,
        runtime_retirement: native_rpc::NativeRuntimeRetirement::default(),
        resilience,
        capability_verifying_key: Some([1; PUBLIC_KEY_SIZE]),
        state_root: Some(state_dir.path().to_owned()),
        cron_state_dir: None,
        handshaken_zone: futures_util::lock::Mutex::new(None),
    };
    Dispatcher {
        connector,
        instance_id,
        calls,
        reject_handshake,
        reject_configure,
        _state_dir: state_dir,
    }
}

fn preparation_host(
    connector: Arc<SubprocessConnector>,
    lifecycle: Arc<HostAdminStateStore>,
) -> Arc<AppState> {
    let registry = crate::tests::dispatcher_registry_with_connector(
        "fcp.fixture",
        connector,
        crate::tests::dispatcher_test_config("fcp.fixture"),
    );
    crate::tests::dispatcher_app_state(registry, lifecycle, None, HashMap::new())
}

struct PooledPreparation {
    host: Arc<AppState>,
    pool: Arc<NativeWarmPoolConnector>,
    worker: Arc<SubprocessConnector>,
    worker_calls: Arc<StdMutex<Vec<(String, Value)>>>,
    control_calls: Arc<StdMutex<Vec<(String, Value)>>>,
    worker_instance: InstanceId,
    control_instance: InstanceId,
    _directories: Vec<tempfile::TempDir>,
}

async fn pooled_preparation_host(
    lifecycle: Arc<HostAdminStateStore>,
    verifying_key: Option<[u8; PUBLIC_KEY_SIZE]>,
) -> PooledPreparation {
    let worker = dispatcher();
    let control = dispatcher();
    let worker_instance = worker.instance_id;
    let control_instance = control.instance_id;
    let worker_calls = Arc::clone(&worker.calls);
    let control_calls = Arc::clone(&control.calls);
    let directories = vec![worker._state_dir, control._state_dir];
    let worker = Arc::new(worker.connector);
    let control = Arc::new(control.connector);
    let mut config = crate::tests::dispatcher_test_config("fcp.fixture");
    config.prewarm = fcp_host::ConnectorPrewarmConfig::warm_pool(
        0,
        2,
        Duration::from_secs(300),
        Duration::from_millis(50),
    );
    let (manifest_directory, admitted) =
        crate::tests::configure_stateless_pool_test_manifest(&mut config);
    let pool = Arc::new(NativeWarmPoolConnector {
        config: config.clone(),
        admitted_executable: None,
        state_policy: admitted.state_policy,
        manifest_constraints: admitted.manifest_constraints,
        connector_id: ConnectorId::from_static("fcp.fixture"),
        control: Arc::clone(&control),
        resilience: Arc::clone(&control.resilience),
        capability_verifying_key: verifying_key,
        controller: AdaptiveWarmPoolController::new(AdaptiveWarmPoolConfig::new(
            2,
            2 * NATIVE_WARM_POOL_ESTIMATED_RSS_BYTES,
        )),
        entries: Mutex::new(Vec::new()),
        preparation: futures_util::lock::Mutex::new(()),
        prepared_instances: StdMutex::new(HashMap::new()),
        runtime_retirement: native_rpc::NativePoolRetirement::default(),
        maintainer: Mutex::new(None),
    });
    let now = Instant::now();
    pool.entries.lock().await.push(NativeWarmPoolEntry {
        key: pool.warm_pool_key(&ZoneId::work()),
        connector: Arc::clone(&worker),
        instance_id: None,
        created_at: now,
        last_used_at: now,
        rss_bytes: NATIVE_WARM_POOL_ESTIMATED_RSS_BYTES,
        last_health: PrewarmHealthState::Ready,
    });
    let registry = crate::tests::dispatcher_registry_with_connector("fcp.fixture", control, config);
    registry
        .state
        .write()
        .await
        .connectors
        .get_mut(&ConnectorId::from_static("fcp.fixture"))
        .unwrap()
        .connector = ConnectorRuntime::NativeWarmPool(Arc::clone(&pool));
    let mut host = crate::tests::dispatcher_app_state(registry, lifecycle, None, HashMap::new());
    Arc::get_mut(&mut host).unwrap().admin_bearer_token = Some(Arc::from("fixture-admin"));
    let mut directories = directories;
    directories.push(manifest_directory);
    PooledPreparation {
        host,
        pool,
        worker,
        worker_calls,
        control_calls,
        worker_instance,
        control_instance,
        _directories: directories,
    }
}

#[fcp_async_core::runtime::test(flavor = "multi_thread")]
async fn pooled_session_preparation_returns_worker_authority_through_protected_handler() {
    let fixture = pooled_preparation_host(
        Arc::new(HostAdminStateStore::new()),
        Some([1; PUBLIC_KEY_SIZE]),
    )
    .await;
    let mut headers = HeaderMap::new();
    headers.insert(
        axum::http::header::AUTHORIZATION,
        HeaderValue::from_static("Bearer fixture-admin"),
    );
    let (response_headers, Json(prepared)) = prepare_handler(
        State(Arc::clone(&fixture.host)),
        Path("fcp.fixture".into()),
        headers,
        Json(PrepareSessionRequest {
            zone_id: ZoneId::work(),
            operation_id: None,
        }),
    )
    .await
    .expect("the protected endpoint must prepare a real pooled executor");
    assert_eq!(response_headers[CACHE_CONTROL], "no-store");
    assert_eq!(prepared.instance_id, fixture.worker_instance);
    assert_ne!(prepared.instance_id, fixture.control_instance);
    assert_eq!(prepared.zone_id, ZoneId::work());
    assert!(prepared.operation_id.is_none());
    assert!(fixture.control_calls.lock().unwrap().is_empty());
    assert!(
        fixture
            .worker_calls
            .lock()
            .unwrap()
            .iter()
            .all(|(method, _)| matches!(method.as_str(), "introspect" | "handshake" | "health"))
    );
    let entries = fixture.pool.entries.lock().await;
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].instance_id.as_ref(), Some(&prepared.instance_id));
    assert!(Arc::ptr_eq(&entries[0].connector, &fixture.worker));
    let output = serde_json::to_value(prepared).unwrap();
    assert!(output.get("capability_token").is_none());
}

#[fcp_async_core::runtime::test(flavor = "multi_thread")]
async fn pooled_session_preparation_requires_admin_zone_and_verification_key_before_io() {
    let fixture = pooled_preparation_host(Arc::new(HostAdminStateStore::new()), None).await;
    let error = prepare_handler(
        State(Arc::clone(&fixture.host)),
        Path("fcp.fixture".into()),
        HeaderMap::new(),
        Json(PrepareSessionRequest {
            zone_id: ZoneId::work(),
            operation_id: None,
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(error.0, StatusCode::UNAUTHORIZED);
    for (zone, expected) in [
        (ZoneId::private(), StatusCode::FORBIDDEN),
        (ZoneId::work(), StatusCode::SERVICE_UNAVAILABLE),
    ] {
        let error = prepare_session_for_operation(
            fixture.host.as_ref(),
            ConnectorId::from_static("fcp.fixture"),
            zone,
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(error.0, expected);
    }
    assert!(fixture.worker_calls.lock().unwrap().is_empty());
    assert!(fixture.control_calls.lock().unwrap().is_empty());
    assert_eq!(fixture.pool.entries.lock().await.len(), 1);
}

#[fcp_async_core::runtime::test(flavor = "multi_thread")]
async fn pooled_session_preparation_cannot_revive_authority_after_disable_and_reenable() {
    let lifecycle = Arc::new(HostAdminStateStore::new());
    let fixture = pooled_preparation_host(Arc::clone(&lifecycle), Some([1; PUBLIC_KEY_SIZE])).await;
    let connector_id = ConnectorId::from_static("fcp.fixture");
    for desired in [
        DesiredRuntimeState::Disabled,
        DesiredRuntimeState::Uninstalled,
    ] {
        lifecycle
            .set_desired_state(&connector_id, desired, None)
            .await
            .unwrap();
        let error = prepare_session_for_operation(
            fixture.host.as_ref(),
            connector_id.clone(),
            ZoneId::work(),
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(error.0, StatusCode::FORBIDDEN);
        assert!(fixture.worker_calls.lock().unwrap().is_empty());
    }
    lifecycle
        .set_desired_state(&connector_id, DesiredRuntimeState::Enabled, None)
        .await
        .unwrap();
    let session = fixture.worker.handshaken_zone.lock().await;
    let mut preparation = Box::pin(prepare_session_for_operation(
        fixture.host.as_ref(),
        connector_id.clone(),
        ZoneId::work(),
        None,
    ));
    assert!(futures_util::poll!(preparation.as_mut()).is_pending());
    lifecycle
        .set_desired_state(&connector_id, DesiredRuntimeState::Disabled, None)
        .await
        .unwrap();
    lifecycle
        .set_desired_state(&connector_id, DesiredRuntimeState::Enabled, None)
        .await
        .unwrap();
    drop(session);
    let error = preparation.await.unwrap_err();
    assert_eq!(error.0, StatusCode::FORBIDDEN);
    let (_, Json(prepared)) =
        prepare_session_for_operation(fixture.host.as_ref(), connector_id, ZoneId::work(), None)
            .await
            .expect("a new admission may prepare the still-registered worker");
    assert_eq!(prepared.instance_id, fixture.worker_instance);
}

#[fcp_async_core::runtime::test(flavor = "multi_thread")]
async fn pooled_session_preparation_rejects_runtime_replacement_during_negotiation() {
    let fixture = pooled_preparation_host(
        Arc::new(HostAdminStateStore::new()),
        Some([1; PUBLIC_KEY_SIZE]),
    )
    .await;
    let session = fixture.worker.handshaken_zone.lock().await;
    let mut preparation = Box::pin(prepare_session_for_operation(
        fixture.host.as_ref(),
        ConnectorId::from_static("fcp.fixture"),
        ZoneId::work(),
        None,
    ));
    assert!(futures_util::poll!(preparation.as_mut()).is_pending());
    let replacement = dispatcher();
    fixture
        .host
        .registry
        .state
        .write()
        .await
        .connectors
        .get_mut(&ConnectorId::from_static("fcp.fixture"))
        .unwrap()
        .connector = ConnectorRuntime::Native(Arc::new(replacement.connector));
    fixture.host.registry.version.fetch_add(1, Ordering::SeqCst);
    drop(session);
    let error = preparation.await.unwrap_err();
    assert_eq!(error.0, StatusCode::CONFLICT);
    assert!(error.1.contains("changed during session preparation"));
    assert!(fixture.control_calls.lock().unwrap().is_empty());
}

#[fcp_async_core::runtime::test(flavor = "multi_thread")]
async fn preparation_refuses_disabled_and_uninstalled_retained_runtimes_without_io() {
    let connector_id = ConnectorId::from_static("fcp.fixture");
    for desired in [
        DesiredRuntimeState::Disabled,
        DesiredRuntimeState::Uninstalled,
    ] {
        let fixture = dispatcher();
        let calls = Arc::clone(&fixture.calls);
        let lifecycle = Arc::new(HostAdminStateStore::new());
        lifecycle
            .set_desired_state(&connector_id, desired, None)
            .await
            .unwrap();
        // The registered native actor remains alive, as after an unsupported
        // or timed-out stop. Durable authority must reject before any RPC.
        let host = preparation_host(Arc::new(fixture.connector), lifecycle);
        let error = prepare_session_for_operation(
            host.as_ref(),
            connector_id.clone(),
            ZoneId::work(),
            None,
        )
        .await
        .expect_err("lifecycle denial must prevent session preparation");
        assert_eq!(error.0, StatusCode::FORBIDDEN);
        assert!(error.1.contains("disabled or uninstalled"));
        assert!(calls.lock().unwrap().is_empty());
    }
}

#[fcp_async_core::runtime::test(flavor = "multi_thread")]
async fn preparation_rechecks_lifecycle_after_registry_admission_before_handshake() {
    let fixture = dispatcher();
    let calls = Arc::clone(&fixture.calls);
    let lifecycle = Arc::new(HostAdminStateStore::new());
    let host = preparation_host(Arc::new(fixture.connector), Arc::clone(&lifecycle));
    let connector_id = ConnectorId::from_static("fcp.fixture");
    let inventory = host.registry.state.write().await;
    let mut preparation = Box::pin(prepare_session_for_operation(
        host.as_ref(),
        connector_id.clone(),
        ZoneId::work(),
        None,
    ));
    assert!(futures_util::poll!(preparation.as_mut()).is_pending());
    lifecycle
        .set_desired_state(&connector_id, DesiredRuntimeState::Disabled, None)
        .await
        .unwrap();
    drop(inventory);
    let error = preparation
        .await
        .expect_err("registry admission cannot refresh withdrawn lifecycle authority");
    assert_eq!(error.0, StatusCode::FORBIDDEN);
    assert!(calls.lock().unwrap().is_empty());
}

#[fcp_async_core::runtime::test(flavor = "multi_thread")]
async fn preparation_never_returns_old_authority_after_disable_and_reenable() {
    let fixture = dispatcher();
    let calls = Arc::clone(&fixture.calls);
    let connector = Arc::new(fixture.connector);
    let lifecycle = Arc::new(HostAdminStateStore::new());
    let host = preparation_host(Arc::clone(&connector), Arc::clone(&lifecycle));
    let connector_id = ConnectorId::from_static("fcp.fixture");
    let session = connector.handshaken_zone.lock().await;
    let mut preparation = Box::pin(prepare_session_for_operation(
        host.as_ref(),
        connector_id.clone(),
        ZoneId::work(),
        None,
    ));
    assert!(futures_util::poll!(preparation.as_mut()).is_pending());
    assert!(calls.lock().unwrap().is_empty());
    lifecycle
        .set_desired_state(&connector_id, DesiredRuntimeState::Disabled, None)
        .await
        .unwrap();
    lifecycle
        .set_desired_state(&connector_id, DesiredRuntimeState::Enabled, None)
        .await
        .unwrap();
    drop(session);
    let error = preparation
        .await
        .expect_err("reenabling cannot revive the admission that waited through denial");
    assert_eq!(error.0, StatusCode::FORBIDDEN);

    // Already selected negotiation may complete. A fresh, independently
    // admitted preparation can return the retained actor's actual readiness.
    let (_, Json(prepared)) =
        prepare_session_for_operation(host.as_ref(), connector_id.clone(), ZoneId::work(), None)
            .await
            .expect("fresh lifecycle admission must remain usable");
    assert_eq!(prepared.connector_id, connector_id);
    assert_eq!(prepared.zone_id, ZoneId::work());
}

#[fcp_async_core::runtime::test(flavor = "multi_thread")]
async fn handshake_requests_v2_explicit_caps_only_once_per_zone() {
    let fixture = dispatcher();
    fixture
        .connector
        .ensure_handshake(&ZoneId::work())
        .await
        .unwrap();
    fixture
        .connector
        .ensure_handshake(&ZoneId::work())
        .await
        .unwrap();
    let calls = fixture.calls.lock().unwrap();
    assert_eq!(
        calls
            .iter()
            .map(|(method, _)| method.as_str())
            .collect::<Vec<_>>(),
        vec!["introspect", "handshake"]
    );
    assert_eq!(calls[1].1["protocol_version"], "2.0.0");
    assert_eq!(
        calls[1].1["capabilities_requested"],
        json!(["fixture.read", "fixture.write"])
    );
}

#[fcp_async_core::runtime::test(flavor = "multi_thread")]
async fn failed_rehandshake_revokes_cached_authority() {
    let fixture = dispatcher();
    fixture
        .connector
        .ensure_handshake(&ZoneId::work())
        .await
        .unwrap();
    fixture.reject_handshake.store(true, Ordering::SeqCst);
    assert!(
        fixture
            .connector
            .ensure_handshake(&ZoneId::private())
            .await
            .is_err()
    );
    assert!(fixture.connector.handshaken_zone.lock().await.is_none());
    fixture.reject_handshake.store(false, Ordering::SeqCst);
    fixture
        .connector
        .ensure_handshake(&ZoneId::work())
        .await
        .unwrap();
    assert_eq!(
        fixture
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|(method, _)| method == "handshake")
            .count(),
        3
    );
}

#[fcp_async_core::runtime::test(flavor = "multi_thread")]
async fn failed_reconfigure_revokes_cached_authority() {
    let fixture = dispatcher();
    fixture
        .connector
        .ensure_handshake(&ZoneId::work())
        .await
        .unwrap();
    fixture.reject_configure.store(true, Ordering::SeqCst);
    assert!(fixture.connector.configure(json!({})).await.is_err());
    assert!(fixture.connector.handshaken_zone.lock().await.is_none());
    fixture
        .connector
        .ensure_handshake(&ZoneId::work())
        .await
        .unwrap();
}

#[fcp_async_core::runtime::test(flavor = "multi_thread")]
async fn prepare_only_performs_introspection_handshake_and_health() {
    let fixture = dispatcher();
    let response = fixture
        .connector
        .rpc_in_handshaken_zone(&ZoneId::work(), "health", json!({}))
        .await
        .unwrap();
    prepare(response).unwrap();
    assert_eq!(
        fixture
            .calls
            .lock()
            .unwrap()
            .iter()
            .map(|(method, _)| method.as_str())
            .collect::<Vec<_>>(),
        vec!["introspect", "handshake", "health"]
    );
}

#[cfg(unix)]
#[fcp_async_core::runtime::test(flavor = "multi_thread")]
async fn blocked_real_subprocess_rpc_can_be_aborted_without_its_queue() {
    // The selected command retains its Child after runner-task abortion.
    // Join completion alone must not stand in for observing process exit.
    let runner = ConnectorProcessRunner::spawn(
        "/bin/sh",
        &["-c".into(), "read line; exec sleep 30".into()],
        &BTreeMap::new(),
    )
    .await
    .unwrap();
    let (tx, rx) = mpsc::channel::<ConnectorRpcRequest>(2);
    let runner_task = task::try_spawn(native_rpc::run_dispatcher(runner, rx)).unwrap();
    let rpc = NativeRpc::for_io();
    let _waiter = rpc.waiter();
    let (response_tx, response_rx) = oneshot::channel();
    tx.send(ConnectorRpcRequest {
        method: "invoke".into(),
        params: json!({"test": "blocked"}),
        response_tx,
        rpc: rpc.clone(),
    })
    .await
    .unwrap();
    fcp_async_core::time::timeout(Duration::from_secs(2), async {
        while !rpc.is_active() {
            fcp_async_core::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("runner must select the command");
    let started = Instant::now();
    runner_task.abort();
    fcp_async_core::time::timeout(Duration::from_secs(2), async {
        while !runner_task.is_finished() {
            fcp_async_core::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("out-of-band abort must stop a blocked runner");
    assert!(started.elapsed() < Duration::from_secs(2));
    assert!(
        response_rx.await.is_err(),
        "aborted runner must not invent success"
    );
    fcp_async_core::time::timeout(Duration::from_secs(2), async {
        while !rpc.is_settled() {
            fcp_async_core::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("retirement ticket must observe child exit after task abort");
    assert!(rpc.transport_retired());
}

#[fcp_async_core::runtime::test(flavor = "multi_thread")]
async fn old_termination_target_does_not_abort_replacement_runtime() {
    let old = dispatcher();
    let replacement = dispatcher();
    old.connector._runner_task.abort();
    fcp_async_core::time::timeout(Duration::from_secs(2), async {
        while !old.connector._runner_task.is_finished() {
            fcp_async_core::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert!(!replacement.connector._runner_task.is_finished());
    let response = replacement
        .connector
        .rpc("health", json!({}))
        .await
        .unwrap();
    assert_eq!(response["status"]["state"], "ready");
}

#[fcp_async_core::runtime::test(flavor = "multi_thread")]
async fn warm_pool_cancellation_before_checkout_prevents_worker_initialization() {
    let fixture = dispatcher();
    let capture = WarmPoolTermination::default();
    let terminate = capture.terminator();
    assert!(terminate.abort());
    assert!(!terminate.is_finished(), "checkout waiter has not ended");
    let initialized = AtomicBool::new(false);
    let result = capture
        .invocation
        .invoke(async {
            initialized.store(true, Ordering::SeqCst);
            fixture
                .connector
                .configure_with_termination(json!({}), Some(&capture.invocation))
                .await?;
            Ok(InvokeResponse::ok(RequestId::random(), json!({})))
        })
        .await;
    assert!(result.is_err());
    assert!(!initialized.load(Ordering::SeqCst));
    assert!(fixture.calls.lock().unwrap().is_empty());
    assert!(capture.is_cancel_requested());
    assert!(terminate.is_finished());
    assert_eq!(
        fixture.connector.rpc("health", json!({})).await.unwrap()["status"]["state"],
        "ready"
    );
}

#[fcp_async_core::runtime::test(flavor = "multi_thread")]
async fn warm_pool_cancellation_during_session_lock_wait_preserves_unrelated_work() {
    let selected = Arc::new(dispatcher().connector);
    let replacement = Arc::new(dispatcher().connector);
    let control = Arc::new(dispatcher().connector);
    let capture = WarmPoolTermination::default();
    let terminate = capture.terminator();
    let held_zone = selected.handshaken_zone.lock().await;
    let worker = Arc::clone(&selected);
    let invocation = capture.invocation.clone();
    let (started_tx, started_rx) = oneshot::channel();
    let running = task::try_spawn(async move {
        invocation
            .invoke(async {
                let _ = started_tx.send(());
                let result = worker
                    .rpc_in_handshaken_zone_with_termination(
                        &ZoneId::work(),
                        "health",
                        json!({}),
                        Some(&invocation),
                    )
                    .await?;
                Ok(InvokeResponse::ok(RequestId::random(), result))
            })
            .await
    })
    .unwrap();
    started_rx.await.unwrap();
    assert!(terminate.abort());
    let result = fcp_async_core::time::timeout(Duration::from_secs(2), running)
        .await
        .unwrap()
        .unwrap();
    assert!(result.is_err());
    assert!(terminate.is_finished());
    drop(held_zone);

    for worker in [&selected, &replacement, &control] {
        assert!(!worker._runner_task.is_finished());
        assert_eq!(
            worker.rpc("health", json!({})).await.unwrap()["status"]["state"],
            "ready",
        );
    }
}

#[fcp_async_core::runtime::test(flavor = "multi_thread")]
async fn completed_warm_pool_checkout_cannot_abort_the_workers_next_invocation() {
    let worker = Arc::new(dispatcher().connector);
    let completed = WarmPoolTermination::default();
    completed
        .invocation
        .invoke(async {
            let result = worker
                .rpc_with_termination("health", json!({}), Some(&completed.invocation))
                .await?;
            Ok(InvokeResponse::ok(RequestId::random(), result))
        })
        .await
        .unwrap();
    let stale_reaper = completed.terminator();
    assert!(completed.disarm_before_reuse());

    let next = WarmPoolTermination::default();
    let next_termination = next.terminator();
    let invocation = next.invocation.clone();
    let selected = Arc::clone(&worker);
    let (ready_tx, ready_rx) = oneshot::channel();
    let running = task::try_spawn(async move {
        invocation
            .invoke(async {
                selected
                    .rpc_with_termination("health", json!({}), Some(&invocation))
                    .await?;
                let _ = ready_tx.send(());
                std::future::pending::<HostResult<InvokeResponse>>().await
            })
            .await
    })
    .unwrap();
    ready_rx.await.unwrap();
    assert!(!stale_reaper.abort());
    assert!(!worker._runner_task.is_finished());
    assert_eq!(
        worker.rpc("health", json!({})).await.unwrap()["status"]["state"],
        "ready"
    );
    assert!(next_termination.abort());
    let result = fcp_async_core::time::timeout(Duration::from_secs(2), running)
        .await
        .unwrap()
        .unwrap();
    assert!(result.is_err());
    assert!(
        !next.disarm_before_reuse(),
        "cancelled checkout cannot be reused"
    );
    assert!(next_termination.is_finished());
    assert!(!worker._runner_task.is_finished());
}

#[fcp_async_core::runtime::test(flavor = "multi_thread")]
async fn retained_production_reaper_enforces_a_cancelled_operations_deadline() {
    let cancelled = Arc::new(AtomicBool::new(false));
    let abort = Arc::clone(&cancelled);
    let finished = Arc::clone(&cancelled);
    let controller = Arc::new(CancellationController::new());
    controller
        .track_operation(
            "reaper-test",
            None,
            CancellationScope::new("fixture", ConnectorArchetype::RequestResponse)
                .with_deadline_override_ms(Some(1))
                .with_terminator(CancellationTerminator::new(
                    move || abort.store(true, Ordering::SeqCst),
                    move || finished.load(Ordering::SeqCst),
                )),
        )
        .unwrap();
    controller
        .cancel(
            &CancellationRequest {
                operation_id: "reaper-test".into(),
                reason: fcp_host::CancelReason::UserRequested,
                cleanup: fcp_host::CleanupBehavior::default(),
                return_partial: false,
                capability_token: None,
            },
            None,
            Utc::now(),
        )
        .unwrap();
    let reaper = spawn_cancellation_reaper(Arc::clone(&controller)).unwrap();
    fcp_async_core::time::timeout(Duration::from_secs(2), async {
        while !controller.audit_events().iter().any(|event| event.forced) {
            fcp_async_core::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("a production sweep must outlive its spawn statement");
    assert!(cancelled.load(Ordering::SeqCst));
    assert!(!reaper.is_finished());
    reaper.abort();
    assert!(reaper.await.unwrap_err().is_cancelled());
}

#[fcp_async_core::runtime::test(flavor = "multi_thread")]
async fn wasi_abort_cancels_exact_pending_invocation_and_drops_its_future() {
    use std::sync::atomic::AtomicBool;

    struct MarkDropped(Arc<AtomicBool>);
    impl Drop for MarkDropped {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    let capture = WasiTermination::default();
    let terminator = capture.terminator();
    let dropped = Arc::new(AtomicBool::new(false));
    let observed = Arc::clone(&dropped);
    let task = task::spawn(async move {
        capture
            .invoke(async {
                let _drop = MarkDropped(observed);
                std::future::pending::<HostResult<InvokeResponse>>().await
            })
            .await
    });
    // Ensure the invocation was polled before cancellation. A poll of
    // Abortable establishes the abort registration for the pending guest.
    fcp_async_core::time::sleep(Duration::from_millis(50)).await;
    assert!(terminator.abort());
    let result = fcp_async_core::time::timeout(Duration::from_secs(2), task)
        .await
        .unwrap()
        .unwrap();
    assert!(result.is_err());
    assert!(terminator.is_finished());
    assert!(dropped.load(Ordering::SeqCst));
}

#[fcp_async_core::runtime::test(flavor = "multi_thread")]
async fn wasi_deadline_before_invocation_start_fails_without_running_guest_code() {
    let capture = WasiTermination::default();
    let terminator = capture.terminator();
    assert!(terminator.abort());
    let invoked = Arc::new(AtomicBool::new(false));
    let seen = Arc::clone(&invoked);
    let result = capture
        .invoke(async move {
            seen.store(true, Ordering::SeqCst);
            std::future::pending::<HostResult<InvokeResponse>>().await
        })
        .await;
    assert!(result.is_err());
    assert!(!invoked.load(Ordering::SeqCst));
    assert!(terminator.is_finished());
}
