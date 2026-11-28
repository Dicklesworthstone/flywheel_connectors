//! Local lifecycle target selection without discovery or runtime execution.
//!
//! Discovery can include peer advertisements and run connector health RPCs.
//! Lifecycle mutations instead select from this host's retained inventory,
//! including disabled and uninstalled entries. The per-connector lifecycle
//! record remains authoritative for desired state and runtime observations.

use super::*;

pub(super) async fn handler(State(state): State<Arc<AppState>>) -> Json<DiscoveryResponse> {
    let registry = state.registry.state.read().await;
    let generation = state.registry.version();
    let mut connectors = registry
        .connectors
        .values()
        .map(|entry| {
            let mut summary = entry.connector.static_summary();
            // Static constructor health is not a readiness observation. This
            // catalog provides selector metadata, never execution authority.
            summary.health = ConnectorHealth::unavailable(
                "lifecycle inventory does not probe connector readiness",
            );
            summary.last_health_check = None;
            summary
        })
        .collect::<Vec<_>>();
    connectors.sort_by(|left, right| left.id.as_str().cmp(right.id.as_str()));
    Json(DiscoveryResponse::new(connectors, generation))
}

#[cfg(test)]
mod tests {
    use axum::http::Request;
    use fcp_host::{DesiredRuntimeState, ObservedRuntimeState};

    use super::*;

    #[fcp_async_core::runtime::test]
    async fn lifecycle_inventory_keeps_denied_local_targets_without_rpc_or_config_secrets() {
        const RETAINED: &str = "fcp.test.retained:utility:1.0.0";
        const DISABLED: &str = "fcp.test.disabled:utility:1.0.0";
        const UNINSTALLED: &str = "fcp.test.uninstalled:utility:1.0.0";
        const ABSENT: &str = "fcp.test.remote-only:utility:1.0.0";
        let calls = Arc::new(AtomicU64::new(0));
        let actor_calls = Arc::clone(&calls);
        let (sender, mut receiver) = mpsc::channel::<ConnectorRpcRequest>(4);
        let actor = task::spawn(async move {
            while let Some(request) = receiver.recv().await {
                actor_calls.fetch_add(1, Ordering::SeqCst);
                let _ = request.response_tx.send(Err(std::io::Error::other(
                    "lifecycle inventory must not call the connector",
                )));
            }
        });
        let native = crate::tests::dispatcher_test_connector(RETAINED, sender, actor);
        let mut config = crate::tests::dispatcher_test_config(RETAINED);
        config.binary = "/private/runtime-path-sentinel".to_owned();
        config.args = vec!["private-argument-sentinel".to_owned()];
        config.env.insert(
            "PRIVATE_TOKEN".to_owned(),
            "private-environment-sentinel".to_owned(),
        );
        config.config = Some(json!({"token": "private-configuration-sentinel"}));
        let registry = crate::tests::dispatcher_registry_with_connector(RETAINED, native, config);
        let lifecycle = Arc::new(HostAdminStateStore::new());
        lifecycle
            .set_desired_state(
                &ConnectorId::from_static(RETAINED),
                DesiredRuntimeState::Disabled,
                None,
            )
            .await
            .unwrap();
        for (id, desired) in [
            (DISABLED, DesiredRuntimeState::Disabled),
            (UNINSTALLED, DesiredRuntimeState::Uninstalled),
        ] {
            let connector_id = ConnectorId::from_static(id);
            lifecycle
                .set_desired_state(&connector_id, desired, None)
                .await
                .unwrap();
            let mut config = crate::tests::dispatcher_test_config(id);
            config.binary = "/must-not-launch-for-lifecycle-inventory".to_owned();
            let entry = lifecycle_runtime::dormant_entry(
                config,
                ValidatedConnectorConfig {
                    manifest_constraints: ManifestOperationConstraintCatalog::default(),
                    state_policy: ConnectorStatePolicy::default(),
                    native_executable: None,
                    wasi_component: None,
                },
                desired,
            )
            .unwrap();
            registry
                .state
                .write()
                .await
                .connectors
                .insert(connector_id, entry);
        }
        // Persisted history or peer status alone cannot create a local target.
        lifecycle
            .set_desired_state(
                &ConnectorId::from_static(ABSENT),
                DesiredRuntimeState::Enabled,
                None,
            )
            .await
            .unwrap();
        {
            let _transaction = registry.inventory_transaction.lock().await;
            registry.reconcile_lifecycle(&lifecycle).await.unwrap();
        }
        let state = crate::tests::dispatcher_app_state(
            Arc::clone(&registry),
            Arc::clone(&lifecycle),
            None,
            HashMap::new(),
        );
        let before = lifecycle
            .connector_status(&ConnectorId::from_static(RETAINED))
            .await
            .unwrap();
        let generation = registry.version();
        let Json(inventory) = handler(State(state)).await;
        assert_eq!(inventory.registry_version, generation);
        assert_eq!(
            inventory
                .connectors
                .iter()
                .map(|summary| summary.id.as_str())
                .collect::<Vec<_>>(),
            vec![DISABLED, RETAINED, UNINSTALLED]
        );
        assert!(inventory.connectors.iter().all(|summary| {
            !summary.health.is_available() && summary.last_health_check.is_none()
        }));
        assert!(!inventory.connectors[0].enabled);
        assert!(!inventory.connectors[2].enabled);
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert_eq!(registry.version(), generation);
        let after = lifecycle
            .connector_status(&ConnectorId::from_static(RETAINED))
            .await
            .unwrap();
        assert_eq!(after.desired_state, DesiredRuntimeState::Disabled);
        assert_eq!(after.observed_state, ObservedRuntimeState::Unknown);
        assert_eq!(after.last_journal_sequence, before.last_journal_sequence);
        let serialized = serde_json::to_string(&inventory).unwrap();
        for secret in [
            "runtime-path-sentinel",
            "private-argument-sentinel",
            "private-environment-sentinel",
            "private-configuration-sentinel",
        ] {
            assert!(!serialized.contains(secret));
        }
    }

    #[fcp_async_core::runtime::test]
    async fn lifecycle_inventory_requires_owner_admin_authority() {
        let lifecycle = Arc::new(HostAdminStateStore::new());
        let registry = Arc::new(
            SubprocessRegistry::from_configs_with_lifecycle(Vec::new(), None, &lifecycle)
                .await
                .unwrap(),
        );
        let mut state =
            crate::tests::dispatcher_app_state(registry, lifecycle, None, HashMap::new());
        Arc::get_mut(&mut state).unwrap().admin_bearer_token =
            Some(Arc::<str>::from("lifecycle-inventory-owner"));
        let app = Router::new()
            .route("/rpc/lifecycle", get(handler))
            .route_layer(from_fn_with_state(
                Arc::clone(&state),
                admin_auth_middleware,
            ))
            .with_state(state);
        for (authorization, zone, expected) in [
            (None, None, StatusCode::FORBIDDEN),
            (Some("Bearer wrong"), Some("z:owner"), StatusCode::FORBIDDEN),
            (
                Some("Bearer lifecycle-inventory-owner"),
                Some("z:work"),
                StatusCode::FORBIDDEN,
            ),
            (
                Some("Bearer lifecycle-inventory-owner"),
                Some("z:owner"),
                StatusCode::OK,
            ),
        ] {
            let mut request = Request::builder().uri("/rpc/lifecycle");
            if let Some(authorization) = authorization {
                request = request.header("authorization", authorization);
            }
            if let Some(zone) = zone {
                request = request.header(ADMIN_ZONE_HEADER, zone);
            }
            let response = app
                .clone()
                .oneshot(request.body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), expected);
        }
    }
}
