//! Recover prior pinned artifacts without retaining another copy of credentials.
//!
//! Inventory publication remembers admitted stateless deployments. The retained
//! settings digest binds every runtime option, including credentials and zone
//! policy. Automatic selection requires those settings to still match, then
//! uses the ordinary verified restoration path to admit the saved artifacts.

use fcp_host::RetainedDeployment;

use super::*;

pub(super) fn runtime_config_digest(config: &ConnectorConfig) -> HostResult<[u8; 32]> {
    let mut runtime = serde_json::to_value(config)
        .map_err(|_| HostError::Internal("cannot bind retained deployment settings".to_owned()))?;
    let fields = runtime.as_object_mut().ok_or_else(|| {
        HostError::Internal("cannot bind retained deployment settings".to_owned())
    })?;
    for field in [
        "binary",
        "binary_sha256",
        "manifest_path",
        "name",
        "description",
        "version",
    ] {
        fields.remove(field);
    }
    runtime.sort_all_objects();
    let encoded = serde_json::to_vec(&runtime)
        .map_err(|_| HostError::Internal("cannot bind retained deployment settings".to_owned()))?;
    let mut hasher = blake3::Hasher::new_derive_key("fcp.host.rollout.runtime-config.v1");
    hasher.update(&encoded);
    Ok(*hasher.finalize().as_bytes())
}

fn retained_deployment(entry: &RegistryEntry) -> HostResult<Option<RetainedDeployment>> {
    if entry.state_policy.model != ConnectorStateKind::Stateless {
        return Ok(None);
    }
    let config = &entry.config;
    let (Some(binary_sha256), Some(manifest_path), Some(version), Some(manifest_digest)) = (
        config.binary_sha256.as_ref(),
        config.manifest_path.as_ref(),
        config.version.as_ref(),
        entry.state_policy.manifest_digest,
    ) else {
        return Ok(None);
    };
    if entry.admitted_native_executable().is_none() && entry.admitted_wasi_component().is_none() {
        return Ok(None);
    }
    // Paths are used again only after exact executable and manifest admission.
    // Oversized metadata does not turn an otherwise valid update into failure.
    if config.binary.len() > 4096 || manifest_path.len() > 4096 || version.len() > 256 {
        return Ok(None);
    }
    let version = semver::Version::parse(version).map_err(|_| {
        HostError::Internal("admitted deployment has an invalid version".to_owned())
    })?;
    Ok(Some(RetainedDeployment {
        connector_id: config.id.parse().map_err(|_| {
            HostError::Internal("admitted deployment has an invalid connector identity".to_owned())
        })?,
        version,
        binary: config.binary.clone(),
        binary_sha256: binary_sha256.clone(),
        manifest_path: manifest_path.clone(),
        manifest_digest,
        manifest_bytes: entry.state_policy.manifest_bytes,
        runtime_config_digest: runtime_config_digest(config)?,
    }))
}

/// Persist the outgoing deployment before publication can retire its runtime.
/// Cancellation can leave an extra record of the still-current deployment,
/// which is harmless: selection also requires the rollout's previous version.
pub(super) async fn remember(
    registry: &SubprocessRegistry,
    prepared: &PreparedRegistryApply,
    lifecycle: &HostAdminStateStore,
) -> HostResult<()> {
    let records = {
        let state = registry.state.read().await;
        registry.require_generation(prepared.plan.source_version)?;
        let mut records = Vec::new();
        for (id, next) in &prepared.plan.next_configs {
            if let Some(current) = state.connectors.get(id)
                && current.config != *next
                && let Some(record) = retained_deployment(current)?
            {
                records.push(record);
            }
        }
        records.sort_by(|left, right| left.connector_id.as_str().cmp(right.connector_id.as_str()));
        records
    };
    lifecycle.retain_deployments(records).await
}

/// Reconstruct only the artifact fields of an otherwise identical deployment.
/// The caller holds inventory ownership through selection and restoration.
pub(super) async fn select(
    state: &AppState,
    connector_id: &ConnectorId,
    version: &semver::Version,
) -> HostResult<(ConnectorConfig, ConnectorStatePolicy)> {
    let retained = state
        .lifecycle
        .retained_deployment(connector_id, version)
        .await?
        .ok_or_else(|| {
            HostError::Unavailable(
                "no retained pinned deployment matches the rollback version; supply an explicit pinned rollback target"
                    .to_owned(),
            )
        })?;
    let (current, _) = lifecycle_runtime::selected_entry(&state.registry, connector_id).await?;
    if current.state_policy.model != ConnectorStateKind::Stateless
        || runtime_config_digest(&current.config)? != retained.runtime_config_digest
    {
        return Err(HostError::Unavailable(
            "retained rollback settings differ from the current deployment; supply an explicit pinned rollback target"
                .to_owned(),
        ));
    }
    let mut target = current.config.clone();
    target.binary = retained.binary;
    target.binary_sha256 = Some(retained.binary_sha256);
    target.manifest_path = Some(retained.manifest_path);
    target.version = Some(retained.version.to_string());
    let binding = ConnectorStatePolicy {
        model: ConnectorStateKind::Stateless,
        manifest_digest: Some(retained.manifest_digest),
        manifest_bytes: retained.manifest_bytes,
    };
    Ok((target, binding))
}

pub(super) async fn rollback(
    state: &AppState,
    connector_id: ConnectorId,
    to_version: semver::Version,
    reason: Option<String>,
) -> HostResult<fcp_host::ConnectorPinnedRollbackResponse> {
    let deadline = Instant::now() + verified_rollback::ROLLBACK_TIMEOUT;
    fcp_async_core::time::timeout(verified_rollback::ROLLBACK_TIMEOUT, async {
        let transaction = state.registry.inventory_transaction.lock().await;
        state
            .lifecycle
            .validate_runtime_rollback(&connector_id, &to_version)
            .await
            .map_err(|error| match error {
                fcp_kernel::LifecycleError::NoRollbackTarget => HostError::InvalidFilter(
                    "requested rollback version must match the recorded previous deployment"
                        .to_owned(),
                ),
                error => map_lifecycle_host_error(error),
            })?;
        let (connector, binding) = select(state, &connector_id, &to_version).await?;
        let request = fcp_host::ConnectorPinnedRollbackRequest {
            connector_id: connector_id.to_string(),
            to_version,
            connector,
            reason,
        };
        let (completed, _transaction) =
            verified_rollback::restore(state, request, deadline, transaction, Some(binding))
                .await?;
        Ok(completed.response)
    })
    .await
    .map_err(|_| verified_rollback::timeout_error())?
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> ConnectorConfig {
        serde_json::from_value(json!({
            "id": "fcp.test.history:utility:1.0.0",
            "binary": "/releases/v1/connector",
            "binary_sha256": "01".repeat(32),
            "manifest_path": "/releases/v1/manifest.toml",
            "version": "1.0.0",
            "allowed_zones": ["z:work"],
            "allowed_operations": ["test.echo"],
            "env": {"API_TOKEN": "private-credential"},
            "config": {"tenant": "one"}
        }))
        .unwrap()
    }

    #[test]
    fn artifact_changes_preserve_the_runtime_settings_binding() {
        let original = config();
        let mut target = original.clone();
        target.binary = "/releases/v2/connector".to_owned();
        target.binary_sha256 = Some("02".repeat(32));
        target.manifest_path = Some("/releases/v2/manifest.toml".to_owned());
        target.version = Some("2.0.0".to_owned());
        target.name = Some("Updated display name".to_owned());
        assert_eq!(
            runtime_config_digest(&original).unwrap(),
            runtime_config_digest(&target).unwrap()
        );
    }

    #[test]
    fn runtime_settings_binding_covers_authority_credentials_and_process_options() {
        let original = config();
        let expected = runtime_config_digest(&original).unwrap();
        for (field, value) in [
            ("env", json!({"API_TOKEN": "rotated-credential"})),
            ("config", json!({"tenant": "two"})),
            ("allowed_zones", json!(["z:private"])),
            ("allowed_operations", json!(["test.write"])),
            ("args", json!(["--changed-behavior"])),
            ("enforce_empty_allow_lists", json!(true)),
            ("cancellation_deadline_ms", json!(50)),
        ] {
            let mut changed = serde_json::to_value(&original).unwrap();
            changed[field] = value;
            let changed: ConnectorConfig = serde_json::from_value(changed).unwrap();
            assert_ne!(
                expected,
                runtime_config_digest(&changed).unwrap(),
                "{field}"
            );
        }
    }

    #[test]
    fn settings_binding_is_independent_of_json_object_order() {
        let mut original = config();
        original.config =
            Some(serde_json::from_str(r#"{"tenant":"one","options":{"b":2,"a":1}}"#).unwrap());
        let mut reordered = original.clone();
        reordered.config =
            Some(serde_json::from_str(r#"{"options":{"a":1,"b":2},"tenant":"one"}"#).unwrap());
        assert_eq!(
            runtime_config_digest(&original).unwrap(),
            runtime_config_digest(&reordered).unwrap()
        );
    }
}
