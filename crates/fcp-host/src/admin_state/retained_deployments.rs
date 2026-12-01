//! Private durable artifact history for restoring an admitted deployment.

use std::fmt;

use super::*;

const MAX_RETAINED_DEPLOYMENTS: usize = 128;
const MAX_CONNECTOR_DEPLOYMENTS: usize = 4;
const MAX_ARTIFACT_PATH_BYTES: usize = 4096;
const MAX_VERSION_BYTES: usize = 256;
const INVALID_METADATA: &str = "retained deployment metadata is invalid";

/// Artifact references and bindings captured from an admitted deployment.
///
/// The host retains no configuration or credential values here. Restoration
/// must independently verify the pinned artifacts, manifest binding and current
/// runtime settings before starting the selected deployment.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetainedDeployment {
    /// Canonical connector identity.
    pub connector_id: ConnectorId,
    /// Exact semantic version, including any prerelease and build metadata.
    pub version: Version,
    /// Previously admitted executable path.
    pub binary: String,
    /// SHA-256 pin of the previously admitted executable.
    pub binary_sha256: String,
    /// Previously admitted manifest path.
    pub manifest_path: String,
    /// Digest of the exact admitted manifest bytes.
    pub manifest_digest: [u8; 32],
    /// Length of the exact admitted manifest bytes.
    pub manifest_bytes: u64,
    /// Digest binding the deployment's complete runtime settings.
    pub runtime_config_digest: [u8; 32],
}

impl fmt::Debug for RetainedDeployment {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RetainedDeployment")
            .finish_non_exhaustive()
    }
}

impl RetainedDeployment {
    fn is_valid(&self) -> bool {
        let valid_path = |path: &str| {
            !path.is_empty() && path.len() <= MAX_ARTIFACT_PATH_BYTES && !path.contains('\0')
        };
        valid_path(&self.binary)
            && valid_path(&self.manifest_path)
            && self.binary_sha256.len() == 64
            && self
                .binary_sha256
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
            && self.version.to_string().len() <= MAX_VERSION_BYTES
            && self.manifest_bytes > 0
    }
}

/// Oldest-to-newest order makes eviction deterministic across restarts.
#[derive(Clone, Default, Serialize)]
#[serde(transparent)]
pub(super) struct RetainedDeployments(Vec<RetainedDeployment>);

impl fmt::Debug for RetainedDeployments {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RetainedDeployments")
            .field("count", &self.0.len())
            .finish()
    }
}

impl<'de> Deserialize<'de> for RetainedDeployments {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let records = Vec::<RetainedDeployment>::deserialize(deserializer)
            .map_err(|_| serde::de::Error::custom(INVALID_METADATA))?;
        if records.len() > MAX_RETAINED_DEPLOYMENTS {
            return Err(serde::de::Error::custom(INVALID_METADATA));
        }
        let mut versions = HashSet::new();
        let mut counts = HashMap::new();
        for record in &records {
            let count = counts.entry(&record.connector_id).or_insert(0usize);
            *count += 1;
            if !record.is_valid()
                || !versions.insert((&record.connector_id, &record.version))
                || *count > MAX_CONNECTOR_DEPLOYMENTS
            {
                return Err(serde::de::Error::custom(INVALID_METADATA));
            }
        }
        Ok(Self(records))
    }
}

impl RetainedDeployments {
    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn retain(&mut self, record: RetainedDeployment) {
        self.0.retain(|previous| {
            previous.connector_id != record.connector_id || previous.version != record.version
        });
        let count = self
            .0
            .iter()
            .filter(|item| item.connector_id == record.connector_id)
            .count();
        if count >= MAX_CONNECTOR_DEPLOYMENTS
            && let Some(oldest) = self
                .0
                .iter()
                .position(|item| item.connector_id == record.connector_id)
        {
            self.0.remove(oldest);
        }
        self.0.push(record);
        if self.0.len() > MAX_RETAINED_DEPLOYMENTS {
            self.0.remove(0);
        }
    }
}

impl HostAdminStateStore {
    /// Persist outgoing deployment descriptors before replacing their inventory.
    ///
    /// A batch is validated and committed atomically. Repeated connector/version
    /// pairs select the latest admitted descriptor. The most recently retained
    /// four versions per connector and 128 records overall survive eviction.
    /// Stores without a persistence path skip retention.
    ///
    /// # Errors
    /// Returns a value-free error for malformed metadata or failed persistence.
    pub async fn retain_deployments(&self, records: Vec<RetainedDeployment>) -> HostResult<()> {
        if self.state_path.is_none() || records.is_empty() {
            return Ok(());
        }
        if records.iter().any(|record| !record.is_valid()) {
            return Err(HostError::InvalidFilter(INVALID_METADATA.to_owned()));
        }
        self.apply_mutation(move |snapshot| {
            for record in records {
                snapshot.retained_deployments.retain(record);
            }
            Ok(())
        })
        .await
        .map_err(|_| {
            HostError::Unavailable("retained deployment persistence is unavailable".to_owned())
        })
    }

    /// Read the latest retained descriptor for one exact connector and version.
    ///
    /// This supplies artifact locations and bindings for a fresh admission.
    /// It grants no runtime authority and does not alter lifecycle intent.
    ///
    /// # Errors
    /// Refuses reads after an uncertain admin-state persistence failure.
    pub async fn retained_deployment(
        &self,
        connector_id: &ConnectorId,
        version: &Version,
    ) -> HostResult<Option<RetainedDeployment>> {
        let snapshot = self.state.read().await;
        if self.persistence_failed.load(Ordering::Acquire) {
            return Err(HostError::Unavailable(
                "retained deployment persistence is unavailable".to_owned(),
            ));
        }
        Ok(snapshot
            .retained_deployments
            .0
            .iter()
            .find(|record| &record.connector_id == connector_id && &record.version == version)
            .cloned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn deployment(connector: &str, patch: u64) -> RetainedDeployment {
        RetainedDeployment {
            connector_id: ConnectorId::new(connector, "test", "v1").unwrap(),
            version: Version::new(1, 0, patch),
            binary: format!("/private/releases/{connector}/{patch}/connector"),
            binary_sha256: "01".repeat(32),
            manifest_path: format!("/private/releases/{connector}/{patch}/manifest.toml"),
            manifest_digest: [2; 32],
            manifest_bytes: 100,
            runtime_config_digest: [3; 32],
        }
    }

    #[fcp_async_core::runtime::test]
    async fn retained_artifacts_survive_restart_and_stay_out_of_diagnostics() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("admin.json");
        let store = HostAdminStateStore::with_state_path(path.clone()).unwrap();
        let record = deployment("history", 1);
        store
            .retain_deployments(vec![record.clone()])
            .await
            .unwrap();
        let disk: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(disk["retained_deployments"][0]["binary"], record.binary);
        let exported = store.export_snapshot_json().await.unwrap();
        assert!(exported.get("retained_deployments").is_none());
        assert!(!exported.to_string().contains("/private/releases"));
        assert!(!format!("{:?}", &*store.state.read().await).contains("/private/releases"));
        assert_eq!(format!("{record:?}"), "RetainedDeployment { .. }");

        let reopened = HostAdminStateStore::with_state_path(path).unwrap();
        assert_eq!(
            reopened
                .retained_deployment(&record.connector_id, &record.version)
                .await
                .unwrap(),
            Some(record.clone()),
        );
        assert!(
            reopened
                .retained_deployment(&record.connector_id, &Version::new(1, 0, 2))
                .await
                .unwrap()
                .is_none()
        );
        assert!(reopened.state.read().await.journal.is_empty());
    }

    #[test]
    fn retained_history_enforces_per_connector_and_global_limits() {
        let mut history = RetainedDeployments::default();
        for patch in 0..6 {
            history.retain(deployment("history", patch));
        }
        assert_eq!(
            history
                .0
                .iter()
                .map(|record| record.version.patch)
                .collect::<Vec<_>>(),
            vec![2, 3, 4, 5]
        );
        let mut replacement = deployment("history", 3);
        replacement.binary_sha256 = "04".repeat(32);
        history.retain(replacement.clone());
        assert_eq!(history.0.len(), 4);
        assert_eq!(history.0.last(), Some(&replacement));

        for index in 0..128 {
            history.retain(deployment(&format!("connector-{index}"), 1));
        }
        assert_eq!(history.0.len(), MAX_RETAINED_DEPLOYMENTS);
        assert!(
            history
                .0
                .iter()
                .all(|record| record.connector_id != replacement.connector_id)
        );
        let recovered: RetainedDeployments =
            serde_json::from_value(serde_json::to_value(&history).unwrap()).unwrap();
        assert_eq!(recovered.0, history.0);
    }

    #[fcp_async_core::runtime::test]
    async fn invalid_retention_batch_does_not_publish_any_record() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("admin.json");
        let store = HostAdminStateStore::with_state_path(path.clone()).unwrap();
        let original = deployment("history", 1);
        store
            .retain_deployments(vec![original.clone()])
            .await
            .unwrap();
        let before = std::fs::read(&path).unwrap();
        let valid = deployment("history", 2);
        let mut invalid = deployment("history", 3);
        invalid.binary = "private-path".repeat(4096);
        let error = store
            .retain_deployments(vec![valid.clone(), invalid])
            .await
            .unwrap_err();
        assert!(!error.to_string().contains("private-path"));
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert!(
            store
                .retained_deployment(&valid.connector_id, &valid.version)
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            store
                .retained_deployment(&original.connector_id, &original.version)
                .await
                .unwrap(),
            Some(original)
        );
    }

    #[test]
    fn persisted_history_rejects_invalid_pins_duplicates_and_excess_records() {
        let record = deployment("history", 1);
        let mut invalid = record.clone();
        invalid.binary_sha256 = "private-invalid-pin".to_owned();
        let invalid_values = [
            serde_json::to_value(vec![invalid]).unwrap(),
            serde_json::to_value(vec![record.clone(), record.clone()]).unwrap(),
            serde_json::to_value(
                (0..5)
                    .map(|patch| deployment("history", patch))
                    .collect::<Vec<_>>(),
            )
            .unwrap(),
            serde_json::to_value(
                (0..129)
                    .map(|index| deployment(&format!("connector-{index}"), 1))
                    .collect::<Vec<_>>(),
            )
            .unwrap(),
        ];
        for value in invalid_values {
            let error = serde_json::from_value::<HostAdminStateSnapshot>(serde_json::json!({
                "retained_deployments": value,
            }))
            .unwrap_err();
            assert!(error.to_string().contains(INVALID_METADATA));
            assert!(!error.to_string().contains("private-invalid-pin"));
        }
        let old: HostAdminStateSnapshot = serde_json::from_str("{}").unwrap();
        assert!(old.retained_deployments.is_empty());
    }

    #[fcp_async_core::runtime::test]
    async fn persistence_failure_fences_retained_deployment_reads() {
        let directory = tempfile::tempdir().unwrap();
        let original_path = directory.path().join("admin.json");
        let mut store = HostAdminStateStore::with_state_path(original_path.clone()).unwrap();
        let record = deployment("history", 1);
        store
            .retain_deployments(vec![record.clone()])
            .await
            .unwrap();
        let obstruction = directory.path().join("file");
        std::fs::write(&obstruction, b"keep").unwrap();
        store.state_path = Some(obstruction.join("admin.json"));
        assert!(
            store
                .retain_deployments(vec![deployment("history", 2)])
                .await
                .is_err()
        );
        assert!(
            store
                .retained_deployment(&record.connector_id, &record.version)
                .await
                .is_err()
        );
        let reopened = HostAdminStateStore::with_state_path(original_path).unwrap();
        assert_eq!(
            reopened
                .retained_deployment(&record.connector_id, &record.version)
                .await
                .unwrap(),
            Some(record)
        );
    }

    #[fcp_async_core::runtime::test]
    async fn memory_only_host_skips_retention() {
        let store = HostAdminStateStore::new();
        let record = deployment("history", 1);
        store
            .retain_deployments(vec![record.clone()])
            .await
            .unwrap();
        assert!(
            store
                .retained_deployment(&record.connector_id, &record.version)
                .await
                .unwrap()
                .is_none()
        );
    }
}
