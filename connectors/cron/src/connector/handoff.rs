//! Same-deployment custody of the durable Cron catalog.
//!
//! Checkpoint and restore take exclusive connector access. All catalog effects
//! complete synchronously under the catalog mutex, so closing admission leaves
//! no autonomous work to drain. The database keeps its exclusive writer lock;
//! only its identity and exact content frontier enter host lifecycle metadata.

use std::sync::atomic::AtomicBool;
use std::time::Duration;

use fcp_core::{
    CONNECTOR_HANDOFF_DEPLOYMENT_DIGEST_ENV, CONNECTOR_HANDOFF_RESTORE_ID_ENV,
    ConnectorCheckpointBinding, ObjectId,
};

use super::*;
use crate::storage::CatalogCheckpoint;

const STATE_SCHEMA: &str = "fcp.cron.sqlite.v1";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CatalogHandoff {
    catalog: CatalogCheckpoint,
    provisioning: ProvisioningPolicy,
}

struct Startup {
    deployment_digest: Option<String>,
    restore_id: Option<ObjectId>,
}

impl Startup {
    fn parse(
        deployment_digest: Option<String>,
        restore_id: Option<String>,
    ) -> Result<Self, &'static str> {
        if deployment_digest.as_ref().is_some_and(|digest| {
            digest.len() != 64
                || !digest
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        }) {
            return Err("invalid host deployment digest");
        }
        if restore_id.is_some() && deployment_digest.is_none() {
            return Err("restore startup requires a host deployment digest");
        }
        let restore_id = restore_id
            .map(|id| id.parse().map_err(|_| "invalid restore checkpoint id"))
            .transpose()?;
        Ok(Self {
            deployment_digest,
            restore_id,
        })
    }
}

pub(super) struct NativeHandoff {
    startup: Result<Startup, &'static str>,
    pending: Option<ConnectorCheckpointRequest>,
    checkpoint: Option<ConnectorCheckpoint>,
    restored: Option<ConnectorRestoreReceipt>,
    execution_started: AtomicBool,
    stopped: bool,
}

fn refused(message: impl std::fmt::Display) -> FcpError {
    invalid(&format!("Cron native checkpoint: {message}"))
}

fn environment(name: &str) -> Result<Option<String>, &'static str> {
    match std::env::var(name) {
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            Err("checkpoint startup environment is not UTF-8")
        }
    }
}

impl NativeHandoff {
    pub(super) fn from_environment() -> Self {
        let startup = environment(CONNECTOR_HANDOFF_DEPLOYMENT_DIGEST_ENV).and_then(|digest| {
            environment(CONNECTOR_HANDOFF_RESTORE_ID_ENV)
                .and_then(|restore| Startup::parse(digest, restore))
        });
        Self::new(startup)
    }

    fn new(startup: Result<Startup, &'static str>) -> Self {
        Self {
            startup,
            pending: None,
            checkpoint: None,
            restored: None,
            execution_started: AtomicBool::new(false),
            stopped: false,
        }
    }

    fn startup(&self) -> FcpResult<&Startup> {
        self.startup.as_ref().map_err(refused)
    }

    fn require_session_change(&self) -> FcpResult<()> {
        self.startup()?;
        if self.pending.is_some() || self.stopped {
            return Err(refused(
                "checkpoint custody cannot reopen admission or change session",
            ));
        }
        Ok(())
    }

    pub(super) fn require_configure(&self, configured: bool) -> FcpResult<()> {
        self.require_session_change()?;
        if self.startup()?.deployment_digest.is_some()
            && (configured
                || self.restored.is_some()
                || self.execution_started.load(Ordering::Acquire))
        {
            return Err(refused(
                "managed checkpoint deployments cannot release custody by reconfiguration",
            ));
        }
        Ok(())
    }

    pub(super) fn require_configuration(&self, policy: &ProvisioningPolicy) -> FcpResult<()> {
        if self.startup()?.deployment_digest.is_some() && !policy.state_store.durable() {
            return Err(refused(
                "managed checkpoint deployments require the SQLite backend",
            ));
        }
        Ok(())
    }

    pub(super) fn requires_restore(&self) -> FcpResult<bool> {
        Ok(self.startup()?.restore_id.is_some())
    }

    pub(super) fn require_handshake(&self) -> FcpResult<()> {
        self.require_session_change()?;
        if self.restored.is_some() {
            return Err(refused(
                "restored custody must retain the instance named by its receipt",
            ));
        }
        Ok(())
    }

    pub(super) fn require_execution(&self) -> FcpResult<()> {
        self.require_session_change()?;
        if self.requires_restore()? && self.restored.is_none() {
            return Err(refused(
                "restore-mode process has not verified its required catalog checkpoint",
            ));
        }
        Ok(())
    }

    pub(super) fn mark_execution_started(&self) {
        self.execution_started.store(true, Ordering::Release);
    }

    pub(super) fn shutdown(&mut self) {
        if self.retains_writer_custody() {
            // A managed source or candidate cannot be reused after releasing
            // its lock. Ordinary unmanaged lifecycle behavior is preserved.
            self.stopped = true;
        }
    }

    pub(super) fn retains_writer_custody(&self) -> bool {
        self.startup
            .as_ref()
            .is_ok_and(|startup| startup.deployment_digest.is_some())
    }

    pub(super) fn phase(&self) -> &'static str {
        match self.startup.as_ref() {
            Err(_) => "invalid_startup",
            Ok(_) if self.stopped => "stopped",
            Ok(_) if self.pending.is_some() => "quiesced",
            Ok(startup) if startup.restore_id.is_some() && self.restored.is_none() => {
                "awaiting_restore"
            }
            Ok(_) if self.restored.is_some() && !self.execution_started.load(Ordering::Acquire) => {
                "restored_paused"
            }
            Ok(startup) if startup.deployment_digest.is_some() => "active",
            Ok(_) => "unmanaged",
        }
    }
}

fn require_deadline(deadline: Instant) -> FcpResult<()> {
    if Instant::now() >= deadline {
        return Err(refused(
            "deadline expired; retain custody and retry the same handoff",
        ));
    }
    Ok(())
}

impl CronConnector {
    fn checkpoint_session(&self) -> FcpResult<(ConnectorCheckpointBinding, InstanceId)> {
        self.base.check_ready()?;
        let startup = self.native_handoff.startup()?;
        if self.native_handoff.stopped {
            return Err(refused("managed checkpoint process has stopped"));
        }
        let authority = self
            .authority
            .as_ref()
            .filter(|authority| authority.is_established())
            .ok_or(FcpError::NotHandshaken)?;
        let catalog = self.catalog.lock();
        catalog.check_storage()?;
        if !catalog.provisioning.state_store.durable() || catalog.store.is_none() {
            return Err(refused(
                "checkpoint handoff requires an exclusive SQLite catalog",
            ));
        }
        let deployment_digest = startup
            .deployment_digest
            .as_ref()
            .ok_or_else(|| refused("checkpoint protocol was not enabled at process startup"))?;
        Ok((
            ConnectorCheckpointBinding {
                connector_id: ConnectorId::from_static("fcp.cron"),
                // The manifest and handshake both bind this catalog to z:work.
                zone_id: ZoneId::work(),
                deployment_digest: deployment_digest.clone(),
            },
            authority.instance_id().clone(),
        ))
    }

    /// Quiesce a durable catalog and retain its exact frontier and writer lock.
    pub async fn handle_checkpoint(
        &mut self,
        params: serde_json::Value,
    ) -> FcpResult<serde_json::Value> {
        let request = ConnectorCheckpointRequest::from_value(params).map_err(refused)?;
        encode(self.checkpoint_catalog(request)?)
    }

    pub(super) fn checkpoint_catalog(
        &mut self,
        request: ConnectorCheckpointRequest,
    ) -> FcpResult<ConnectorCheckpoint> {
        let started = Instant::now();
        let (binding, instance_id) = self.checkpoint_session()?;
        request
            .validate_for(&binding, &instance_id)
            .map_err(refused)?;
        let deadline = started + Duration::from_millis(request.deadline_ms);
        if self.native_handoff.requires_restore()? && self.native_handoff.restored.is_none() {
            return Err(refused("cannot checkpoint an unrestored candidate"));
        }
        if let Some(pending) = &self.native_handoff.pending {
            if pending.binding != request.binding
                || pending.custody_id != request.custody_id
                || pending.source_instance_id != request.source_instance_id
            {
                return Err(refused("another handoff already owns this writer"));
            }
        } else {
            // &mut self excludes in-flight invokes, whose effects are fully
            // synchronous. Keep denial and writer ownership even on failure.
            self.native_handoff.pending = Some(request.clone());
        }
        require_deadline(deadline)?;
        let catalog = self.catalog.get_mut();
        let frontier = CatalogHandoff {
            catalog: catalog
                .store
                .as_mut()
                .ok_or_else(|| refused("durable catalog custody is missing"))?
                .handoff_checkpoint()?,
            provisioning: catalog.provisioning.clone(),
        };
        if let Some(checkpoint) = &self.native_handoff.checkpoint {
            checkpoint.validate_for(&request).map_err(refused)?;
            let retained: CatalogHandoff = serde_json::from_value(checkpoint.state.clone())
                .map_err(|_| refused("retained catalog commitment is invalid"))?;
            if frontier != retained {
                return Err(refused("catalog changed after checkpoint custody began"));
            }
        } else {
            self.native_handoff.checkpoint = Some(
                ConnectorCheckpoint::new(&request, STATE_SCHEMA, encode(frontier)?)
                    .map_err(refused)?,
            );
        }
        require_deadline(deadline)?;
        let checkpoint = self
            .native_handoff
            .checkpoint
            .as_ref()
            .ok_or_else(|| refused("checkpoint custody has no committed frontier"))?;
        info!(event = "cron_checkpoint_ready", custody_id = %checkpoint.custody_id,
            checkpoint_id = %checkpoint.checkpoint_id, "Cron catalog quiesced with durable custody");
        Ok(checkpoint.clone())
    }

    /// Verify the startup-pinned checkpoint before accepting fresh authority.
    pub async fn handle_restore(
        &mut self,
        params: serde_json::Value,
    ) -> FcpResult<serde_json::Value> {
        let request = ConnectorRestoreRequest::from_value(params).map_err(refused)?;
        encode(self.restore_catalog(request)?)
    }

    pub(super) fn restore_catalog(
        &mut self,
        request: ConnectorRestoreRequest,
    ) -> FcpResult<ConnectorRestoreReceipt> {
        let started = Instant::now();
        let (binding, instance_id) = self.checkpoint_session()?;
        request
            .validate_for(&binding, &instance_id)
            .map_err(refused)?;
        let deadline = started + Duration::from_millis(request.deadline_ms);
        if self.native_handoff.startup()?.restore_id != Some(request.checkpoint.checkpoint_id)
            || request.checkpoint.state_schema != STATE_SCHEMA
        {
            return Err(refused(
                "checkpoint does not match this process's required restore",
            ));
        }
        if self.native_handoff.pending.is_some()
            || self
                .native_handoff
                .execution_started
                .load(Ordering::Acquire)
        {
            return Err(refused(
                "restore requires a paused instance before its first execution",
            ));
        }
        if let Some(receipt) = &self.native_handoff.restored {
            receipt.validate_for(&request).map_err(refused)?;
        }
        let expected: CatalogHandoff = serde_json::from_value(request.checkpoint.state.clone())
            .map_err(|_| refused("checkpoint catalog commitment is invalid"))?;
        require_deadline(deadline)?;
        let catalog = self.catalog.get_mut();
        if catalog.provisioning != expected.provisioning {
            return Err(refused(
                "restored catalog policy differs from the checkpoint",
            ));
        }
        catalog
            .store
            .as_mut()
            .ok_or_else(|| refused("durable catalog custody is missing"))?
            .verify_handoff_checkpoint(&expected.catalog)?;
        require_deadline(deadline)?;
        let receipt = ConnectorRestoreReceipt::new(&request).map_err(refused)?;
        self.native_handoff.restored = Some(receipt.clone());
        info!(event = "cron_checkpoint_restored", custody_id = %request.checkpoint.custody_id,
            checkpoint_id = %request.checkpoint.checkpoint_id, target_instance_id = %instance_id,
            "Cron catalog restored into a paused exclusive writer");
        Ok(receipt)
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use fcp_crypto::ed25519::Ed25519SigningKey;

    use super::*;

    const DEPLOYMENT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn managed(restore: Option<ObjectId>) -> NativeHandoff {
        NativeHandoff::new(Startup::parse(
            Some(DEPLOYMENT.to_owned()),
            restore.map(|id| id.to_string()),
        ))
    }

    // File-backed fixtures avoid changing process-global environment. Native
    // integration tests separately exercise configure, handshake, and JSONL.
    fn connector(path: &Path, restore: Option<ObjectId>) -> CronConnector {
        let (store, snapshot) = if restore.is_some() {
            SqliteStore::open_for_restore(path).unwrap()
        } else {
            SqliteStore::open(path).unwrap()
        };
        let mut connector = CronConnector::new();
        connector.native_handoff = managed(restore);
        let catalog = connector.catalog.get_mut();
        catalog.store = Some(store);
        catalog.provisioning.state_store.backend = StateStoreBackend::Sqlite;
        catalog.schedules = snapshot.schedules;
        catalog.executions = snapshot.executions;
        catalog.lease_seq = snapshot.lease_seq;
        let key = Ed25519SigningKey::from_bytes(&[7; 32]).unwrap();
        let mut authority = StandaloneSession::new(MANIFEST_TOML).unwrap();
        let response = authority
            .handshake(HandshakeRequest {
                protocol_version: "2.0".to_owned(),
                zone: ZoneId::work(),
                zone_dir: None,
                host_public_key: key.verifying_key().to_bytes(),
                nonce: [9; 32],
                capabilities_requested: vec![CapabilityId::from_static("cron.schedules.read")],
                host: None,
                transport_caps: None,
                requested_instance_id: None,
            })
            .unwrap();
        connector.base.instance_id = authority.instance_id().clone();
        connector.session_id = Some(response.session_id.to_string());
        connector.authority = Some(authority);
        connector.configured = true;
        connector.base.set_configured(true);
        connector.base.set_handshaken(true);
        connector
    }

    fn checkpoint_request(connector: &CronConnector) -> ConnectorCheckpointRequest {
        let (binding, source_instance_id) = connector.checkpoint_session().unwrap();
        ConnectorCheckpointRequest {
            binding,
            source_instance_id,
            custody_id: Uuid::new_v4(),
            deadline_ms: 30_000,
        }
    }

    #[test]
    fn startup_pins_reject_invalid_restore_and_preserve_unmanaged_lifecycle() {
        let unmanaged = NativeHandoff::new(Startup::parse(None, None));
        unmanaged.require_configure(true).unwrap();
        unmanaged
            .require_configuration(&ProvisioningPolicy::default())
            .unwrap();
        unmanaged.require_execution().unwrap();
        assert_eq!(unmanaged.phase(), "unmanaged");
        for (digest, restore) in [
            (None, Some("11".repeat(32))),
            (Some("a".repeat(63)), None),
            (Some("A".repeat(64)), None),
            (Some(DEPLOYMENT.to_owned()), Some("invalid".to_owned())),
        ] {
            let state = NativeHandoff::new(Startup::parse(digest, restore));
            assert!(state.require_configure(false).is_err());
            assert!(state.require_handshake().is_err());
            assert!(state.require_execution().is_err());
            assert_eq!(state.phase(), "invalid_startup");
        }
        let mut candidate = managed(Some(ObjectId::from_bytes([4; 32])));
        candidate.require_configure(false).unwrap();
        assert!(candidate.require_configure(true).is_err());
        assert!(
            candidate
                .require_configuration(&ProvisioningPolicy::default())
                .is_err()
        );
        assert!(candidate.require_execution().is_err());
        assert_eq!(candidate.phase(), "awaiting_restore");
        candidate.shutdown();
        assert!(candidate.require_configure(false).is_err());
        assert!(candidate.require_handshake().is_err());
        assert_eq!(candidate.phase(), "stopped");
    }

    #[test]
    fn checkpoint_binds_scope_and_private_catalog_without_releasing_the_writer() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("cron.sqlite3");
        let mut source = connector(&path, None);
        let catalog = source.catalog.get_mut();
        catalog.advance_lease(91).unwrap();
        let (_, edit) = catalog
            .prepare_result(
                "cron.schedules.create",
                &json!({
                    "name": "private-schedule", "expression": "* * * * *",
                    "target_operation": "private.target", "payload": {"secret": "s".repeat(80_000)},
                }),
                0,
            )
            .unwrap();
        catalog.publish(edit).unwrap();
        let expected_schedules = serde_json::to_value(&catalog.schedules).unwrap();
        let request = checkpoint_request(&source);
        for wrong in [
            ConnectorCheckpointRequest {
                source_instance_id: InstanceId::new(),
                ..request.clone()
            },
            ConnectorCheckpointRequest {
                binding: ConnectorCheckpointBinding {
                    zone_id: ZoneId::private(),
                    ..request.binding.clone()
                },
                ..request.clone()
            },
            ConnectorCheckpointRequest {
                deadline_ms: 0,
                ..request.clone()
            },
        ] {
            assert!(source.checkpoint_catalog(wrong).is_err());
            source.native_handoff.require_execution().unwrap();
        }
        let checkpoint = source.checkpoint_catalog(request.clone()).unwrap();
        checkpoint.validate_for(&request).unwrap();
        let wire = serde_json::to_string(&checkpoint).unwrap();
        assert!(wire.len() < 2048);
        assert!(!wire.contains("private-schedule"));
        assert!(!wire.contains("private.target"));
        assert!(!wire.contains(&"s".repeat(128)));
        assert_eq!(
            checkpoint,
            source
                .checkpoint_catalog(ConnectorCheckpointRequest {
                    deadline_ms: 20_000,
                    ..request.clone()
                })
                .unwrap()
        );
        assert!(
            source
                .checkpoint_catalog(ConnectorCheckpointRequest {
                    custody_id: Uuid::new_v4(),
                    ..request.clone()
                })
                .is_err()
        );
        assert!(source.native_handoff.require_execution().is_err());
        assert!(source.native_handoff.require_handshake().is_err());
        assert!(source.native_handoff.require_configure(true).is_err());
        assert!(SqliteStore::open_for_restore(&path).is_err());
        drop(source);

        let mut target = connector(&path, Some(checkpoint.checkpoint_id));
        let restore = ConnectorRestoreRequest {
            checkpoint,
            target_instance_id: target.instance_id().clone(),
            deadline_ms: 30_000,
        };
        assert!(target.native_handoff.require_execution().is_err());
        let receipt = target.restore_catalog(restore.clone()).unwrap();
        receipt.validate_for(&restore).unwrap();
        assert_eq!(receipt, target.restore_catalog(restore.clone()).unwrap());
        assert_eq!(target.native_handoff.phase(), "restored_paused");
        assert!(SqliteStore::open_for_restore(&path).is_err());
        assert_eq!(
            serde_json::to_value(&target.catalog.get_mut().schedules).unwrap(),
            expected_schedules
        );
        assert_eq!(target.catalog.get_mut().lease_seq, Some(91));
        target.native_handoff.require_execution().unwrap();
        target.native_handoff.mark_execution_started();
        assert!(target.restore_catalog(restore).is_err());
        assert!(target.native_handoff.require_handshake().is_err());
        let next = checkpoint_request(&target);
        assert!(
            target.checkpoint_catalog(next).is_ok(),
            "a restored process can later hand off again"
        );
    }

    #[test]
    fn restore_refuses_changed_policy_wrong_pin_and_intervening_catalog_write() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("cron.sqlite3");
        let mut source = connector(&path, None);
        let request = checkpoint_request(&source);
        let checkpoint = source.checkpoint_catalog(request).unwrap();
        drop(source);
        let mut target = connector(&path, Some(ObjectId::from_bytes([8; 32])));
        let mut restore = ConnectorRestoreRequest {
            checkpoint: checkpoint.clone(),
            target_instance_id: target.instance_id().clone(),
            deadline_ms: 30_000,
        };
        assert!(target.restore_catalog(restore.clone()).is_err());
        target.native_handoff = managed(Some(checkpoint.checkpoint_id));
        target
            .catalog
            .get_mut()
            .provisioning
            .clock
            .max_clock_skew_seconds += 1;
        assert!(target.restore_catalog(restore.clone()).is_err());
        assert!(target.native_handoff.require_execution().is_err());
        drop(target);

        let (mut store, _) = SqliteStore::open(&path).unwrap();
        store.commit(Some(999), StoreEdit::None, 100_000).unwrap();
        drop(store);
        let mut target = connector(&path, Some(checkpoint.checkpoint_id));
        restore.target_instance_id = target.instance_id().clone();
        assert!(target.restore_catalog(restore).is_err());
        assert_eq!(target.catalog.get_mut().lease_seq, Some(999));
        assert!(target.native_handoff.require_execution().is_err());
        assert!(SqliteStore::open_for_restore(&path).is_err());
    }

    #[fcp_async_core::runtime::test]
    async fn managed_shutdown_retains_writer_until_the_connector_is_dropped() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("cron.sqlite3");
        let mut source = connector(&path, None);
        let request = checkpoint_request(&source);
        source.checkpoint_catalog(request).unwrap();
        source.handle_shutdown(json!({})).await.unwrap();
        assert_eq!(source.native_handoff.phase(), "stopped");
        assert!(SqliteStore::open_for_restore(&path).is_err());
        assert!(source.handle_configure(json!({})).await.is_err());
        drop(source);
        assert!(SqliteStore::open_for_restore(&path).is_ok());
    }
}
