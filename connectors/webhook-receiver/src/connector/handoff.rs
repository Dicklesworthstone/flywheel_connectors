//! Local checkpoint custody for the receiver's encrypted acceptance journal.
//!
//! All receiver effects run under `&mut self` on the serial control transport.
//! Closing admission therefore quiesces the writer before its frontier is
//! captured. State remains encrypted on disk; the host retains only an exact
//! authenticated-journal commitment and never receives endpoint secrets.

use std::time::Duration;

use fcp_core::{
    CONNECTOR_HANDOFF_DEPLOYMENT_DIGEST_ENV, CONNECTOR_HANDOFF_RESTORE_ID_ENV, ConnectorCheckpoint,
    ConnectorCheckpointBinding, ConnectorCheckpointRequest, ConnectorRestoreReceipt,
    ConnectorRestoreRequest, InstanceId,
};

use super::*;
use crate::persistence::JournalCheckpoint;

const STATE_SCHEMA: &str = "fcp.webhook-receiver.journal.v1";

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
            return Err("invalid host checkpoint deployment digest");
        }
        if restore_id.is_some() && deployment_digest.is_none() {
            return Err("restore startup requires a host deployment digest");
        }
        let restore_id = restore_id
            .map(|id| {
                id.parse::<ObjectId>()
                    .map_err(|_| "invalid restore checkpoint id")
            })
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
    execution_started: bool,
    stopped: bool,
}

fn invalid(message: impl std::fmt::Display) -> FcpError {
    invalid_request(&format!("Webhook native checkpoint: {message}"))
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
                .and_then(|restore_id| Startup::parse(digest, restore_id))
        });
        Self::new(startup)
    }

    fn new(startup: Result<Startup, &'static str>) -> Self {
        Self {
            startup,
            pending: None,
            checkpoint: None,
            restored: None,
            execution_started: false,
            stopped: false,
        }
    }

    fn startup(&self) -> FcpResult<&Startup> {
        self.startup.as_ref().map_err(invalid)
    }

    fn require_session_change(&self) -> FcpResult<()> {
        self.startup()?;
        if self.pending.is_some() || self.stopped {
            return Err(invalid(
                "checkpoint custody cannot change session or reopen admission",
            ));
        }
        Ok(())
    }

    pub(super) fn require_configure(&self, configured: bool) -> FcpResult<()> {
        self.require_session_change()?;
        if self.startup()?.deployment_digest.is_some()
            && (configured || self.restored.is_some() || self.execution_started)
        {
            return Err(invalid(
                "managed checkpoint deployments cannot release writer custody by reconfiguration",
            ));
        }
        Ok(())
    }

    pub(super) fn require_configuration(&self, config: &WebhookReceiverConfig) -> FcpResult<()> {
        if self.startup()?.deployment_digest.is_some()
            && !config
                .storage
                .as_ref()
                .is_some_and(|storage| !storage.initialize)
        {
            return Err(invalid(
                "managed checkpoint deployments require previously provisioned durable storage",
            ));
        }
        Ok(())
    }

    pub(super) fn require_handshake(&self) -> FcpResult<()> {
        self.require_session_change()?;
        if self.restored.is_some() {
            return Err(invalid(
                "restored custody must retain the instance named by its receipt",
            ));
        }
        Ok(())
    }

    pub(super) fn require_execution(&self) -> FcpResult<()> {
        self.require_session_change()?;
        if self.startup()?.restore_id.is_some() && self.restored.is_none() {
            return Err(invalid(
                "restore-mode process has not verified its required journal checkpoint",
            ));
        }
        Ok(())
    }

    pub(super) fn mark_execution_started(&mut self) {
        self.execution_started = true;
    }

    pub(super) fn shutdown(&mut self) {
        // Ordinary unmanaged instances keep their existing reusable lifecycle.
        // A managed instance can never reopen after relinquishing its writer.
        if self
            .startup
            .as_ref()
            .is_ok_and(|startup| startup.deployment_digest.is_some())
        {
            self.stopped = true;
        }
    }

    pub(super) fn phase(&self) -> &'static str {
        match self.startup.as_ref() {
            Err(_) => "invalid_startup",
            Ok(_) if self.stopped => "stopped",
            Ok(_) if self.pending.is_some() => "quiesced",
            Ok(startup) if startup.restore_id.is_some() && self.restored.is_none() => {
                "awaiting_restore"
            }
            Ok(_) if self.restored.is_some() && !self.execution_started => "restored_paused",
            Ok(startup) if startup.deployment_digest.is_some() => "active",
            Ok(_) => "unmanaged",
        }
    }
}

fn require_deadline(deadline: Instant) -> FcpResult<()> {
    if Instant::now() >= deadline {
        return Err(invalid(
            "checkpoint deadline expired; retain custody and retry the same handoff",
        ));
    }
    Ok(())
}

impl WebhookReceiverConnector {
    fn native_checkpoint_session(&self) -> FcpResult<(ConnectorCheckpointBinding, InstanceId)> {
        self.base.check_ready()?;
        self.require_storage_ready()?;
        let startup = self.native_handoff.startup()?;
        if self.native_handoff.stopped {
            return Err(invalid("managed checkpoint process has stopped"));
        }
        let authority = self
            .authority
            .as_ref()
            .filter(|authority| authority.is_established())
            .ok_or(FcpError::NotHandshaken)?;
        let zone = self
            .store
            .durable_zone()
            .filter(|zone| self.bound_zone.as_ref() == Some(*zone))
            .ok_or_else(|| invalid("handoff requires a session-bound durable journal"))?;
        let deployment_digest = startup
            .deployment_digest
            .as_ref()
            .ok_or_else(|| invalid("checkpoint protocol was not enabled at process startup"))?;
        Ok((
            ConnectorCheckpointBinding {
                connector_id: ConnectorId::from_static("fcp.webhook-receiver"),
                zone_id: zone.clone(),
                deployment_digest: deployment_digest.clone(),
            },
            authority.instance_id().clone(),
        ))
    }

    /// Stop admission and retain an exact, encrypted local state frontier.
    /// Repeated custody requests return the same checkpoint and keep the lock.
    pub async fn handle_checkpoint(&mut self, params: Value) -> FcpResult<Value> {
        let request = ConnectorCheckpointRequest::from_value(params).map_err(invalid)?;
        let deadline = Instant::now() + Duration::from_millis(request.deadline_ms);
        let (binding, instance_id) = self.native_checkpoint_session()?;
        request
            .validate_for(&binding, &instance_id)
            .map_err(invalid)?;
        if self.native_handoff.startup()?.restore_id.is_some()
            && self.native_handoff.restored.is_none()
        {
            return Err(invalid("cannot checkpoint an unrestored candidate"));
        }
        if let Some(pending) = &self.native_handoff.pending {
            if pending.binding != request.binding
                || pending.custody_id != request.custody_id
                || pending.source_instance_id != request.source_instance_id
            {
                return Err(invalid("another handoff already owns this writer"));
            }
        } else {
            // Every mutation completes synchronously under &mut self. From
            // this point no invoke/configure/handshake may change the writer,
            // even if storage synchronization or the host request fails.
            self.native_handoff.pending = Some(request.clone());
        }
        require_deadline(deadline)?;
        let state = self
            .store
            .handoff_checkpoint()
            .map_err(|error| error.to_fcp_error())?;
        if let Some(checkpoint) = &self.native_handoff.checkpoint {
            checkpoint.validate_for(&request).map_err(invalid)?;
            let retained: JournalCheckpoint = serde_json::from_value(checkpoint.state.clone())
                .map_err(|_| invalid("retained journal commitment is invalid"))?;
            if state != retained {
                return Err(invalid("journal changed after checkpoint custody began"));
            }
        } else {
            let state = serde_json::to_value(state)
                .map_err(|_| invalid("cannot encode journal commitment"))?;
            self.native_handoff.checkpoint =
                Some(ConnectorCheckpoint::new(&request, STATE_SCHEMA, state).map_err(invalid)?);
        }
        require_deadline(deadline)?;
        let checkpoint = self
            .native_handoff
            .checkpoint
            .as_ref()
            .ok_or_else(|| invalid("checkpoint custody has no committed frontier"))?;
        let result =
            serde_json::to_value(checkpoint).map_err(|_| invalid("cannot encode checkpoint"))?;
        require_deadline(deadline)?;
        info!(
            event = "webhook_checkpoint_ready",
            custody_id = %checkpoint.custody_id,
            source_instance_id = %checkpoint.source_instance_id,
            checkpoint_id = %checkpoint.checkpoint_id,
            zone = %checkpoint.binding.zone_id,
            "Webhook writer is quiesced with durable local custody",
        );
        Ok(result)
    }

    /// Verify the host-pinned checkpoint against the fully recovered journal.
    /// The fresh instance stays paused and retains its exclusive writer lock.
    pub async fn handle_restore(&mut self, params: Value) -> FcpResult<Value> {
        let request = ConnectorRestoreRequest::from_value(params).map_err(invalid)?;
        let deadline = Instant::now() + Duration::from_millis(request.deadline_ms);
        let (binding, instance_id) = self.native_checkpoint_session()?;
        request
            .validate_for(&binding, &instance_id)
            .map_err(invalid)?;
        if self.native_handoff.startup()?.restore_id != Some(request.checkpoint.checkpoint_id)
            || request.checkpoint.state_schema != STATE_SCHEMA
        {
            return Err(invalid(
                "checkpoint does not match this process's required restore",
            ));
        }
        if self.native_handoff.pending.is_some() || self.native_handoff.execution_started {
            return Err(invalid(
                "restore requires a paused instance before its first execution",
            ));
        }
        if let Some(receipt) = &self.native_handoff.restored {
            receipt.validate_for(&request).map_err(invalid)?;
        }
        let expected: JournalCheckpoint = serde_json::from_value(request.checkpoint.state.clone())
            .map_err(|_| invalid("checkpoint journal commitment is invalid"))?;
        require_deadline(deadline)?;
        let recovered = self
            .store
            .handoff_checkpoint()
            .map_err(|error| error.to_fcp_error())?;
        if recovered != expected {
            return Err(invalid(
                "recovered journal does not match the exact handoff frontier",
            ));
        }
        require_deadline(deadline)?;
        let receipt = ConnectorRestoreReceipt::new(&request).map_err(invalid)?;
        let result =
            serde_json::to_value(&receipt).map_err(|_| invalid("cannot encode restore receipt"))?;
        require_deadline(deadline)?;
        self.native_handoff.restored = Some(receipt);
        info!(
            event = "webhook_checkpoint_restored",
            custody_id = %request.checkpoint.custody_id,
            source_instance_id = %request.checkpoint.source_instance_id,
            target_instance_id = %request.target_instance_id,
            checkpoint_id = %request.checkpoint.checkpoint_id,
            zone = %request.checkpoint.binding.zone_id,
            "Webhook journal restored into a paused exclusive writer",
        );
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use fcp_core::{CapabilityConstraints, CapabilityToken, HandshakeRequest, RequestId};
    use fcp_crypto::{cose::CapabilityTokenBuilder, ed25519::Ed25519SigningKey};
    use uuid::Uuid;

    use super::*;

    const DEPLOYMENT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const SECRET: &str = "handoff-endpoint-secret-never-exposed";
    const PRIVATE_BODY: &str = "private-webhook-body-must-stay-encrypted";

    fn protocol_state(restore_id: Option<ObjectId>) -> NativeHandoff {
        NativeHandoff::new(Startup::parse(
            Some(DEPLOYMENT.to_owned()),
            restore_id.map(|id| id.to_string()),
        ))
    }

    fn handshake(key: &Ed25519SigningKey) -> HandshakeRequest {
        HandshakeRequest {
            protocol_version: "2.0".into(),
            zone: ZoneId::work(),
            zone_dir: None,
            host_public_key: key.verifying_key().to_bytes(),
            nonce: [5; 32],
            capabilities_requested: vec![
                CapabilityId::from_static("webhook.endpoints.read"),
                CapabilityId::from_static("webhook.events.read"),
            ],
            host: None,
            transport_caps: None,
            requested_instance_id: None,
        }
    }

    fn read_request(
        connector: &WebhookReceiverConnector,
        key: &Ed25519SigningKey,
    ) -> InvokeRequest {
        let instance = connector
            .authority
            .as_ref()
            .unwrap()
            .instance_id()
            .to_string();
        let now = Utc::now();
        let constraints = CapabilityConstraints {
            resource_allow: vec!["*".into()],
            ..Default::default()
        };
        let token = CapabilityTokenBuilder::new()
            .capability_id("webhook.endpoints.read")
            .zone_id("z:work")
            .principal("user:handoff-test")
            .operations(&["webhook.endpoints.list"])
            .issuer("node:handoff-test")
            .target_instance(&instance)
            .validity(now, now + chrono::Duration::minutes(10))
            .try_constraints_cbor(&fcp_cbor::to_canonical_cbor(&constraints).unwrap())
            .unwrap()
            .sign(key)
            .unwrap();
        InvokeRequest {
            r#type: "invoke".into(),
            id: RequestId::random(),
            connector_id: ConnectorId::from_static("fcp.webhook-receiver"),
            operation: OperationId::from_static("webhook.endpoints.list"),
            zone_id: ZoneId::work(),
            input: json!({}),
            capability_token: CapabilityToken::from_raw(token),
            holder_proof: None,
            context: None,
            idempotency_key: None,
            lease_seq: None,
            deadline_ms: None,
            correlation_id: None,
            provenance: None,
            approval_tokens: vec![],
        }
    }

    #[cfg(unix)]
    struct Fixture {
        root: tempfile::TempDir,
        storage: DurableStoreConfig,
        config: Value,
        key: Ed25519SigningKey,
        endpoint_id: String,
        cursor: String,
        event: WebhookEvent,
    }

    #[cfg(unix)]
    impl Fixture {
        fn new() -> Self {
            use std::io::Write;
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

            let root = tempfile::tempdir().unwrap();
            std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
            let key_file = root.path().join("state.key");
            let mut key = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&key_file)
                .unwrap();
            key.write_all(&[87; 32]).unwrap();
            key.sync_all().unwrap();
            let mut storage = DurableStoreConfig {
                directory: root.path().join("state"),
                key_file,
                zone: ZoneId::work(),
                initialize: true,
            };
            let mut store =
                WebhookStore::open_durable(&storage, "https://hooks.example.test").unwrap();
            let endpoint_id = store
                .create_endpoint("/signed".into(), SECRET.into(), vec![])
                .unwrap()
                .endpoint_id;
            let cursor = store
                .poll_events(&endpoint_id, None, 10, 1024, false)
                .unwrap()
                .next_cursor;
            let mut event = WebhookEvent::new(
                endpoint_id.clone(),
                json!({"private": PRIVATE_BODY, "body": "x".repeat(80_000)}),
                true,
                None,
            );
            event.event_id = "durably-accepted-before-handoff".to_owned();
            store
                .record_authenticated_event(event.clone(), [49; 32])
                .unwrap();
            drop(store);
            storage.initialize = false;
            let config = json!({
                "public_base_url": "https://hooks.example.test",
                "storage": storage,
            });
            Self {
                root,
                storage,
                config,
                key: Ed25519SigningKey::from_bytes(&[19; 32]).unwrap(),
                endpoint_id,
                cursor,
                event,
            }
        }

        async fn connector(&self, restore_id: Option<ObjectId>) -> WebhookReceiverConnector {
            let mut connector = WebhookReceiverConnector::new();
            connector.native_handoff = protocol_state(restore_id);
            connector
                .handle_configure(self.config.clone())
                .await
                .unwrap();
            connector
                .handle_handshake(json!(handshake(&self.key)))
                .await
                .unwrap();
            connector
        }

        fn request(&self, connector: &WebhookReceiverConnector) -> ConnectorCheckpointRequest {
            let (binding, source_instance_id) = connector.native_checkpoint_session().unwrap();
            ConnectorCheckpointRequest {
                binding,
                custody_id: Uuid::new_v4(),
                source_instance_id,
                deadline_ms: 30_000,
            }
        }
    }

    #[test]
    fn startup_rejects_malformed_or_unbound_restore_without_affecting_unmanaged_use() {
        let unmanaged = NativeHandoff::new(Startup::parse(None, None));
        unmanaged.require_configure(false).unwrap();
        unmanaged.require_handshake().unwrap();
        unmanaged.require_execution().unwrap();
        assert_eq!(unmanaged.phase(), "unmanaged");
        for (digest, restore) in [
            (None, Some("11".repeat(32))),
            (Some("a".repeat(63)), None),
            (Some("G".repeat(64)), None),
            (Some(DEPLOYMENT.to_owned()), Some("not-an-id".to_owned())),
        ] {
            let invalid = NativeHandoff::new(Startup::parse(digest, restore));
            assert!(invalid.require_configure(false).is_err());
            assert!(invalid.require_handshake().is_err());
            assert!(invalid.require_execution().is_err());
            assert_eq!(invalid.phase(), "invalid_startup");
        }
        let mut candidate = protocol_state(Some(ObjectId::from_bytes([8; 32])));
        assert!(candidate.require_execution().is_err());
        assert_eq!(candidate.phase(), "awaiting_restore");
        candidate.shutdown();
        assert!(candidate.require_configure(false).is_err());
        assert!(candidate.require_handshake().is_err());
        assert!(candidate.require_execution().is_err());
    }

    #[cfg(unix)]
    #[fcp_async_core::runtime::test]
    async fn native_checkpoint_preserves_large_events_cursors_replay_and_exclusive_custody() {
        let fixture = Fixture::new();
        let mut source = fixture.connector(None).await;
        let old_authority = read_request(&source, &fixture.key);
        let request = fixture.request(&source);
        let checkpoint = ConnectorCheckpoint::from_value(
            source.handle_checkpoint(json!(request)).await.unwrap(),
        )
        .unwrap();
        checkpoint.validate_for(&request).unwrap();
        let encoded = serde_json::to_string(&checkpoint).unwrap();
        assert!(
            encoded.len() < 2048,
            "host custody must remain bounded independently of events"
        );
        for private in [SECRET, PRIVATE_BODY, &fixture.event.event_id] {
            assert!(!encoded.contains(private));
        }
        let mut retry = request.clone();
        retry.deadline_ms = 20_000;
        assert_eq!(
            source.handle_checkpoint(json!(retry)).await.unwrap(),
            json!(checkpoint)
        );
        let mut wrong_custody = request.clone();
        wrong_custody.custody_id = Uuid::new_v4();
        assert!(
            source
                .handle_checkpoint(json!(wrong_custody))
                .await
                .is_err()
        );
        assert!(source.handle_invoke(json!(old_authority)).await.is_err());
        assert!(source.handle_simulate(json!({})).await.is_err());
        assert!(
            source
                .handle_configure(fixture.config.clone())
                .await
                .is_err()
        );
        assert!(
            source
                .handle_handshake(json!(handshake(&fixture.key)))
                .await
                .is_err()
        );
        assert!(
            WebhookStore::open_durable(&fixture.storage, "https://hooks.example.test").is_err()
        );
        let health: HealthSnapshot =
            serde_json::from_value(source.handle_health().await.unwrap()).unwrap();
        assert!(
            health.is_ready(),
            "host must retain canonical source instance discovery"
        );
        assert_eq!(health.details.unwrap()["native_checkpoint"], "quiesced");

        source.handle_shutdown(json!({})).await.unwrap();
        assert!(
            source
                .handle_configure(fixture.config.clone())
                .await
                .is_err()
        );
        let mut target = fixture.connector(Some(checkpoint.checkpoint_id)).await;
        let health: HealthSnapshot =
            serde_json::from_value(target.handle_health().await.unwrap()).unwrap();
        assert!(
            health.is_ready(),
            "host discovers the target before it sends restore"
        );
        assert_eq!(
            health.details.unwrap()["native_checkpoint"],
            "awaiting_restore"
        );
        let fresh_authority = read_request(&target, &fixture.key);
        assert!(target.handle_invoke(json!(fresh_authority)).await.is_err());
        let restore = ConnectorRestoreRequest {
            checkpoint: checkpoint.clone(),
            target_instance_id: target.authority.as_ref().unwrap().instance_id().clone(),
            deadline_ms: 30_000,
        };
        let receipt: ConnectorRestoreReceipt =
            serde_json::from_value(target.handle_restore(json!(restore)).await.unwrap()).unwrap();
        receipt.validate_for(&restore).unwrap();
        assert_eq!(
            target.handle_restore(json!(restore)).await.unwrap(),
            json!(receipt)
        );
        assert_eq!(target.native_handoff.phase(), "restored_paused");
        assert!(
            target
                .handle_handshake(json!(handshake(&fixture.key)))
                .await
                .is_err()
        );
        assert!(
            target
                .handle_configure(fixture.config.clone())
                .await
                .is_err()
        );
        assert!(
            WebhookStore::open_durable(&fixture.storage, "https://hooks.example.test").is_err()
        );
        assert_eq!(
            target
                .store
                .get_endpoint(&fixture.endpoint_id)
                .unwrap()
                .signing_secret,
            SECRET
        );
        let page = target
            .store
            .poll_events(
                &fixture.endpoint_id,
                Some(&fixture.cursor),
                10,
                100_000,
                false,
            )
            .unwrap();
        assert_eq!(page.events.len(), 1);
        assert_eq!(page.events[0].1.payload, fixture.event.payload);
        assert_eq!(page.next_sequence, 1);
        assert!(matches!(
            target.store.record_event(fixture.event.clone()),
            Err(WebhookReceiverError::DuplicateEvent { .. })
        ));
        let mut renamed = fixture.event.clone();
        renamed.event_id = "different-unsigned-id".to_owned();
        assert!(matches!(
            target.store.record_authenticated_event(renamed, [49; 32]),
            Err(WebhookReceiverError::DuplicateEvent { .. })
        ));
        assert!(target.handle_invoke(json!(old_authority)).await.is_err());
        let listed = target.handle_invoke(json!(fresh_authority)).await.unwrap();
        assert_eq!(listed["endpoints"][0]["endpoint_id"], fixture.endpoint_id);
        assert!(
            target.handle_restore(json!(restore)).await.is_err(),
            "restore must never replay after execution"
        );
        // A restored deployment can later produce a new independently bound
        // checkpoint without revisiting or changing the prior source receipt.
        let next = fixture.request(&target);
        let next_checkpoint =
            ConnectorCheckpoint::from_value(target.handle_checkpoint(json!(next)).await.unwrap())
                .unwrap();
        assert_ne!(
            next_checkpoint.source_instance_id,
            checkpoint.source_instance_id
        );
        assert_eq!(next_checkpoint.state, checkpoint.state);
    }

    #[cfg(unix)]
    #[fcp_async_core::runtime::test]
    async fn native_restore_rejects_valid_journal_advancement_and_whole_directory_rollback() {
        for restore_old in [false, true] {
            let fixture = Fixture::new();
            let journal_path = fixture.storage.directory.join("state.journal");
            let identity_path = fixture.storage.directory.join("identity.bin");
            let older_journal = std::fs::read(&journal_path).unwrap();
            let older_identity = std::fs::read(&identity_path).unwrap();
            let mut source = fixture.connector(None).await;
            let mut extra = fixture.event.clone();
            extra.event_id = "new-authenticated-committed-event".to_owned();
            source
                .store
                .record_authenticated_event(extra, [50; 32])
                .unwrap();
            let request = fixture.request(&source);
            let checkpoint = ConnectorCheckpoint::from_value(
                source.handle_checkpoint(json!(request)).await.unwrap(),
            )
            .unwrap();
            source.handle_shutdown(json!({})).await.unwrap();
            if restore_old {
                // Both files are valid and mutually consistent. The separately
                // retained host checkpoint must still detect this rollback.
                std::fs::write(&journal_path, &older_journal).unwrap();
                std::fs::write(&identity_path, &older_identity).unwrap();
            } else {
                let mut writer =
                    WebhookStore::open_durable(&fixture.storage, "https://hooks.example.test")
                        .unwrap();
                writer
                    .create_endpoint(
                        "/changed-after-handoff".into(),
                        "another-secret".into(),
                        vec![],
                    )
                    .unwrap();
            }
            let mut target = fixture.connector(Some(checkpoint.checkpoint_id)).await;
            let restore = ConnectorRestoreRequest {
                checkpoint,
                target_instance_id: target.authority.as_ref().unwrap().instance_id().clone(),
                deadline_ms: 30_000,
            };
            assert!(target.handle_restore(json!(restore)).await.is_err());
            assert_eq!(target.native_handoff.phase(), "awaiting_restore");
            assert!(
                target
                    .handle_invoke(json!(read_request(&target, &fixture.key)))
                    .await
                    .is_err()
            );
            assert!(
                WebhookStore::open_durable(&fixture.storage, "https://hooks.example.test").is_err(),
                "failed restore retains writer custody"
            );
        }
    }

    #[cfg(unix)]
    #[fcp_async_core::runtime::test]
    async fn native_checkpoint_failed_storage_keeps_admission_and_session_closed() {
        let fixture = Fixture::new();
        let mut source = fixture.connector(None).await;
        let request = fixture.request(&source);
        let identity = fixture.storage.directory.join("identity.bin");
        let preserved = fixture.storage.directory.join("preserved.identity");
        std::fs::rename(&identity, &preserved).unwrap();
        assert!(source.handle_checkpoint(json!(request)).await.is_err());
        assert_eq!(source.native_handoff.phase(), "quiesced");
        std::fs::rename(&preserved, &identity).unwrap();
        assert!(
            source.handle_checkpoint(json!(request)).await.is_err(),
            "storage failure stays fenced"
        );
        assert!(
            source
                .handle_configure(fixture.config.clone())
                .await
                .is_err()
        );
        assert!(
            source
                .handle_handshake(json!(handshake(&fixture.key)))
                .await
                .is_err()
        );
        assert!(
            source
                .handle_invoke(json!(read_request(&source, &fixture.key)))
                .await
                .is_err()
        );
        assert!(
            WebhookStore::open_durable(&fixture.storage, "https://hooks.example.test").is_err()
        );
    }

    #[cfg(unix)]
    #[fcp_async_core::runtime::test]
    async fn native_handoff_rejects_wrong_bindings_pins_schema_and_initialization() {
        let fixture = Fixture::new();
        let mut source = fixture.connector(None).await;
        let request = fixture.request(&source);
        for mutation in 0..4 {
            let mut wrong = request.clone();
            match mutation {
                0 => wrong.binding.zone_id = ZoneId::private(),
                1 => wrong.binding.deployment_digest = "b".repeat(64),
                2 => wrong.source_instance_id = InstanceId::new(),
                _ => wrong.deadline_ms = 0,
            }
            assert!(source.handle_checkpoint(json!(wrong)).await.is_err());
            source.native_handoff.require_execution().unwrap();
        }
        let checkpoint = ConnectorCheckpoint::from_value(
            source.handle_checkpoint(json!(request)).await.unwrap(),
        )
        .unwrap();
        source.handle_shutdown(json!({})).await.unwrap();

        let mut candidate = WebhookReceiverConnector::new();
        candidate.native_handoff = protocol_state(Some(checkpoint.checkpoint_id));
        let mut initialization = fixture.config.clone();
        initialization["storage"]["initialize"] = json!(true);
        initialization["storage"]["directory"] = json!(fixture.root.path().join("must-not-exist"));
        assert!(candidate.handle_configure(initialization).await.is_err());
        assert!(!fixture.root.path().join("must-not-exist").exists());
        assert!(
            candidate
                .handle_configure(json!({"allow_ephemeral_ingest": true}))
                .await
                .is_err()
        );
        candidate
            .handle_configure(fixture.config.clone())
            .await
            .unwrap();
        candidate
            .handle_handshake(json!(handshake(&fixture.key)))
            .await
            .unwrap();
        let restore = ConnectorRestoreRequest {
            checkpoint: checkpoint.clone(),
            target_instance_id: candidate.authority.as_ref().unwrap().instance_id().clone(),
            deadline_ms: 30_000,
        };
        let mut wrong_target = restore.clone();
        wrong_target.target_instance_id = request.source_instance_id.clone();
        assert!(candidate.handle_restore(json!(wrong_target)).await.is_err());
        let alternate =
            ConnectorCheckpoint::new(&request, "fcp.wrong.schema.v1", checkpoint.state.clone())
                .unwrap();
        let mut wrong_schema = restore.clone();
        wrong_schema.checkpoint = alternate;
        candidate.native_handoff = protocol_state(Some(wrong_schema.checkpoint.checkpoint_id));
        assert!(candidate.handle_restore(json!(wrong_schema)).await.is_err());
        candidate.native_handoff = protocol_state(Some(ObjectId::from_bytes([2; 32])));
        assert!(candidate.handle_restore(json!(restore)).await.is_err());
        candidate.native_handoff = protocol_state(Some(checkpoint.checkpoint_id));
        candidate.handle_restore(json!(restore)).await.unwrap();
    }
}
