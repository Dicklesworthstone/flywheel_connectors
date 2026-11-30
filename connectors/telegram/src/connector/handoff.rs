//! Shared native checkpoint protocol backed by Telegram's durable polling cursor.
//!
//! Configuration and handshake never start polling. A restore-mode process
//! also refuses invoke and subscribe until its exact checkpoint is installed.
//! Restoring keeps the writer lock; the first authorized poll borrows that same
//! lock, so no second local writer can enter between restore and subscription.

use std::sync::atomic::{AtomicBool, Ordering};

use super::*;

const STATE_SCHEMA: &str = "fcp.telegram.polling.v1";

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

/// Process-local protocol state; authority still belongs to the host and to
/// independently verified capability tokens on each invoke or subscription.
pub(super) struct NativeHandoff {
    startup: Result<Startup, &'static str>,
    checkpoint: Option<ConnectorCheckpoint>,
    restored: Option<ConnectorRestoreReceipt>,
    execution_started: AtomicBool,
}

fn invalid(message: impl std::fmt::Display) -> FcpError {
    FcpError::InvalidRequest {
        code: 1003,
        message: format!("Telegram native checkpoint: {message}"),
    }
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
            checkpoint: None,
            restored: None,
            execution_started: AtomicBool::new(false),
        }
    }

    #[cfg(test)]
    pub(super) fn for_test(digest: String, restore_id: Option<ObjectId>) -> Self {
        Self::new(Startup::parse(
            Some(digest),
            restore_id.map(|id| id.to_string()),
        ))
    }

    fn startup(&self) -> FcpResult<&Startup> {
        self.startup.as_ref().map_err(invalid)
    }

    fn deployment_digest(&self) -> FcpResult<&str> {
        self.startup()?
            .deployment_digest
            .as_deref()
            .ok_or_else(|| invalid("shared checkpoint protocol was not enabled at process startup"))
    }

    pub(super) fn allow_execution(&self) -> FcpResult<()> {
        let startup = self.startup()?;
        if startup.restore_id.is_some() && self.restored.is_none() {
            return Err(invalid(
                "restore-mode process has not installed its required checkpoint",
            ));
        }
        self.execution_started.store(true, Ordering::SeqCst);
        Ok(())
    }

    pub(super) fn require_legacy_restore(&self) -> FcpResult<()> {
        if self.startup()?.deployment_digest.is_some() {
            return Err(invalid(
                "managed checkpoint processes must use the typed restore method",
            ));
        }
        Ok(())
    }

    pub(super) fn reset(&mut self) {
        self.checkpoint = None;
        self.restored = None;
        self.execution_started.store(false, Ordering::SeqCst);
    }
}

impl TelegramConnector {
    fn native_checkpoint_binding(&self) -> FcpResult<ConnectorCheckpointBinding> {
        self.polling_state_scope()?;
        Ok(ConnectorCheckpointBinding {
            connector_id: self.base.id.clone(),
            zone_id: self
                .verifier
                .as_ref()
                .ok_or(FcpError::NotHandshaken)?
                .zone_id
                .clone(),
            deployment_digest: self.native_handoff.deployment_digest()?.to_owned(),
        })
    }

    /// Quiesce and capture a deployment-bound shared-protocol checkpoint.
    ///
    /// # Errors
    /// Refuses invalid bindings, unsafe polling progress, or failed persistence.
    pub async fn handle_checkpoint(&mut self, params: Value) -> FcpResult<Value> {
        let request = ConnectorCheckpointRequest::from_value(params).map_err(invalid)?;
        let checkpoint = self.checkpoint_native(request).await?;
        serde_json::to_value(checkpoint).map_err(|_| invalid("could not encode checkpoint"))
    }

    /// Restore only the checkpoint named by this fresh process's startup mode.
    ///
    /// # Errors
    /// Refuses mismatched, stale, active, or unlocked restoration attempts.
    pub async fn handle_restore(&mut self, params: Value) -> FcpResult<Value> {
        let request = ConnectorRestoreRequest::from_value(params).map_err(invalid)?;
        let receipt = self.restore_native(request)?;
        serde_json::to_value(receipt).map_err(|_| invalid("could not encode restore receipt"))
    }

    pub(super) async fn checkpoint_native(
        &mut self,
        request: ConnectorCheckpointRequest,
    ) -> FcpResult<ConnectorCheckpoint> {
        let binding = self.native_checkpoint_binding()?;
        request
            .validate_for(&binding, &self.base.instance_id)
            .map_err(invalid)?;
        if self.native_handoff.startup()?.restore_id.is_some()
            && self.native_handoff.restored.is_none()
        {
            return Err(invalid("cannot checkpoint an unrestored candidate"));
        }
        if let Some(checkpoint) = &self.native_handoff.checkpoint {
            checkpoint.validate_for(&request).map_err(invalid)?;
            return Ok(checkpoint.clone());
        }
        let state = self
            .handle_state_checkpoint(json!({ "deadline_ms": request.deadline_ms }))
            .await?;
        if !self.poll_quiesced || self.poll_checkpoint_lock.is_none() || self.poll_task.is_some() {
            return Err(invalid(
                "polling writer did not establish exclusive quiesced custody",
            ));
        }
        let checkpoint =
            ConnectorCheckpoint::new(&request, STATE_SCHEMA, state).map_err(invalid)?;
        self.native_handoff.checkpoint = Some(checkpoint.clone());
        Ok(checkpoint)
    }

    pub(super) fn restore_native(
        &mut self,
        request: ConnectorRestoreRequest,
    ) -> FcpResult<ConnectorRestoreReceipt> {
        let binding = self.native_checkpoint_binding()?;
        request
            .validate_for(&binding, &self.base.instance_id)
            .map_err(invalid)?;
        if self.native_handoff.startup()?.restore_id != Some(request.checkpoint.checkpoint_id)
            || request.checkpoint.state_schema != STATE_SCHEMA
        {
            return Err(invalid(
                "checkpoint does not match this process's required restore",
            ));
        }
        if self.poll_quiesced
            || self.poll_task.is_some()
            || self.event_subscription.is_some()
            || self.native_handoff.execution_started.load(Ordering::SeqCst)
        {
            return Err(invalid(
                "restore requires a paused session before its first execution",
            ));
        }
        if let Some(receipt) = &self.native_handoff.restored {
            receipt.validate_for(&request).map_err(invalid)?;
            return Ok(receipt.clone());
        }
        let payload: TelegramRestoreRequest = parse_polling_state_request(json!({
            "checkpoint": request.checkpoint.state.clone(),
        }))?;
        self.restore_polling_checkpoint(payload.checkpoint, true)?;
        if self.poll_checkpoint_lock.is_none() {
            return Err(invalid("restored polling writer has no exclusive custody"));
        }
        let receipt = ConnectorRestoreReceipt::new(&request).map_err(invalid)?;
        self.native_handoff.restored = Some(receipt.clone());
        Ok(receipt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unmanaged_startup_preserves_ordinary_execution_but_has_no_handoff_authority() {
        let state = NativeHandoff::new(Startup::parse(None, None));
        state.allow_execution().unwrap();
        state.require_legacy_restore().unwrap();
        assert!(state.deployment_digest().is_err());
    }

    #[test]
    fn malformed_or_unbound_restore_startup_never_allows_execution() {
        for (digest, restore_id) in [
            (None, Some("11".repeat(32))),
            (Some("a".repeat(63)), None),
            (Some("G".repeat(64)), None),
            (Some("a".repeat(64)), Some("not-an-object-id".to_owned())),
        ] {
            let state = NativeHandoff::new(Startup::parse(digest, restore_id));
            assert!(state.allow_execution().is_err());
            assert!(state.deployment_digest().is_err());
            assert!(state.require_legacy_restore().is_err());
        }
    }

    #[test]
    fn restore_startup_remains_denied_across_reset_and_cannot_use_legacy_restore() {
        let mut state =
            NativeHandoff::for_test("a".repeat(64), Some(ObjectId::from_bytes([7; 32])));
        assert!(state.allow_execution().is_err());
        assert!(state.require_legacy_restore().is_err());
        state.reset();
        assert!(state.allow_execution().is_err());
    }
}
