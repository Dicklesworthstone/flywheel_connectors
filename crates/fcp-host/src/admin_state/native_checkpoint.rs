//! Durable custody for opt-in, same-deployment native checkpoint handoffs.
//!
//! Checkpoint bytes never authorize execution. A pending record independently
//! denies dispatch until the exact source has exited and a fresh, paused
//! replacement has proved restoration under the current operator intent.

use fcp_core::{
    ConnectorCheckpoint, ConnectorCheckpointBinding, ConnectorCheckpointRequest,
    ConnectorRestoreReceipt, ConnectorRestoreRequest, Uuid,
};

use super::*;

/// A durable native handoff phase recorded without checkpoint payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeCheckpointPhase {
    /// Execution is denied before asking the source to quiesce.
    Started,
    /// The validated checkpoint is durable before source retirement.
    Checkpointed,
    /// The exact source process has physically exited.
    SourceExited,
    /// A candidate may exist; recorded before calling its factory.
    CandidateStarting,
    /// The exact retained candidate has physically exited.
    CandidateExited,
    /// The retained checkpoint and dormant runtime remain denied.
    Stopped,
}

/// Persisted native process and checkpoint ownership.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeCheckpointCustody {
    /// Fresh journal revision for each explicit operator attempt.
    pub attempt_sequence: u64,
    /// Stable identity retained when an interrupted handoff is retried.
    pub custody_id: Uuid,
    /// Complete deployment authority selected before quiescence.
    pub binding: ConnectorCheckpointBinding,
    /// Authenticated instance of the original exact source.
    pub source_instance_id: InstanceId,
    /// Durable checkpoint, retained through failed and cancelled replacements.
    pub checkpoint: Option<ConnectorCheckpoint>,
    /// The exact source process was observed exited after checkpoint commit.
    pub source_exited: bool,
    /// A candidate may exist; missing inventory does not prove its exit.
    pub candidate_may_exist: bool,
    /// The denied intent that this attempt must preserve.
    pub desired_state: DesiredRuntimeState,
    /// A newer operator or configuration mutation superseded this attempt.
    pub intent_revoked: bool,
}

impl NativeCheckpointCustody {
    /// Build the source request without inventing a new custody identity.
    #[must_use]
    pub fn request(&self, deadline_ms: u64) -> ConnectorCheckpointRequest {
        ConnectorCheckpointRequest {
            binding: self.binding.clone(),
            custody_id: self.custody_id,
            source_instance_id: self.source_instance_id.clone(),
            deadline_ms,
        }
    }
}

/// Operator-visible custody facts, without configuration or checkpoint payloads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeCheckpointStatus {
    /// Current explicit attempt revision.
    pub attempt_sequence: u64,
    /// Stable handoff identity.
    pub custody_id: Uuid,
    /// Validated checkpoint identity, when durably captured.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checkpoint_id: Option<String>,
    /// Proven physical source exit.
    pub source_exited: bool,
    /// Candidate ownership still requires settlement or activation.
    pub candidate_may_exist: bool,
    /// Newer operator intent revoked this attempt.
    pub intent_revoked: bool,
}

impl From<&NativeCheckpointCustody> for NativeCheckpointStatus {
    fn from(custody: &NativeCheckpointCustody) -> Self {
        Self {
            attempt_sequence: custody.attempt_sequence,
            custody_id: custody.custody_id,
            checkpoint_id: custody
                .checkpoint
                .as_ref()
                .map(|checkpoint| checkpoint.checkpoint_id.to_string()),
            source_exited: custody.source_exited,
            candidate_may_exist: custody.candidate_may_exist,
            intent_revoked: custody.intent_revoked,
        }
    }
}

fn invalid(message: &str) -> LifecycleError {
    invocation_state_error(message)
}

fn require_sequence(snapshot: &HostAdminStateSnapshot) -> Result<(), LifecycleError> {
    if snapshot.next_journal_sequence == 0 || snapshot.next_journal_sequence >= u64::MAX - 1 {
        return Err(invalid("native checkpoint journal is exhausted"));
    }
    Ok(())
}

fn validate_custody(
    connector_id: &ConnectorId,
    custody: &NativeCheckpointCustody,
) -> Result<(), LifecycleError> {
    custody
        .request(1)
        .validate()
        .map_err(|_| invalid("invalid native checkpoint binding or source identity"))?;
    if custody.binding.connector_id != *connector_id
        || custody.attempt_sequence == 0
        || !matches!(
            custody.desired_state,
            DesiredRuntimeState::Disabled | DesiredRuntimeState::Uninstalled
        )
        || (custody.source_exited && custody.checkpoint.is_none())
        || (custody.candidate_may_exist && !custody.source_exited)
    {
        return Err(invalid("invalid native checkpoint custody phase"));
    }
    if let Some(checkpoint) = &custody.checkpoint {
        checkpoint
            .validate_for(&custody.request(1))
            .map_err(|_| invalid("invalid native checkpoint integrity or scope"))?;
    }
    Ok(())
}

fn require_custody(
    snapshot: &HostAdminStateSnapshot,
    connector_id: &ConnectorId,
    custody: &NativeCheckpointCustody,
) -> Result<(), LifecycleError> {
    let state = snapshot
        .connectors
        .get(connector_id)
        .ok_or_else(|| invalid("native checkpoint state is missing"))?;
    if custody.intent_revoked
        || state.desired_state != custody.desired_state
        || state.native_checkpoint.as_ref() != Some(custody)
    {
        return Err(invalid(
            "native checkpoint intent changed; prepare a new explicit attempt",
        ));
    }
    validate_custody(connector_id, custody)
}

pub(super) fn validate_persisted_checkpoints(snapshot: &HostAdminStateSnapshot) -> HostResult<()> {
    for (connector_id, state) in &snapshot.connectors {
        let Some(custody) = &state.native_checkpoint else {
            continue;
        };
        if validate_custody(connector_id, custody).is_err()
            || custody.attempt_sequence >= snapshot.next_journal_sequence
            || desired_state_allows_execution(state.desired_state)
            || state.telegram_polling_restart.is_some()
            || (!custody.intent_revoked && state.desired_state != custody.desired_state)
        {
            return Err(HostError::Unavailable(
                "persisted native checkpoint custody is invalid".to_owned(),
            ));
        }
    }
    Ok(())
}

pub(super) fn revoke_changed_checkpoint_intent(
    previous: &HostAdminStateSnapshot,
    next: &mut HostAdminStateSnapshot,
) {
    let mut revoked = HashSet::new();
    for entry in next.journal.iter().skip(previous.journal.len()) {
        let changes_intent = match &entry.mutation {
            AdminStateMutation::ObservedStateSet { .. }
            | AdminStateMutation::NativeCheckpointChanged { .. }
            | AdminStateMutation::NativeCheckpointRestored { .. } => false,
            AdminStateMutation::LifecycleRecordSaved { version, state } => previous
                .connectors
                .get(&entry.connector_id)
                .and_then(|record| record.lifecycle.as_ref())
                .is_none_or(|record| record.version != *version || record.state != *state),
            _ => true,
        };
        if changes_intent {
            revoked.insert(entry.connector_id.clone());
        }
    }
    for connector_id in revoked {
        if let Some(custody) = next
            .connectors
            .get_mut(&connector_id)
            .and_then(|state| state.native_checkpoint.as_mut())
        {
            custody.intent_revoked = true;
        }
    }
}

fn record_phase(
    snapshot: &mut HostAdminStateSnapshot,
    connector_id: &ConnectorId,
    custody: &NativeCheckpointCustody,
    phase: NativeCheckpointPhase,
) -> u64 {
    let sequence = snapshot.append_journal(
        connector_id,
        AdminStateMutation::NativeCheckpointChanged {
            custody_id: custody.custody_id,
            phase,
        },
        Some("native-checkpoint".to_owned()),
    );
    let state = snapshot.connector_state_mut(connector_id);
    state.native_checkpoint = Some(custody.clone());
    state.last_journal_sequence = sequence;
    sequence
}

impl HostAdminStateStore {
    fn require_native_checkpoint_persistence(&self) -> Result<(), LifecycleError> {
        if self.state_path.is_none()
            || !cfg!(unix)
            || self.persistence_failed.load(Ordering::Acquire)
        {
            return Err(invalid(
                "native checkpoint custody requires unfenced, synced persistent admin state",
            ));
        }
        Ok(())
    }

    /// Deny a pending handoff before waiting for the inventory transaction.
    ///
    /// # Errors
    /// Refuses superseded custody, a non-stop action, exhausted journal, or
    /// failed persistence. Phase progress within the same attempt is allowed.
    pub async fn deny_native_checkpoint_stop(
        &self,
        connector_id: &ConnectorId,
        expected_sequence: u64,
        expected: Option<&NativeCheckpointCustody>,
        request: &LifecycleTransitionRequest,
    ) -> Result<LifecycleTransitionResponse, LifecycleError> {
        self.require_native_checkpoint_persistence()?;
        let desired_state = match request.action {
            LifecycleAction::Disable => DesiredRuntimeState::Disabled,
            LifecycleAction::Uninstall => DesiredRuntimeState::Uninstalled,
            _ => return Err(invalid("native checkpoint denial requires a stop action")),
        };
        if request.dry_run {
            return Err(invalid("native checkpoint denial cannot be a dry run"));
        }
        self.apply_mutation(|snapshot| {
            require_sequence(snapshot)?;
            let state = snapshot
                .connectors
                .get(connector_id)
                .ok_or_else(|| invalid("native checkpoint state is missing"))?;
            let current = state.native_checkpoint.as_ref();
            let same_attempt = expected.zip(current).is_some_and(|(expected, current)| {
                current.custody_id == expected.custody_id
                    && current.attempt_sequence == expected.attempt_sequence
                    && current.binding == expected.binding
            });
            if expected.is_some() && !same_attempt {
                return Err(invalid("native checkpoint stop custody was superseded"));
            }
            let phase_progress = same_attempt
                && expected.zip(current).is_some_and(|(expected, current)| {
                    !expected.intent_revoked
                        && !current.intent_revoked
                        && state.desired_state == expected.desired_state
                        && state.last_journal_sequence > expected_sequence
                        && expected_sequence >= expected.attempt_sequence
                });
            if (state.last_journal_sequence != expected_sequence && !phase_progress)
                || (state.desired_state == DesiredRuntimeState::Uninstalled
                    && desired_state != DesiredRuntimeState::Uninstalled)
            {
                return Err(invalid("native checkpoint stop custody was superseded"));
            }
            let previous = connector_admin_status_from_state(connector_id, state, Utc::now());
            let sequence = snapshot.append_journal(
                connector_id,
                AdminStateMutation::DesiredStateSet { desired_state },
                request.initiated_by.clone(),
            );
            let state = snapshot.connector_state_mut(connector_id);
            state.desired_state = desired_state;
            state.last_journal_sequence = sequence;
            Ok(LifecycleTransitionResponse {
                connector_id: connector_id.to_string(),
                action: request.action,
                dry_run: false,
                previous_desired_state: previous.desired_state,
                current_desired_state: desired_state,
                observed_state: previous.observed_state,
                lifecycle_status: previous.lifecycle,
                journal_sequence: sequence,
                transitioned_at: Utc::now(),
            })
        })
        .await
    }

    /// Revalidate a stop receipt after waiting for runtime ownership.
    ///
    /// Only observed-state updates and exact candidate-exit settlement may
    /// follow this denial. Any newer operator/configuration intent supersedes it.
    ///
    /// # Errors
    /// Refuses changed custody, missing journal continuity, or superseding intent.
    pub async fn require_native_checkpoint_stop_denial(
        &self,
        connector_id: &ConnectorId,
        custody_id: Uuid,
        attempt_sequence: u64,
        denial: &LifecycleTransitionResponse,
    ) -> Result<ConnectorAdminStatus, LifecycleError> {
        let desired = match denial.action {
            LifecycleAction::Disable => DesiredRuntimeState::Disabled,
            LifecycleAction::Uninstall => DesiredRuntimeState::Uninstalled,
            _ => return Err(invalid("native checkpoint receipt is not a stop")),
        };
        if denial.dry_run
            || denial.connector_id != connector_id.as_str()
            || denial.current_desired_state != desired
            || attempt_sequence == 0
            || attempt_sequence >= denial.journal_sequence
        {
            return Err(invalid("native checkpoint stop receipt is invalid"));
        }
        let snapshot = self.state.read().await;
        self.require_native_checkpoint_persistence()?;
        let state = snapshot
            .connectors
            .get(connector_id)
            .ok_or_else(|| invalid("native checkpoint stop state is missing"))?;
        let custody = state
            .native_checkpoint
            .as_ref()
            .ok_or_else(|| invalid("native checkpoint stop custody is missing"))?;
        if custody.custody_id != custody_id
            || custody.attempt_sequence != attempt_sequence
            || !custody.intent_revoked
            || state.desired_state != desired
        {
            return Err(invalid("native checkpoint stop custody was superseded"));
        }
        let receipt = snapshot
            .journal
            .iter()
            .find(|entry| {
                entry.connector_id == *connector_id && entry.sequence == denial.journal_sequence
            })
            .ok_or_else(|| invalid("native checkpoint stop journal receipt is unavailable"))?;
        if !matches!(
            &receipt.mutation,
            AdminStateMutation::DesiredStateSet { desired_state } if *desired_state == desired
        ) {
            return Err(invalid(
                "native checkpoint receipt does not match durable denial",
            ));
        }
        let mut latest = denial.journal_sequence;
        for entry in snapshot.journal.iter().filter(|entry| {
            entry.connector_id == *connector_id && entry.sequence > denial.journal_sequence
        }) {
            let allowed = match &entry.mutation {
                AdminStateMutation::ObservedStateSet { .. } => true,
                AdminStateMutation::NativeCheckpointChanged {
                    custody_id: recorded,
                    phase: NativeCheckpointPhase::CandidateExited,
                } => *recorded == custody_id,
                _ => false,
            };
            if !allowed {
                return Err(invalid("native checkpoint stop denial was superseded"));
            }
            latest = entry.sequence;
        }
        if state.last_journal_sequence != latest {
            return Err(invalid(
                "native checkpoint stop journal continuity is unavailable",
            ));
        }
        Ok(connector_admin_status_from_state(
            connector_id,
            state,
            Utc::now(),
        ))
    }

    /// Start or retry an explicitly requested handoff with durable execution denial.
    ///
    /// # Errors
    /// Refuses stale journal authority, a changed deployment/source, conflicting
    /// custody, uninstall downgrades, exhausted journal, or failed persistence.
    pub async fn begin_native_checkpoint(
        &self,
        connector_id: &ConnectorId,
        expected_sequence: u64,
        binding: ConnectorCheckpointBinding,
        source_instance_id: InstanceId,
        desired_state: DesiredRuntimeState,
    ) -> Result<NativeCheckpointCustody, LifecycleError> {
        self.require_native_checkpoint_persistence()?;
        binding
            .validate()
            .map_err(|_| invalid("invalid native checkpoint deployment binding"))?;
        if binding.connector_id != *connector_id
            || !matches!(
                desired_state,
                DesiredRuntimeState::Disabled | DesiredRuntimeState::Uninstalled
            )
        {
            return Err(invalid(
                "native checkpoint requires matching denied authority",
            ));
        }
        self.apply_mutation(|snapshot| {
            require_sequence(snapshot)?;
            let state = snapshot
                .connectors
                .get(connector_id)
                .ok_or_else(|| invalid("native checkpoint state is missing"))?;
            if state.last_journal_sequence != expected_sequence
                || state.telegram_polling_restart.is_some()
                || ((state.desired_state == DesiredRuntimeState::Uninstalled
                    || state.native_checkpoint.as_ref().is_some_and(|pending| {
                        pending.desired_state == DesiredRuntimeState::Uninstalled
                    }))
                    && desired_state != DesiredRuntimeState::Uninstalled)
            {
                return Err(invalid("native checkpoint preparation was superseded"));
            }
            let previous = state.native_checkpoint.as_ref();
            if previous.is_some_and(|pending| {
                pending.binding != binding || pending.source_instance_id != source_instance_id
            }) {
                return Err(invalid(
                    "retained native checkpoint belongs to another deployment",
                ));
            }
            let mut custody = NativeCheckpointCustody {
                attempt_sequence: snapshot.next_journal_sequence,
                custody_id: previous.map_or_else(Uuid::new_v4, |pending| pending.custody_id),
                binding,
                source_instance_id,
                checkpoint: previous.and_then(|pending| pending.checkpoint.clone()),
                source_exited: previous.is_some_and(|pending| pending.source_exited),
                candidate_may_exist: previous.is_some_and(|pending| pending.candidate_may_exist),
                desired_state,
                intent_revoked: false,
            };
            validate_custody(connector_id, &custody)?;
            let sequence = record_phase(
                snapshot,
                connector_id,
                &custody,
                NativeCheckpointPhase::Started,
            );
            custody.attempt_sequence = sequence;
            let state = snapshot.connector_state_mut(connector_id);
            state.native_checkpoint = Some(custody.clone());
            state.desired_state = desired_state;
            Ok(custody)
        })
        .await
    }

    /// Revalidate current durable custody after asynchronous runtime work.
    ///
    /// # Errors
    /// Refuses revoked intent, changed deployment, missing custody or write fencing.
    pub async fn require_native_checkpoint(
        &self,
        connector_id: &ConnectorId,
        custody: &NativeCheckpointCustody,
    ) -> Result<(), LifecycleError> {
        let snapshot = self.state.read().await;
        self.require_native_checkpoint_persistence()?;
        require_custody(&snapshot, connector_id, custody)
    }

    async fn advance_native_checkpoint<F>(
        &self,
        connector_id: &ConnectorId,
        custody: &NativeCheckpointCustody,
        phase: NativeCheckpointPhase,
        update: F,
    ) -> Result<NativeCheckpointCustody, LifecycleError>
    where
        F: FnOnce(&mut NativeCheckpointCustody) -> Result<(), LifecycleError> + Send,
    {
        self.require_native_checkpoint_persistence()?;
        self.apply_mutation(|snapshot| {
            require_sequence(snapshot)?;
            require_custody(snapshot, connector_id, custody)?;
            let mut next = custody.clone();
            update(&mut next)?;
            validate_custody(connector_id, &next)?;
            record_phase(snapshot, connector_id, &next, phase);
            Ok(next)
        })
        .await
    }

    /// Commit an authenticated checkpoint before any source retirement.
    ///
    /// # Errors
    /// Refuses different retained state, scope/integrity errors, or revoked custody.
    pub async fn record_native_checkpoint(
        &self,
        connector_id: &ConnectorId,
        custody: &NativeCheckpointCustody,
        checkpoint: ConnectorCheckpoint,
    ) -> Result<NativeCheckpointCustody, LifecycleError> {
        checkpoint
            .validate_for(&custody.request(1))
            .map_err(|_| invalid("native checkpoint did not match source custody"))?;
        self.advance_native_checkpoint(
            connector_id,
            custody,
            NativeCheckpointPhase::Checkpointed,
            |next| {
                if next.source_exited
                    || next.candidate_may_exist
                    || next
                        .checkpoint
                        .as_ref()
                        .is_some_and(|old| old != &checkpoint)
                {
                    return Err(invalid("native checkpoint conflicts with retained custody"));
                }
                next.checkpoint = Some(checkpoint);
                Ok(())
            },
        )
        .await
    }

    /// Record physical exit of the exact checkpointed source.
    ///
    /// # Errors
    /// Refuses missing checkpoint, candidate ownership, or revoked intent.
    pub async fn mark_native_checkpoint_source_exited(
        &self,
        connector_id: &ConnectorId,
        custody: &NativeCheckpointCustody,
    ) -> Result<NativeCheckpointCustody, LifecycleError> {
        self.advance_native_checkpoint(
            connector_id,
            custody,
            NativeCheckpointPhase::SourceExited,
            |next| {
                if next.checkpoint.is_none() || next.candidate_may_exist {
                    return Err(invalid("native source exit requires checkpoint custody"));
                }
                next.source_exited = true;
                Ok(())
            },
        )
        .await
    }

    /// Persist uncertain candidate ownership before invoking the process factory.
    ///
    /// # Errors
    /// Refuses incomplete source retirement, existing candidate, or uninstall intent.
    pub async fn mark_native_checkpoint_candidate_starting(
        &self,
        connector_id: &ConnectorId,
        custody: &NativeCheckpointCustody,
    ) -> Result<NativeCheckpointCustody, LifecycleError> {
        self.advance_native_checkpoint(
            connector_id,
            custody,
            NativeCheckpointPhase::CandidateStarting,
            |next| {
                if !next.source_exited
                    || next.checkpoint.is_none()
                    || next.candidate_may_exist
                    || next.desired_state != DesiredRuntimeState::Disabled
                {
                    return Err(invalid(
                        "native candidate requires exclusive retired-source custody",
                    ));
                }
                next.candidate_may_exist = true;
                Ok(())
            },
        )
        .await
    }

    /// Settle an exact candidate's physical exit even after a newer denial.
    ///
    /// # Errors
    /// Refuses a different attempt or checkpoint, or missing candidate ownership.
    pub async fn settle_native_checkpoint_candidate_exited(
        &self,
        connector_id: &ConnectorId,
        expected: &NativeCheckpointCustody,
    ) -> Result<NativeCheckpointCustody, LifecycleError> {
        self.require_native_checkpoint_persistence()?;
        self.apply_mutation(|snapshot| {
            require_sequence(snapshot)?;
            let mut current = snapshot
                .connectors
                .get(connector_id)
                .and_then(|state| state.native_checkpoint.clone())
                .ok_or_else(|| invalid("native candidate custody is missing"))?;
            if current.custody_id != expected.custody_id
                || current.attempt_sequence != expected.attempt_sequence
                || current.binding != expected.binding
                || current.source_instance_id != expected.source_instance_id
                || current.checkpoint != expected.checkpoint
                || !current.source_exited
                || !current.candidate_may_exist
            {
                return Err(invalid("native candidate custody was superseded"));
            }
            current.candidate_may_exist = false;
            record_phase(
                snapshot,
                connector_id,
                &current,
                NativeCheckpointPhase::CandidateExited,
            );
            Ok(current)
        })
        .await
    }

    /// Record a dormant runtime only after durable checkpoint and process exit.
    ///
    /// # Errors
    /// Refuses unresolved physical custody, changed intent, or failed guard.
    pub async fn complete_native_checkpoint_stop<F>(
        &self,
        connector_id: &ConnectorId,
        custody: &NativeCheckpointCustody,
        guard: F,
    ) -> Result<u64, LifecycleError>
    where
        F: FnOnce() -> Result<(), LifecycleError> + Send,
    {
        self.require_native_checkpoint_persistence()?;
        self.apply_mutation(|snapshot| {
            require_sequence(snapshot)?;
            require_custody(snapshot, connector_id, custody)?;
            if !custody.source_exited || custody.checkpoint.is_none() || custody.candidate_may_exist
            {
                return Err(invalid(
                    "native checkpoint stop has unresolved process custody",
                ));
            }
            guard()?;
            let sequence = record_phase(
                snapshot,
                connector_id,
                custody,
                NativeCheckpointPhase::Stopped,
            );
            snapshot.connector_state_mut(connector_id).observed_state =
                if custody.desired_state == DesiredRuntimeState::Uninstalled {
                    ObservedRuntimeState::Missing
                } else {
                    ObservedRuntimeState::Stopped
                };
            Ok(sequence)
        })
        .await
    }

    /// Grant execution only after an exact restored candidate is published.
    ///
    /// # Errors
    /// Refuses missing exit/restore custody, uninstall intent, changed authority,
    /// a failed final runtime guard, or uncertain persistence.
    pub async fn complete_native_checkpoint_restart<F>(
        &self,
        connector_id: &ConnectorId,
        custody: &NativeCheckpointCustody,
        receipt: &ConnectorRestoreReceipt,
        guard: F,
    ) -> Result<u64, LifecycleError>
    where
        F: FnOnce() -> Result<(), LifecycleError> + Send,
    {
        self.require_native_checkpoint_persistence()?;
        self.apply_mutation(|snapshot| {
            require_sequence(snapshot)?;
            require_custody(snapshot, connector_id, custody)?;
            if !custody.source_exited
                || custody.checkpoint.is_none()
                || !custody.candidate_may_exist
                || custody.desired_state != DesiredRuntimeState::Disabled
            {
                return Err(invalid(
                    "native checkpoint restart has incomplete restore custody",
                ));
            }
            let checkpoint = custody
                .checkpoint
                .as_ref()
                .ok_or_else(|| invalid("native checkpoint restore has no committed state"))?;
            receipt
                .validate_for(&ConnectorRestoreRequest {
                    checkpoint: checkpoint.clone(),
                    target_instance_id: receipt.target_instance_id.clone(),
                    deadline_ms: 1,
                })
                .map_err(|_| invalid("native checkpoint restore proof does not match custody"))?;
            guard()?;
            let sequence = snapshot.append_journal(
                connector_id,
                AdminStateMutation::NativeCheckpointRestored {
                    custody_id: custody.custody_id,
                    checkpoint_id: checkpoint.checkpoint_id.to_string(),
                    target_instance_id: receipt.target_instance_id.clone(),
                },
                Some("native-checkpoint".to_owned()),
            );
            let state = snapshot.connector_state_mut(connector_id);
            state.native_checkpoint = None;
            state.desired_state = DesiredRuntimeState::Enabled;
            state.observed_state = ObservedRuntimeState::Degraded;
            state.last_journal_sequence = sequence;
            Ok(sequence)
        })
        .await
    }
}

#[cfg(all(test, unix))]
mod tests {
    use fcp_core::{ConnectorRestoreReceipt, ConnectorRestoreRequest};
    use serde_json::json;

    use super::*;

    fn binding() -> ConnectorCheckpointBinding {
        ConnectorCheckpointBinding {
            connector_id: ConnectorId::from_static("fcp.test.checkpoint"),
            zone_id: fcp_core::ZoneId::work(),
            deployment_digest: "a".repeat(64),
        }
    }

    fn stop_request(action: LifecycleAction) -> LifecycleTransitionRequest {
        LifecycleTransitionRequest {
            action,
            reason: Some("native checkpoint custody regression".to_owned()),
            initiated_by: Some("test".to_owned()),
            dry_run: false,
        }
    }

    async fn fixture() -> (
        tempfile::TempDir,
        HostAdminStateStore,
        NativeCheckpointCustody,
    ) {
        let directory = tempfile::tempdir().unwrap();
        let store =
            HostAdminStateStore::with_state_path(directory.path().join("admin.json")).unwrap();
        let binding = binding();
        store
            .set_desired_state(&binding.connector_id, DesiredRuntimeState::Enabled, None)
            .await
            .unwrap();
        let revision = store
            .connector_state(&binding.connector_id)
            .await
            .unwrap()
            .last_journal_sequence;
        let custody = store
            .begin_native_checkpoint(
                &binding.connector_id,
                revision,
                binding.clone(),
                InstanceId::new(),
                DesiredRuntimeState::Disabled,
            )
            .await
            .unwrap();
        (directory, store, custody)
    }

    async fn committed(
        store: &HostAdminStateStore,
        custody: &NativeCheckpointCustody,
    ) -> NativeCheckpointCustody {
        let checkpoint = ConnectorCheckpoint::new(
            &custody.request(1000),
            "fcp.test.state.v1",
            json!({ "cursor": 41, "private_state": "native-checkpoint-secret-sentinel" }),
        )
        .unwrap();
        store
            .record_native_checkpoint(&custody.binding.connector_id, custody, checkpoint)
            .await
            .unwrap()
    }

    fn receipt(custody: &NativeCheckpointCustody) -> ConnectorRestoreReceipt {
        ConnectorRestoreReceipt::new(&ConnectorRestoreRequest {
            checkpoint: custody.checkpoint.clone().unwrap(),
            target_instance_id: InstanceId::new(),
            deadline_ms: 1000,
        })
        .unwrap()
    }

    #[fcp_async_core::runtime::test]
    async fn checkpoint_custody_requires_durable_exit_and_exact_restore_before_grant() {
        let (directory, store, custody) = fixture().await;
        let connector = &custody.binding.connector_id;
        assert!(store.connector_execution_fence(connector).await.is_err());
        assert!(
            store
                .set_desired_state(connector, DesiredRuntimeState::Enabled, None)
                .await
                .is_err()
        );
        assert!(
            store
                .mark_native_checkpoint_source_exited(connector, &custody)
                .await
                .is_err()
        );
        let custody = committed(&store, &custody).await;
        assert!(
            store
                .mark_native_checkpoint_candidate_starting(connector, &custody)
                .await
                .is_err()
        );
        let custody = store
            .mark_native_checkpoint_source_exited(connector, &custody)
            .await
            .unwrap();
        let custody = store
            .mark_native_checkpoint_candidate_starting(connector, &custody)
            .await
            .unwrap();
        let proof = receipt(&custody);
        let before = std::fs::read(directory.path().join("admin.json")).unwrap();
        let mut wrong = proof.clone();
        wrong.writer_exclusive = false;
        assert!(
            store
                .complete_native_checkpoint_restart(connector, &custody, &wrong, || Ok(()))
                .await
                .is_err()
        );
        assert!(
            store
                .complete_native_checkpoint_restart(connector, &custody, &proof, || {
                    Err(invalid("exact candidate was replaced"))
                })
                .await
                .is_err()
        );
        assert_eq!(
            std::fs::read(directory.path().join("admin.json")).unwrap(),
            before
        );
        let sequence = store
            .complete_native_checkpoint_restart(connector, &custody, &proof, || Ok(()))
            .await
            .unwrap();
        assert!(store.connector_execution_fence(connector).await.is_ok());
        let state = store.connector_state(connector).await.unwrap();
        assert!(state.native_checkpoint.is_none());
        assert_eq!(state.desired_state, DesiredRuntimeState::Enabled);
        assert_eq!(state.last_journal_sequence, sequence);
        let journal = store.journal(Some(connector)).await;
        assert!(matches!(
            &journal.last().unwrap().mutation,
            AdminStateMutation::NativeCheckpointRestored {
                checkpoint_id,
                target_instance_id,
                ..
            } if checkpoint_id == &proof.checkpoint_id.to_string()
                && target_instance_id == &proof.target_instance_id
        ));
        drop(store);
        let reopened =
            HostAdminStateStore::with_state_path(directory.path().join("admin.json")).unwrap();
        assert!(reopened.connector_execution_fence(connector).await.is_ok());
    }

    #[fcp_async_core::runtime::test]
    async fn checkpoint_retry_retains_state_and_uuid_but_revokes_old_attempt() {
        let (directory, store, custody) = fixture().await;
        let custody = committed(&store, &custody).await;
        let connector = &custody.binding.connector_id;
        let revision = store
            .connector_state(connector)
            .await
            .unwrap()
            .last_journal_sequence;
        let before = std::fs::read(directory.path().join("admin.json")).unwrap();
        let mut wrong = custody.binding.clone();
        wrong.deployment_digest = "b".repeat(64);
        assert!(
            store
                .begin_native_checkpoint(
                    connector,
                    revision,
                    wrong,
                    custody.source_instance_id.clone(),
                    DesiredRuntimeState::Disabled
                )
                .await
                .is_err()
        );
        assert_eq!(
            std::fs::read(directory.path().join("admin.json")).unwrap(),
            before
        );
        let next = store
            .begin_native_checkpoint(
                connector,
                revision,
                custody.binding.clone(),
                custody.source_instance_id.clone(),
                DesiredRuntimeState::Disabled,
            )
            .await
            .unwrap();
        assert_eq!(next.custody_id, custody.custody_id);
        assert_eq!(next.checkpoint, custody.checkpoint);
        assert!(next.attempt_sequence > custody.attempt_sequence);
        assert!(
            store
                .require_native_checkpoint(connector, &custody)
                .await
                .is_err()
        );
        store
            .require_native_checkpoint(connector, &next)
            .await
            .unwrap();
        let exported = store.export_snapshot_json().await.unwrap().to_string();
        assert!(!exported.contains("native-checkpoint-secret-sentinel"));
        assert!(
            std::fs::read_to_string(directory.path().join("admin.json"))
                .unwrap()
                .contains("native-checkpoint-secret-sentinel")
        );
        drop(store);
        let reopened =
            HostAdminStateStore::with_state_path(directory.path().join("admin.json")).unwrap();
        assert_eq!(
            reopened
                .connector_state(connector)
                .await
                .unwrap()
                .native_checkpoint,
            Some(next)
        );
        assert!(reopened.connector_execution_fence(connector).await.is_err());
    }

    #[fcp_async_core::runtime::test]
    async fn newer_stop_revokes_candidate_and_exit_settlement_never_grants_execution() {
        let (_directory, store, custody) = fixture().await;
        let connector = &custody.binding.connector_id;
        let custody = committed(&store, &custody).await;
        let custody = store
            .mark_native_checkpoint_source_exited(connector, &custody)
            .await
            .unwrap();
        let custody = store
            .mark_native_checkpoint_candidate_starting(connector, &custody)
            .await
            .unwrap();
        let revision = store
            .connector_state(connector)
            .await
            .unwrap()
            .last_journal_sequence;
        let denial = store
            .deny_native_checkpoint_stop(
                connector,
                revision,
                Some(&custody),
                &stop_request(LifecycleAction::Uninstall),
            )
            .await
            .unwrap();
        assert_eq!(
            denial.current_desired_state,
            DesiredRuntimeState::Uninstalled
        );
        assert!(
            store
                .complete_native_checkpoint_restart(connector, &custody, &receipt(&custody), || Ok(
                    ()
                ))
                .await
                .is_err()
        );
        let settled = store
            .settle_native_checkpoint_candidate_exited(connector, &custody)
            .await
            .unwrap();
        assert!(settled.intent_revoked);
        assert!(!settled.candidate_may_exist);
        assert!(store.connector_execution_fence(connector).await.is_err());
        let state = store.connector_state(connector).await.unwrap();
        assert_eq!(state.desired_state, DesiredRuntimeState::Uninstalled);
        assert!(
            store
                .begin_native_checkpoint(
                    connector,
                    state.last_journal_sequence,
                    custody.binding.clone(),
                    custody.source_instance_id.clone(),
                    DesiredRuntimeState::Disabled,
                )
                .await
                .is_err()
        );
        assert!(
            store
                .deny_native_checkpoint_stop(
                    connector,
                    revision,
                    Some(&custody),
                    &stop_request(LifecycleAction::Disable),
                )
                .await
                .is_err()
        );
    }

    #[fcp_async_core::runtime::test]
    async fn forged_checkpoint_and_ambiguous_recovery_do_not_change_authority() {
        let (directory, store, custody) = fixture().await;
        let connector = &custody.binding.connector_id;
        let mut checkpoint = ConnectorCheckpoint::new(
            &custody.request(1000),
            "fcp.test.state.v1",
            json!({ "cursor": 41 }),
        )
        .unwrap();
        checkpoint.state = json!({ "cursor": 99 });
        assert!(
            store
                .record_native_checkpoint(connector, &custody, checkpoint)
                .await
                .is_err()
        );
        let custody = committed(&store, &custody).await;
        let custody = store
            .mark_native_checkpoint_source_exited(connector, &custody)
            .await
            .unwrap();
        let custody = store
            .mark_native_checkpoint_candidate_starting(connector, &custody)
            .await
            .unwrap();
        drop(store);
        let reopened =
            HostAdminStateStore::with_state_path(directory.path().join("admin.json")).unwrap();
        let state = reopened.connector_state(connector).await.unwrap();
        assert_eq!(state.native_checkpoint.as_ref(), Some(&custody));
        assert_eq!(
            state.constrain_runtime_observation(ObservedRuntimeState::Stopped),
            ObservedRuntimeState::Unknown
        );
        assert!(reopened.connector_execution_fence(connector).await.is_err());
        assert!(
            reopened
                .complete_native_checkpoint_stop(connector, &custody, || Ok(()))
                .await
                .is_err()
        );
    }

    #[fcp_async_core::runtime::test]
    async fn checkpointed_uninstall_stays_dormant_and_uninstalled() {
        let (_directory, store, custody) = fixture().await;
        let connector = &custody.binding.connector_id;
        let custody = committed(&store, &custody).await;
        let custody = store
            .mark_native_checkpoint_source_exited(connector, &custody)
            .await
            .unwrap();
        let revision = store
            .connector_state(connector)
            .await
            .unwrap()
            .last_journal_sequence;
        let custody = store
            .begin_native_checkpoint(
                connector,
                revision,
                custody.binding.clone(),
                custody.source_instance_id.clone(),
                DesiredRuntimeState::Uninstalled,
            )
            .await
            .unwrap();
        store
            .complete_native_checkpoint_stop(connector, &custody, || Ok(()))
            .await
            .unwrap();
        let state = store.connector_state(connector).await.unwrap();
        assert_eq!(state.desired_state, DesiredRuntimeState::Uninstalled);
        assert_eq!(state.observed_state, ObservedRuntimeState::Missing);
        assert_eq!(state.native_checkpoint, Some(custody.clone()));
        assert!(
            store
                .mark_native_checkpoint_candidate_starting(connector, &custody)
                .await
                .is_err()
        );
        assert!(store.connector_execution_fence(connector).await.is_err());
    }

    #[fcp_async_core::runtime::test]
    async fn volatile_store_cannot_claim_checkpoint_custody() {
        let store = HostAdminStateStore::new();
        let binding = binding();
        store
            .set_desired_state(&binding.connector_id, DesiredRuntimeState::Enabled, None)
            .await
            .unwrap();
        let sequence = store
            .connector_state(&binding.connector_id)
            .await
            .unwrap()
            .last_journal_sequence;
        assert!(
            store
                .begin_native_checkpoint(
                    &binding.connector_id,
                    sequence,
                    binding.clone(),
                    InstanceId::new(),
                    DesiredRuntimeState::Disabled,
                )
                .await
                .is_err()
        );
        assert!(
            store
                .connector_execution_fence(&binding.connector_id)
                .await
                .is_ok()
        );
    }
}
