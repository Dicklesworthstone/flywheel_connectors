//! Same-deployment handoff for explicitly opted-in native singleton writers.
//!
//! The checkpoint protocol requires configure/handshake and restored candidates
//! to remain paused. Only ordinary, authorized invoke/subscribe requests may
//! begin work. This path does not activate remote replicas or change deployment
//! settings, and never treats task completion as proof of physical process exit.

use fcp_core::{
    CONNECTOR_HANDOFF_DEPLOYMENT_DIGEST_ENV, CONNECTOR_HANDOFF_RESTORE_ID_ENV, ConnectorCheckpoint,
    ConnectorCheckpointBinding, ConnectorCheckpointRequest, ConnectorRestoreReceipt,
    ConnectorRestoreRequest,
};
use fcp_host::{
    DesiredRuntimeState, LifecycleAction, NativeCheckpointCustody, ObservedRuntimeState,
};

use super::*;

pub(super) const PROTOCOL_ENV: &str = "FCP_HOST_NATIVE_CHECKPOINT_PROTOCOL";
const PROTOCOL: &str = "fcp.checkpoint.v1";

fn unavailable(reason: &str) -> HostError {
    HostError::Unavailable(reason.to_owned())
}

pub(super) fn opted_in(config: &ConnectorConfig) -> bool {
    config
        .env
        .get(PROTOCOL_ENV)
        .is_some_and(|value| value == PROTOCOL)
}

pub(super) fn validate_settings(config: &ConnectorConfig) -> HostResult<()> {
    if config
        .env
        .get(PROTOCOL_ENV)
        .is_some_and(|value| value != PROTOCOL)
    {
        return Err(unavailable("unsupported native checkpoint protocol"));
    }
    if [
        CONNECTOR_HANDOFF_DEPLOYMENT_DIGEST_ENV,
        CONNECTOR_HANDOFF_RESTORE_ID_ENV,
    ]
    .iter()
    .any(|name| config.env.contains_key(*name))
    {
        return Err(unavailable(
            "checkpoint deployment and restore environment variables are reserved for the host",
        ));
    }
    Ok(())
}

fn binding_for_config(
    config: &ConnectorConfig,
    policy: ConnectorStatePolicy,
) -> HostResult<ConnectorCheckpointBinding> {
    validate_settings(config)?;
    if !cfg!(target_os = "linux")
        || !opted_in(config)
        || policy.model != ConnectorStateKind::SingletonWriter
        || config.prewarm.strategy != PrewarmStrategy::OnDemand
        || config.allowed_zones.len() != 1
        || config.runtime_network_enforcement == RuntimeNetworkEnforcement::WasiSandbox
    {
        return Err(unavailable(
            "native checkpoint handoff requires an opted-in Linux singleton native deployment in exactly one zone",
        ));
    }
    let manifest_digest = policy
        .manifest_digest
        .ok_or_else(|| unavailable("native checkpoint handoff requires an admitted manifest"))?;
    let pin = config.binary_sha256.as_deref().ok_or_else(|| {
        unavailable("native checkpoint handoff requires an explicit executable SHA-256 pin")
    })?;
    if pin.len() != 64 || !pin.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(unavailable("native checkpoint executable pin is invalid"));
    }
    if !config
        .env
        .get(CONNECTOR_STATE_DIR_ENV)
        .is_some_and(|root| !root.is_empty() && StdPath::new(root).is_absolute())
    {
        return Err(unavailable(
            "native checkpoint handoff requires an explicit absolute FCP_CONNECTOR_STATE",
        ));
    }
    let connector_id = config
        .id
        .parse()
        .map_err(|_| unavailable("native checkpoint connector identity is invalid"))?;
    let zone_id = config.allowed_zones[0]
        .parse()
        .map_err(|_| unavailable("native checkpoint zone is invalid"))?;
    let authority = json!({
        "protocol": PROTOCOL,
        "managed_config": config,
        "manifest_digest": hex::encode(manifest_digest),
        "state_model": policy.model.as_str(),
    });
    let bytes = to_deterministic_cbor(&authority)
        .map_err(|_| unavailable("native checkpoint deployment cannot be canonicalized"))?;
    let binding = ConnectorCheckpointBinding {
        connector_id,
        zone_id,
        deployment_digest: blake3::hash(&bytes).to_hex().to_string(),
    };
    binding
        .validate()
        .map_err(|_| unavailable("native checkpoint deployment binding is invalid"))?;
    Ok(binding)
}

/// Retained custody cannot be stranded by accepting changed dormant settings.
pub(super) async fn validate_inventory_config(
    lifecycle: &HostAdminStateStore,
    connector_id: &ConnectorId,
    config: &ConnectorConfig,
    policy: ConnectorStatePolicy,
) -> HostResult<()> {
    if let Some(custody) = lifecycle
        .connector_state(connector_id)
        .await
        .and_then(|state| state.native_checkpoint)
    {
        if binding_for_config(config, policy)? != custody.binding {
            return Err(unavailable(
                "managed configuration cannot change while native checkpoint custody is pending",
            ));
        }
    }
    Ok(())
}

/// Inject host authority only into the child configuration. The registry keeps
/// the original managed settings so ephemeral restore variables cannot change
/// the deployment digest or become durable operator configuration.
pub(super) fn runtime_config(
    config: &ConnectorConfig,
    policy: ConnectorStatePolicy,
    restore_id: Option<ObjectId>,
) -> HostResult<ConnectorConfig> {
    validate_settings(config)?;
    let mut runtime = config.clone();
    if opted_in(config) {
        let binding = binding_for_config(config, policy)?;
        runtime.env.insert(
            CONNECTOR_HANDOFF_DEPLOYMENT_DIGEST_ENV.to_owned(),
            binding.deployment_digest,
        );
        if let Some(restore_id) = restore_id {
            runtime.env.insert(
                CONNECTOR_HANDOFF_RESTORE_ID_ENV.to_owned(),
                restore_id.to_string(),
            );
        }
    } else if restore_id.is_some() {
        return Err(unavailable(
            "native checkpoint restore was not explicitly opted in",
        ));
    }
    Ok(runtime)
}

fn require_current(
    state: &AppState,
    entry: &RegistryEntry,
    generation: u64,
    deadline: Instant,
) -> HostResult<()> {
    if Instant::now() >= deadline {
        return Err(unavailable(
            "native checkpoint handoff exceeded its original deadline; execution remains denied",
        ));
    }
    state.registry.require_generation(generation)?;
    entry.state_policy.require_admitted_manifest(&entry.config)
}

async fn require_custody(
    state: &AppState,
    connector_id: &ConnectorId,
    entry: &RegistryEntry,
    custody: &NativeCheckpointCustody,
    generation: u64,
    deadline: Instant,
) -> HostResult<()> {
    require_current(state, entry, generation, deadline)?;
    state
        .lifecycle
        .require_native_checkpoint(connector_id, custody)
        .await
        .map_err(map_lifecycle_host_error)?;
    require_current(state, entry, generation, deadline)
}

fn remaining_ms(deadline: Instant) -> HostResult<u64> {
    let millis = u64::try_from(
        deadline
            .saturating_duration_since(Instant::now())
            .as_millis(),
    )
    .unwrap_or(30_000)
    .min(30_000);
    if millis == 0 {
        return Err(unavailable(
            "native checkpoint handoff has no remaining deadline budget",
        ));
    }
    Ok(millis)
}

fn validate_admission(
    state: &AppState,
    entry: &RegistryEntry,
    pending: Option<&NativeCheckpointCustody>,
) -> HostResult<(ConnectorCheckpointBinding, ValidatedConnectorConfig)> {
    if state.registry.capability_verifying_key.is_none()
        || !matches!(
            &entry.connector,
            ConnectorRuntime::Native(_) | ConnectorRuntime::Dormant(_)
        )
    {
        return Err(unavailable(
            "native checkpoint handoff requires an authenticated native session",
        ));
    }
    let binding = binding_for_config(&entry.config, entry.state_policy)?;
    if pending.is_some_and(|custody| custody.binding != binding) {
        return Err(unavailable(
            "retained native checkpoint belongs to another deployment",
        ));
    }
    if matches!(&entry.connector, ConnectorRuntime::Dormant(_))
        && !pending.is_some_and(|custody| {
            custody.checkpoint.is_some() && custody.source_exited && !custody.candidate_may_exist
        })
    {
        return Err(unavailable(
            "dormant native recovery requires a committed checkpoint and proven exclusive process custody",
        ));
    }
    entry
        .state_policy
        .require_admitted_manifest(&entry.config)?;
    // Run current settings, HRW launch eligibility and manifest admission again,
    // including when a restarted host only retained dormant configuration.
    let mut admitted = lifecycle_runtime::validate_activation(entry)?;
    if admitted.native_executable.is_none() {
        admitted.native_executable =
            native_artifact::AdmittedNativeExecutable::capture_for_platform(&entry.config)?;
    }
    admitted
        .native_executable
        .as_ref()
        .ok_or_else(|| unavailable("native checkpoint recovery has no immutable executable"))?
        .require_pin(&entry.config)?;
    admitted.manifest_constraints = entry.manifest_constraints.clone();
    admitted.state_policy = entry.state_policy;
    entry
        .state_policy
        .require_admitted_manifest(&entry.config)?;
    Ok((binding, admitted))
}

/// The lifecycle controller selects the exact native actor before using this
/// closed control scope. Ordinary health, invocation and arbitrary RPC methods
/// cannot select the transport-only path.
enum CheckpointControl<'a> {
    Health,
    Checkpoint(&'a ConnectorCheckpointRequest),
    Restore(&'a ConnectorRestoreRequest),
}

impl CheckpointControl<'_> {
    fn into_request(self) -> HostResult<(&'static str, Value)> {
        match self {
            Self::Health => Ok(("health", json!({}))),
            Self::Checkpoint(request) => {
                request
                    .validate()
                    .map_err(|_| unavailable("native checkpoint control request is invalid"))?;
                serde_json::to_value(request)
                    .map(|params| ("checkpoint", params))
                    .map_err(|_| unavailable("native checkpoint request cannot be encoded"))
            }
            Self::Restore(request) => {
                request
                    .validate()
                    .map_err(|_| unavailable("native checkpoint restore request is invalid"))?;
                serde_json::to_value(request)
                    .map(|params| ("restore", params))
                    .map_err(|_| unavailable("native checkpoint restore cannot be encoded"))
            }
        }
    }
}

async fn control_rpc(
    native: &SubprocessConnector,
    zone: &ZoneId,
    control: CheckpointControl<'_>,
    termination: &NativeInvocationTermination,
) -> HostResult<Value> {
    if native.capability_verifying_key.is_none() {
        return Err(unavailable(
            "native checkpoint control requires an authenticated session",
        ));
    }
    let (method, params) = control.into_request()?;
    let rpc = termination.register_rpc_for_method(method);
    let _waiter = rpc.waiter();
    if rpc.is_cancelled() {
        return Err(unavailable(
            "native checkpoint control was cancelled before admission",
        ));
    }
    let result = async {
        let mut handshaken_zone =
            fcp_async_core::time::timeout(rpc.remaining(), native.handshaken_zone.lock())
                .await
                .map_err(|_| {
                    unavailable("native checkpoint session lock exceeded its RPC deadline")
                })?;
        let _lock_hold_monitor = HandshakenZoneLockHoldMonitor {
            connector_id: native.summary.id.as_str(),
            acquired_at: Instant::now(),
            threshold: HANDSHAKEN_ZONE_LOCK_HOLD_WARN_THRESHOLD,
        };
        // An existing authenticated session may quiesce a local actor even
        // when its provider is unavailable. Missing/changed sessions still
        // require the ordinary capability negotiation and its validations.
        native
            .handshake_if_needed(zone, &mut handshaken_zone, Some(termination))
            .await?;
        if rpc.is_cancelled() {
            return Err(unavailable(
                "native checkpoint control expired before queue admission",
            ));
        }
        native.queue_native_rpc(method, params, &rpc).await
    }
    .await;
    // Provider failures must neither block local quiescence nor be erased by
    // a successful local control exchange. Physical ownership and cancellation
    // retain exactly the same queue ticket and settlement rules as normal RPCs.
    SubprocessConnector::finish_native_rpc(&rpc, result)
}

async fn ready_instance(
    connector_id: &ConnectorId,
    native: &SubprocessConnector,
    zone: &ZoneId,
    termination: &NativeInvocationTermination,
) -> HostResult<InstanceId> {
    let health = control_rpc(native, zone, CheckpointControl::Health, termination).await?;
    session::prepared_from_health(connector_id.clone(), zone.clone(), health)
        .map(|prepared| prepared.instance_id)
        .map_err(|_| unavailable("native checkpoint session did not prove a ready instance"))
}

async fn settle_candidate(
    state: &AppState,
    connector_id: &ConnectorId,
    candidate: &SubprocessConnector,
    custody: &NativeCheckpointCustody,
    generation: u64,
    deadline: Instant,
) {
    let _ = candidate.retire_runtime(deadline).await;
    if candidate.runtime_retirement.is_exited()
        && state.registry.require_generation(generation).is_ok()
    {
        let _ = state
            .lifecycle
            .settle_native_checkpoint_candidate_exited(connector_id, custody)
            .await;
    }
}

/// The caller owns the inventory transaction for the entire transition.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(super) async fn transition_selected(
    state: &AppState,
    connector_id: &ConnectorId,
    entry: &RegistryEntry,
    generation: u64,
    previous: &ConnectorAdminStatus,
    request: &LifecycleTransitionRequest,
    early_denial: Option<&LifecycleTransitionResponse>,
    deadline: Instant,
) -> HostResult<LifecycleTransitionResponse> {
    let stop_only = matches!(
        request.action,
        LifecycleAction::Disable | LifecycleAction::Uninstall
    );
    let desired = if request.action == LifecycleAction::Uninstall {
        DesiredRuntimeState::Uninstalled
    } else {
        DesiredRuntimeState::Disabled
    };
    let mut response = LifecycleTransitionResponse {
        connector_id: connector_id.to_string(),
        action: request.action,
        dry_run: request.dry_run,
        previous_desired_state: early_denial.map_or(previous.desired_state, |denial| {
            denial.previous_desired_state
        }),
        current_desired_state: if stop_only {
            desired
        } else {
            DesiredRuntimeState::Enabled
        },
        observed_state: previous.observed_state,
        lifecycle_status: previous.lifecycle.clone(),
        journal_sequence: previous.last_journal_sequence,
        transitioned_at: Utc::now(),
    };
    require_current(state, entry, generation, deadline)?;
    let mut selected = state
        .lifecycle
        .connector_state(connector_id)
        .await
        .ok_or_else(|| unavailable("native checkpoint lifecycle state is missing"))?;
    if selected.last_journal_sequence != previous.last_journal_sequence {
        return Err(unavailable(
            "native checkpoint lifecycle preparation was superseded",
        ));
    }
    if (selected.desired_state == DesiredRuntimeState::Uninstalled
        || selected
            .native_checkpoint
            .as_ref()
            .is_some_and(|custody| custody.desired_state == DesiredRuntimeState::Uninstalled))
        && request.action != LifecycleAction::Uninstall
    {
        return Err(unavailable(
            "uninstalled native checkpoint custody cannot resume execution",
        ));
    }
    if !matches!(
        request.action,
        LifecycleAction::Restart
            | LifecycleAction::Enable
            | LifecycleAction::Disable
            | LifecycleAction::Uninstall
    ) || (request.action == LifecycleAction::Enable && selected.native_checkpoint.is_none())
    {
        return Err(unavailable(
            "native checkpoint transition requires explicit recoverable custody",
        ));
    }
    if stop_only && !request.dry_run && early_denial.is_none() {
        // Stop denial is durable even if checkpoint admission or quiescence
        // subsequently fails. A checkpoint error never restores authority.
        let denial = state
            .lifecycle
            .deny_native_checkpoint_stop(
                connector_id,
                selected.last_journal_sequence,
                selected.native_checkpoint.as_ref(),
                request,
            )
            .await
            .map_err(map_lifecycle_host_error)?;
        selected = state
            .lifecycle
            .connector_state(connector_id)
            .await
            .ok_or_else(|| unavailable("native checkpoint stop state disappeared"))?;
        if selected.last_journal_sequence != denial.journal_sequence
            || selected.desired_state != desired
        {
            return Err(unavailable("native checkpoint stop denial was superseded"));
        }
        response.journal_sequence = denial.journal_sequence;
    }
    let (binding, admitted) =
        validate_admission(state, entry, selected.native_checkpoint.as_ref())?;
    generation
        .checked_add(if stop_only { 1 } else { 2 })
        .ok_or_else(|| unavailable("connector inventory generation is exhausted"))?;
    require_current(state, entry, generation, deadline)?;
    if request.dry_run {
        return Ok(response);
    }
    let termination = NativeInvocationTermination::new(deadline);
    let source_instance_id = match &selected.native_checkpoint {
        Some(pending) => pending.source_instance_id.clone(),
        None => {
            let ConnectorRuntime::Native(native) = &entry.connector else {
                return Err(unavailable("native checkpoint source is not retained"));
            };
            ready_instance(connector_id, native, &binding.zone_id, &termination).await?
        }
    };
    require_current(state, entry, generation, deadline)?;
    let mut custody = state
        .lifecycle
        .begin_native_checkpoint(
            connector_id,
            selected.last_journal_sequence,
            binding,
            source_instance_id,
            desired,
        )
        .await
        .map_err(map_lifecycle_host_error)?;
    let mut generation = generation;
    let zone = custody.binding.zone_id.clone();

    if let ConnectorRuntime::Native(native) = &entry.connector {
        require_custody(state, connector_id, entry, &custody, generation, deadline).await?;
        if custody.candidate_may_exist {
            native.retire_runtime(deadline).await?;
            require_custody(state, connector_id, entry, &custody, generation, deadline).await?;
            if !native.runtime_retirement.is_exited() {
                return Err(unavailable(
                    "native checkpoint candidate exit is unconfirmed",
                ));
            }
            custody = state
                .lifecycle
                .settle_native_checkpoint_candidate_exited(connector_id, &custody)
                .await
                .map_err(map_lifecycle_host_error)?;
        } else if !custody.source_exited {
            if custody.checkpoint.is_none() {
                let checkpoint_request = custody.request(remaining_ms(deadline)?);
                let value = control_rpc(
                    native,
                    &zone,
                    CheckpointControl::Checkpoint(&checkpoint_request),
                    &termination,
                )
                .await?;
                let checkpoint = ConnectorCheckpoint::from_value(value)
                    .and_then(|checkpoint| {
                        checkpoint.validate_for(&checkpoint_request)?;
                        Ok(checkpoint)
                    })
                    .map_err(|_| {
                        unavailable("native source did not prove a valid quiesced checkpoint")
                    })?;
                require_custody(state, connector_id, entry, &custody, generation, deadline).await?;
                custody = state
                    .lifecycle
                    .record_native_checkpoint(connector_id, &custody, checkpoint)
                    .await
                    .map_err(map_lifecycle_host_error)?;
            }
            require_custody(state, connector_id, entry, &custody, generation, deadline).await?;
            native.retire_runtime(deadline).await?;
            require_custody(state, connector_id, entry, &custody, generation, deadline).await?;
            if !native.runtime_retirement.is_exited() {
                return Err(unavailable("native checkpoint source exit is unconfirmed"));
            }
            custody = state
                .lifecycle
                .mark_native_checkpoint_source_exited(connector_id, &custody)
                .await
                .map_err(map_lifecycle_host_error)?;
        } else if !native.runtime_retirement.is_exited() {
            return Err(unavailable(
                "retained native owner does not match proven source exit",
            ));
        }
        require_custody(state, connector_id, entry, &custody, generation, deadline).await?;
        generation = lifecycle_runtime::publish_entry(
            &state.registry,
            connector_id,
            lifecycle_runtime::dormant_entry(entry.config.clone(), admitted.clone(), desired)?,
            generation,
            None,
            deadline,
        )
        .await?;
    } else if stop_only {
        // Preserve a later uninstall's distinct denied intent in the dormant
        // inventory without ever constructing another writer.
        generation = lifecycle_runtime::publish_entry(
            &state.registry,
            connector_id,
            lifecycle_runtime::dormant_entry(entry.config.clone(), admitted.clone(), desired)?,
            generation,
            None,
            deadline,
        )
        .await?;
    }

    require_custody(state, connector_id, entry, &custody, generation, deadline).await?;
    if stop_only {
        let (published, published_generation) =
            lifecycle_runtime::selected_entry(&state.registry, connector_id).await?;
        if published_generation != generation
            || !matches!(&published.connector, ConnectorRuntime::Dormant(_))
        {
            return Err(unavailable(
                "native checkpoint stop has no current dormant runtime",
            ));
        }
        response.journal_sequence = state
            .lifecycle
            .complete_native_checkpoint_stop(connector_id, &custody, || {
                require_current(state, entry, generation, deadline).map_err(|error| {
                    LifecycleError::Persistence {
                        reason: error.to_string(),
                    }
                })
            })
            .await
            .map_err(map_lifecycle_host_error)?;
        response.observed_state = if desired == DesiredRuntimeState::Uninstalled {
            ObservedRuntimeState::Missing
        } else {
            ObservedRuntimeState::Stopped
        };
        response.transitioned_at = Utc::now();
        return Ok(response);
    }

    let checkpoint = custody
        .checkpoint
        .clone()
        .ok_or_else(|| unavailable("native checkpoint recovery has no committed state"))?;
    custody = state
        .lifecycle
        .mark_native_checkpoint_candidate_starting(connector_id, &custody)
        .await
        .map_err(map_lifecycle_host_error)?;
    require_custody(state, connector_id, entry, &custody, generation, deadline).await?;
    let candidate = build_registry_entry_for_checkpoint(
        entry.config.clone(),
        admitted,
        Arc::clone(&state.registry.resilience),
        state.registry.capability_verifying_key,
        Some(checkpoint.checkpoint_id),
    )
    .await?;
    let ConnectorRuntime::Native(native) = &candidate.connector else {
        return Err(unavailable(
            "native checkpoint replacement is not a native process",
        ));
    };
    let restored = async {
        require_custody(state, connector_id, entry, &custody, generation, deadline).await?;
        let target_instance_id = ready_instance(connector_id, native, &zone, &termination).await?;
        let restore_request = ConnectorRestoreRequest {
            checkpoint,
            target_instance_id,
            deadline_ms: remaining_ms(deadline)?,
        };
        restore_request.validate().map_err(|_| {
            unavailable("native checkpoint replacement did not prove a fresh instance")
        })?;
        let value = control_rpc(
            native,
            &zone,
            CheckpointControl::Restore(&restore_request),
            &termination,
        )
        .await?;
        let receipt = ConnectorRestoreReceipt::from_value(value)
            .map_err(|_| unavailable("native checkpoint restore receipt is invalid"))?;
        receipt.validate_for(&restore_request).map_err(|_| {
            unavailable("native checkpoint restore did not prove exact paused writer custody")
        })?;
        if ready_instance(connector_id, native, &zone, &termination).await?
            != restore_request.target_instance_id
        {
            return Err(unavailable(
                "native checkpoint replacement session changed during restore",
            ));
        }
        require_custody(state, connector_id, entry, &custody, generation, deadline).await?;
        Ok::<ConnectorRestoreReceipt, HostError>(receipt)
    }
    .await;
    let receipt = match restored {
        Ok(receipt) => receipt,
        Err(error) => {
            settle_candidate(state, connector_id, native, &custody, generation, deadline).await;
            return Err(error);
        }
    };
    let retained = Arc::clone(native);
    generation = match lifecycle_runtime::publish_entry(
        &state.registry,
        connector_id,
        candidate,
        generation,
        None,
        deadline,
    )
    .await
    {
        Ok(next) => next,
        Err(error) => {
            settle_candidate(
                state,
                connector_id,
                &retained,
                &custody,
                generation,
                deadline,
            )
            .await;
            return Err(error);
        }
    };
    require_custody(state, connector_id, entry, &custody, generation, deadline).await?;
    let (published, published_generation) =
        lifecycle_runtime::selected_entry(&state.registry, connector_id).await?;
    if published_generation != generation
        || !matches!(
            &published.connector,
            ConnectorRuntime::Native(current) if Arc::ptr_eq(current, &retained)
        )
    {
        return Err(unavailable(
            "native checkpoint replacement identity changed before activation",
        ));
    }
    response.journal_sequence = state
        .lifecycle
        .complete_native_checkpoint_restart(connector_id, &custody, &receipt, || {
            require_current(state, entry, generation, deadline).map_err(|error| {
                LifecycleError::Persistence {
                    reason: error.to_string(),
                }
            })?;
            if retained.runtime_retirement.is_exited() {
                return Err(LifecycleError::Persistence {
                    reason: "native checkpoint replacement exited before activation".to_owned(),
                });
            }
            Ok(())
        })
        .await
        .map_err(map_lifecycle_host_error)?;
    // Do not await work after the durable grant. The replacement remains paused
    // until a separately authorized invoke/subscribe requests actual work.
    response.observed_state = ObservedRuntimeState::Degraded;
    response.transitioned_at = Utc::now();
    Ok(response)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use fcp_crypto::ed25519::Ed25519SigningKey;
    use fcp_host::{CircuitBreakerConfig, CircuitState, HealthRouterConfig, ResilienceConfig};
    use sha2::{Digest, Sha256};

    use super::*;

    const CONNECTOR: &str = "fcp.test.native-checkpoint";

    type Fixture = (
        tempfile::TempDir,
        Arc<AppState>,
        Arc<SubprocessConnector>,
        Ed25519SigningKey,
        TestHrwLeaseRoutingOverrideGuard,
    );

    fn request(action: LifecycleAction) -> LifecycleTransitionRequest {
        LifecycleTransitionRequest {
            action,
            reason: Some("generic native checkpoint regression".to_owned()),
            initiated_by: Some("test".to_owned()),
            dry_run: false,
        }
    }

    async fn fixture(fault: Option<&str>, block_restore: bool) -> Fixture {
        fixture_with_resilience(fault, block_restore, None).await
    }

    async fn fixture_with_resilience(
        fault: Option<&str>,
        block_restore: bool,
        source_resilience: Option<Arc<ResilienceLayer>>,
    ) -> Fixture {
        let connector_id = ConnectorId::from_static(CONNECTOR);
        let eligible_nodes = vec![
            TailscaleNodeId::new("native-checkpoint-a"),
            TailscaleNodeId::new("native-checkpoint-b"),
            TailscaleNodeId::new("native-checkpoint-c"),
        ];
        let subject = singleton_writer_connector_lease_subject_id(&connector_id, &ZoneId::work());
        let local_node =
            fcp_mesh::planner::select_lease_holder(&ZoneId::work(), &subject, &eligible_nodes)
                .unwrap();
        let routing = set_test_hrw_lease_routing_override(Some(HrwLeaseRoutingConfig {
            local_node,
            eligible_nodes,
            current_lease_seq: Some(42),
        }));
        let directory = tempfile::tempdir().unwrap();
        let mut config = crate::tests::subprocess_test_connector_config(CONNECTOR);
        config.binary_sha256 = Some(hex::encode(Sha256::digest(
            std::fs::read(&config.binary).unwrap(),
        )));
        let manifest = directory.path().join("manifest.toml");
        std::fs::write(
            &manifest,
            crate::tests::state_policy_test_manifest_for(
                CONNECTOR,
                Some("singleton_writer"),
                false,
            ),
        )
        .unwrap();
        config.manifest_path = Some(manifest.display().to_string());
        config
            .env
            .insert(PROTOCOL_ENV.to_owned(), PROTOCOL.to_owned());
        config.env.insert(
            CONNECTOR_STATE_DIR_ENV.to_owned(),
            directory.path().join("state").display().to_string(),
        );
        config.env.insert(
            "FCP_TEST_CONNECTOR_REQUIRE_INSTANCE_BINDING".to_owned(),
            "1".to_owned(),
        );
        if let Some(fault) = fault {
            config.env.insert(
                "FCP_TEST_CONNECTOR_NATIVE_CHECKPOINT_FAULT".to_owned(),
                fault.to_owned(),
            );
        }
        if block_restore {
            config.env.insert(
                "FCP_TEST_CONNECTOR_RESTORE_READY".to_owned(),
                directory.path().join("restore-ready").display().to_string(),
            );
            config.env.insert(
                "FCP_TEST_CONNECTOR_RESTORE_RELEASE".to_owned(),
                directory
                    .path()
                    .join("restore-release")
                    .display()
                    .to_string(),
            );
        }
        let lifecycle = Arc::new(
            HostAdminStateStore::with_state_path(directory.path().join("admin.json")).unwrap(),
        );
        lifecycle
            .set_desired_state(&connector_id, DesiredRuntimeState::Enabled, None)
            .await
            .unwrap();
        let key = Ed25519SigningKey::generate();
        let registry = Arc::new(
            SubprocessRegistry::from_configs_with_lifecycle(
                vec![config],
                Some(key.verifying_key().to_bytes()),
                &lifecycle,
            )
            .await
            .unwrap(),
        );
        if let Some(resilience) = source_resilience {
            let mut inventory = registry.state.write().await;
            let entry = inventory.connectors.get_mut(&connector_id).unwrap();
            let ConnectorRuntime::Native(native) = &mut entry.connector else {
                panic!("checkpoint fixture must own a native source");
            };
            Arc::get_mut(native)
                .expect("fixture owns the only source handle before exposure")
                .resilience = resilience;
        }
        lifecycle
            .reconcile_registered_connectors(&registry.list().await)
            .await
            .unwrap();
        let state = crate::tests::dispatcher_app_state(
            registry,
            lifecycle,
            Some(key.verifying_key()),
            HashMap::new(),
        );
        let source = selected_native(&state).await;
        (directory, state, source, key, routing)
    }

    async fn selected_native(state: &AppState) -> Arc<SubprocessConnector> {
        let (entry, _) = lifecycle_runtime::selected_entry(
            &state.registry,
            &ConnectorId::from_static(CONNECTOR),
        )
        .await
        .unwrap();
        let ConnectorRuntime::Native(native) = entry.connector else {
            panic!("expected retained native checkpoint process");
        };
        native
    }

    async fn health(native: &SubprocessConnector) -> Value {
        native
            .rpc_in_handshaken_zone(&ZoneId::work(), "health", json!({}))
            .await
            .unwrap()
    }

    fn invoke(key: &Ed25519SigningKey, instance: &InstanceId) -> InvokeRequest {
        InvokeRequest {
            r#type: "invoke".to_owned(),
            id: RequestId::random(),
            connector_id: ConnectorId::from_static(CONNECTOR),
            operation: OperationId::from_static("test.echo"),
            zone_id: ZoneId::work(),
            input: json!({ "message": "resumed under fresh instance authority" }),
            capability_token: crate::tests::test_capability_token_for_instance(
                key,
                "cap.test.echo",
                "test.echo",
                "z:work",
                instance,
            ),
            holder_proof: None,
            context: None,
            idempotency_key: None,
            lease_seq: None,
            deadline_ms: None,
            correlation_id: None,
            provenance: None,
            approval_tokens: Vec::new(),
        }
    }

    async fn wait_for_restore(directory: &StdPath) {
        fcp_async_core::time::timeout(Duration::from_secs(10), async {
            while !directory.join("restore-ready").exists() {
                fcp_async_core::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("candidate reached paused restore barrier");
    }

    #[fcp_async_core::runtime::test]
    async fn generic_restart_preserves_state_and_replaces_exact_process_and_instance() {
        let (_directory, state, source, key, _routing) = fixture(None, false).await;
        let connector = ConnectorId::from_static(CONNECTOR);
        let original =
            session::prepared_from_health(connector.clone(), ZoneId::work(), health(&source).await)
                .unwrap();
        let old_fence = state
            .lifecycle
            .connector_execution_fence(&connector)
            .await
            .unwrap();
        let response =
            lifecycle_runtime::transition(&state, &connector, &request(LifecycleAction::Restart))
                .await
                .unwrap();
        assert_eq!(response.current_desired_state, DesiredRuntimeState::Enabled);
        assert!(source.runtime_retirement.is_exited());
        assert!(old_fence.require_current().is_err());
        let replacement = selected_native(&state).await;
        assert!(!Arc::ptr_eq(&source, &replacement));
        let observed = health(&replacement).await;
        assert_eq!(observed["details"]["checkpoint_restored"], true);
        assert_eq!(observed["details"]["checkpoint_state"]["cursor"], 41);
        assert_eq!(observed["details"]["checkpoint_writer_exclusive"], true);
        let prepared =
            session::prepared_from_health(connector.clone(), ZoneId::work(), observed).unwrap();
        assert_ne!(prepared.instance_id, original.instance_id);
        state
            .lifecycle
            .connector_execution_fence(&connector)
            .await
            .unwrap()
            .require_current()
            .unwrap();
        assert!(
            replacement
                .invoke(invoke(&key, &original.instance_id))
                .await
                .is_err()
        );
        let result = replacement
            .invoke(invoke(&key, &prepared.instance_id))
            .await
            .unwrap();
        assert_eq!(result.status, InvokeStatus::Ok);
        assert_eq!(
            result.result.unwrap()["instance_id"],
            json!(prepared.instance_id)
        );
        assert!(
            state
                .lifecycle
                .connector_state(&connector)
                .await
                .unwrap()
                .native_checkpoint
                .is_none()
        );
        state
            .registry
            .shutdown(Instant::now() + Duration::from_secs(5))
            .await
            .unwrap();
    }

    #[fcp_async_core::runtime::test]
    async fn checkpoint_restart_reaches_prepared_source_with_open_provider_admission() {
        let resilience = Arc::new(ResilienceLayer::new(ResilienceConfig {
            circuit_breaker: CircuitBreakerConfig {
                failure_threshold: 1,
                open_duration: Duration::from_secs(300),
                ..CircuitBreakerConfig::default()
            },
            health: HealthRouterConfig {
                unhealthy_threshold: 1,
                probe_interval: Duration::from_secs(300),
                ..HealthRouterConfig::default()
            },
            ..ResilienceConfig::default()
        }));
        let (_directory, state, source, _key, _routing) =
            fixture_with_resilience(None, false, Some(Arc::clone(&resilience))).await;
        let connector = ConnectorId::from_static(CONNECTOR);
        let original =
            session::prepared_from_health(connector.clone(), ZoneId::work(), health(&source).await)
                .unwrap();
        let failure = resilience
            .execute(&connector, RequestPriority::Critical, "invoke", async {
                Err::<(), _>("provider unavailable")
            })
            .await;
        assert!(matches!(
            failure,
            Err(ResilienceError::Inner("provider unavailable"))
        ));
        assert_eq!(resilience.circuit_state(&connector), CircuitState::Open);
        assert!(matches!(
            resilience.connector_health(&connector),
            ConnectorHealth::Unavailable { .. }
        ));
        // Ordinary health still obeys provider admission. Local handoff must
        // not make that public path bypass or reset the failed provider gates.
        assert!(
            source
                .rpc_in_handshaken_zone(&ZoneId::work(), "health", json!({}))
                .await
                .is_err()
        );
        let before_control = resilience.metrics(&connector);

        lifecycle_runtime::transition(&state, &connector, &request(LifecycleAction::Restart))
            .await
            .unwrap();
        assert!(source.runtime_retirement.is_exited());
        assert_eq!(resilience.circuit_state(&connector), CircuitState::Open);
        assert!(matches!(
            resilience.connector_health(&connector),
            ConnectorHealth::Unavailable { .. }
        ));
        assert_eq!(resilience.metrics(&connector), before_control);
        let replacement = selected_native(&state).await;
        assert!(!Arc::ptr_eq(&source, &replacement));
        let observed = health(&replacement).await;
        assert_eq!(observed["details"]["checkpoint_state"]["cursor"], 41);
        let prepared = session::prepared_from_health(connector, ZoneId::work(), observed).unwrap();
        assert_ne!(prepared.instance_id, original.instance_id);
        state
            .registry
            .shutdown(Instant::now() + Duration::from_secs(5))
            .await
            .unwrap();
    }

    #[fcp_async_core::runtime::test]
    async fn disabled_checkpoint_recovers_after_host_reopen_and_uninstall_never_resumes() {
        let (directory, state, source, key, _routing) = fixture(None, false).await;
        let connector = ConnectorId::from_static(CONNECTOR);
        lifecycle_runtime::transition(&state, &connector, &request(LifecycleAction::Disable))
            .await
            .unwrap();
        assert!(source.runtime_retirement.is_exited());
        let (dormant, _) = lifecycle_runtime::selected_entry(&state.registry, &connector)
            .await
            .unwrap();
        assert!(matches!(&dormant.connector, ConnectorRuntime::Dormant(_)));
        assert!(
            state
                .lifecycle
                .connector_execution_fence(&connector)
                .await
                .is_err()
        );
        let retained = state
            .lifecycle
            .connector_state(&connector)
            .await
            .unwrap()
            .native_checkpoint
            .unwrap();
        assert!(
            retained.checkpoint.is_some()
                && retained.source_exited
                && !retained.candidate_may_exist
        );

        let reopened = Arc::new(
            HostAdminStateStore::with_state_path(directory.path().join("admin.json")).unwrap(),
        );
        let registry = Arc::new(
            SubprocessRegistry::from_configs_with_lifecycle(
                vec![dormant.config],
                Some(key.verifying_key().to_bytes()),
                &reopened,
            )
            .await
            .unwrap(),
        );
        let state = crate::tests::dispatcher_app_state(
            registry,
            reopened,
            Some(key.verifying_key()),
            HashMap::new(),
        );
        lifecycle_runtime::transition(&state, &connector, &request(LifecycleAction::Enable))
            .await
            .unwrap();
        assert_eq!(
            health(&selected_native(&state).await).await["details"]["checkpoint_state"]["cursor"],
            41
        );
        lifecycle_runtime::transition(&state, &connector, &request(LifecycleAction::Uninstall))
            .await
            .unwrap();
        let record = state.lifecycle.connector_state(&connector).await.unwrap();
        assert_eq!(record.desired_state, DesiredRuntimeState::Uninstalled);
        assert_eq!(record.observed_state, ObservedRuntimeState::Missing);
        assert!(record.native_checkpoint.unwrap().checkpoint.is_some());
        for action in [
            LifecycleAction::Enable,
            LifecycleAction::Restart,
            LifecycleAction::Disable,
        ] {
            assert!(
                lifecycle_runtime::transition(&state, &connector, &request(action))
                    .await
                    .is_err()
            );
        }
    }

    #[fcp_async_core::runtime::test]
    async fn checkpoint_dry_run_does_not_quiesce_or_change_authority() {
        let (directory, state, source, _key, _routing) = fixture(None, false).await;
        let connector = ConnectorId::from_static(CONNECTOR);
        let before = std::fs::read(directory.path().join("admin.json")).unwrap();
        let generation = state.registry.version();
        let mut preview = request(LifecycleAction::Restart);
        preview.dry_run = true;
        lifecycle_runtime::transition(&state, &connector, &preview)
            .await
            .unwrap();
        assert_eq!(
            std::fs::read(directory.path().join("admin.json")).unwrap(),
            before
        );
        assert_eq!(state.registry.version(), generation);
        assert!(!source.runtime_retirement.is_exited());
        assert!(
            state
                .lifecycle
                .connector_execution_fence(&connector)
                .await
                .is_ok()
        );
        state
            .registry
            .shutdown(Instant::now() + Duration::from_secs(5))
            .await
            .unwrap();
    }

    #[fcp_async_core::runtime::test]
    async fn corrupt_checkpoint_preserves_source_and_invalid_restore_never_enables_candidate() {
        for fault in ["digest", "receipt"] {
            let (_directory, state, source, _key, _routing) = fixture(Some(fault), false).await;
            let connector = ConnectorId::from_static(CONNECTOR);
            assert!(
                lifecycle_runtime::transition(
                    &state,
                    &connector,
                    &request(LifecycleAction::Restart)
                )
                .await
                .is_err()
            );
            assert!(
                state
                    .lifecycle
                    .connector_execution_fence(&connector)
                    .await
                    .is_err()
            );
            let record = state.lifecycle.connector_state(&connector).await.unwrap();
            let custody = record.native_checkpoint.unwrap();
            assert_eq!(record.desired_state, DesiredRuntimeState::Disabled);
            if fault == "digest" {
                assert!(!source.runtime_retirement.is_exited());
                assert!(custody.checkpoint.is_none());
            } else {
                assert!(source.runtime_retirement.is_exited());
                assert!(custody.checkpoint.is_some() && custody.source_exited);
                assert!(!custody.candidate_may_exist);
                let (entry, _) = lifecycle_runtime::selected_entry(&state.registry, &connector)
                    .await
                    .unwrap();
                assert!(matches!(&entry.connector, ConnectorRuntime::Dormant(_)));
            }
            state
                .registry
                .shutdown(Instant::now() + Duration::from_secs(5))
                .await
                .unwrap();
        }
    }

    #[fcp_async_core::runtime::test(flavor = "multi_thread")]
    async fn newer_disable_revokes_blocked_restore_before_waiting_for_inventory() {
        let (directory, state, source, _key, _routing) = fixture(None, true).await;
        let connector = ConnectorId::from_static(CONNECTOR);
        let restarting = {
            let state = Arc::clone(&state);
            let connector = connector.clone();
            task::try_spawn(async move {
                lifecycle_runtime::transition(
                    &state,
                    &connector,
                    &request(LifecycleAction::Restart),
                )
                .await
            })
            .unwrap()
        };
        wait_for_restore(directory.path()).await;
        assert!(source.runtime_retirement.is_exited());
        let stopping = {
            let state = Arc::clone(&state);
            let connector = connector.clone();
            task::try_spawn(async move {
                lifecycle_runtime::transition(
                    &state,
                    &connector,
                    &request(LifecycleAction::Disable),
                )
                .await
            })
            .unwrap()
        };
        fcp_async_core::time::timeout(Duration::from_secs(5), async {
            loop {
                let record = state.lifecycle.connector_state(&connector).await.unwrap();
                if record
                    .native_checkpoint
                    .as_ref()
                    .is_some_and(|custody| custody.intent_revoked)
                {
                    break;
                }
                fcp_async_core::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("new stop revokes restore before acquiring inventory");
        std::fs::write(directory.path().join("restore-release"), b"continue").unwrap();
        assert!(restarting.await.unwrap().is_err());
        stopping.await.unwrap().unwrap();
        let record = state.lifecycle.connector_state(&connector).await.unwrap();
        assert_eq!(record.desired_state, DesiredRuntimeState::Disabled);
        assert_eq!(record.observed_state, ObservedRuntimeState::Stopped);
        assert!(!record.native_checkpoint.unwrap().candidate_may_exist);
        assert!(
            state
                .lifecycle
                .connector_execution_fence(&connector)
                .await
                .is_err()
        );
    }

    #[fcp_async_core::runtime::test]
    async fn bound_runtime_rejects_policy_edits_and_pending_custody_rejects_config_changes() {
        let (_directory, state, source, _key, _routing) = fixture(None, false).await;
        let connector = ConnectorId::from_static(CONNECTOR);
        let (selected, generation) = lifecycle_runtime::selected_entry(&state.registry, &connector)
            .await
            .unwrap();
        let mut changed = selected.config.clone();
        changed.allowed_operations = vec!["test.other".to_owned()];
        assert!(
            state
                .registry
                .preview_configs_with_lifecycle(vec![changed.clone()], &state.lifecycle)
                .await
                .is_err()
        );
        assert!(
            state
                .registry
                .apply_configs_with_lifecycle(vec![changed], &state.lifecycle)
                .await
                .is_err()
        );
        let (retained, retained_generation) =
            lifecycle_runtime::selected_entry(&state.registry, &connector)
                .await
                .unwrap();
        assert_eq!(retained_generation, generation);
        assert_eq!(retained.config, selected.config);
        assert!(
            matches!(&retained.connector, ConnectorRuntime::Native(current) if Arc::ptr_eq(current, &source))
        );

        lifecycle_runtime::transition(&state, &connector, &request(LifecycleAction::Disable))
            .await
            .unwrap();
        let mut changed = selected.config.clone();
        changed.description = Some("different bound deployment".to_owned());
        assert!(
            state
                .registry
                .preview_configs_with_lifecycle(vec![changed.clone()], &state.lifecycle)
                .await
                .is_err()
        );
        assert!(
            state
                .registry
                .apply_configs_with_lifecycle(vec![changed], &state.lifecycle)
                .await
                .is_err()
        );
        assert_eq!(
            lifecycle_runtime::selected_entry(&state.registry, &connector)
                .await
                .unwrap()
                .0
                .config,
            selected.config
        );
        lifecycle_runtime::transition(&state, &connector, &request(LifecycleAction::Enable))
            .await
            .unwrap();
        assert_eq!(
            health(&selected_native(&state).await).await["details"]["checkpoint_state"]["cursor"],
            41
        );
        state
            .registry
            .shutdown(Instant::now() + Duration::from_secs(5))
            .await
            .unwrap();
    }

    #[fcp_async_core::runtime::test(flavor = "multi_thread")]
    async fn cancelled_restore_retains_ambiguous_candidate_custody() {
        let (directory, state, _source, _key, _routing) = fixture(None, true).await;
        let connector = ConnectorId::from_static(CONNECTOR);
        let (abort, registration) = AbortHandle::new_pair();
        let restarting = {
            let state = Arc::clone(&state);
            let connector = connector.clone();
            task::try_spawn(Abortable::new(
                async move {
                    lifecycle_runtime::transition(
                        &state,
                        &connector,
                        &request(LifecycleAction::Restart),
                    )
                    .await
                },
                registration,
            ))
            .unwrap()
        };
        wait_for_restore(directory.path()).await;
        abort.abort();
        assert!(restarting.await.unwrap().is_err());
        std::fs::write(directory.path().join("restore-release"), b"continue").unwrap();
        let record = state.lifecycle.connector_state(&connector).await.unwrap();
        assert!(record.native_checkpoint.unwrap().candidate_may_exist);
        assert!(
            state
                .lifecycle
                .connector_execution_fence(&connector)
                .await
                .is_err()
        );
        assert!(
            lifecycle_runtime::transition(&state, &connector, &request(LifecycleAction::Enable))
                .await
                .is_err()
        );
    }
}
