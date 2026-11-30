//! Retained, operation-isolated WASI sessions carrying actual FCP messages.
//!
//! Preparation obtains the guest's real instance identity. Invocations and
//! simulations reuse that exact guest; a signed token never creates or renames
//! a guest instance.

use std::sync::atomic::{AtomicBool, Ordering};

use fcp_sandbox::{MAX_WASI_RPC_BYTES, WasiConnectorSession};
use futures_util::lock::Mutex as SessionMutex;
use serde::de::DeserializeOwned;

use super::*;

const MAX_RESIDENT_SESSIONS: usize = 8;
const CONTROL_BYTES: usize = 64 * 1024;
// Admission owns the actual component bytes. A growing or special source file
// must not turn an inventory operation into unbounded memory use or a FIFO wait.
const MAX_COMPONENT_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Clone)]
pub(super) struct AdmittedWasiComponent {
    bytes: Arc<Vec<u8>>,
    digest: [u8; 32],
}

impl fmt::Debug for AdmittedWasiComponent {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AdmittedWasiComponent")
            .field("bytes", &self.bytes.len())
            .field("digest", &hex::encode(self.digest))
            .finish()
    }
}

impl AdmittedWasiComponent {
    /// Capture once, before publishing a runtime. Guest creation never reopens
    /// the configured path, even if no operation has prepared a session yet.
    /// Compile and resolve the dispatch contract without executing the guest,
    /// so an incompatible update cannot replace a working deployment.
    pub(super) fn capture(config: &ConnectorConfig) -> HostResult<Self> {
        let file = open_component_source(config)?;
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(
            &mut std::io::Read::take(file, MAX_COMPONENT_BYTES + 1),
            &mut bytes,
        )
        .map_err(|_| component_source_error(config))?;
        if bytes.is_empty() || bytes.len() as u64 > MAX_COMPONENT_BYTES {
            return Err(component_source_error(config));
        }
        let component = Self {
            digest: *blake3::hash(&bytes).as_bytes(),
            bytes: Arc::new(bytes),
        };
        component.require_pin(config)?;
        let runner = WasiConnectorRunner::new(WasiConfig::default()).map_err(|error| {
            HostError::RegistryError(format!(
                "WASI connector '{}' admission could not initialize executable validation: {error}",
                config.id
            ))
        })?;
        runner
            .load_fcp_component(component.bytes.as_ref())
            .map_err(|error| {
                HostError::RegistryError(format!(
                    "WASI connector '{}' failed executable admission before inventory publication: {error}",
                    config.id
                ))
            })?;
        Ok(component)
    }

    /// Check the bytes that guest compilation will consume, including retained
    /// lifecycle snapshots. Never authorize a second read of the source path.
    pub(super) fn require_pin(&self, config: &ConnectorConfig) -> HostResult<()> {
        if let Some(pin) = config.binary_sha256.as_deref() {
            ExecutableDigest::parse(pin)
                .and_then(|digest| digest.verify_bytes(self.bytes.as_ref()))
                .map_err(|error| {
                    HostError::RegistryError(format!(
                        "WASI connector '{}' pinned component admission failed: {error}",
                        config.id
                    ))
                })?;
        }
        Ok(())
    }

    /// Used only by explicit inventory planning, never by guest execution.
    /// Stream the comparison so preview does not allocate a second component.
    pub(super) fn source_matches(&self, config: &ConnectorConfig) -> HostResult<bool> {
        let file = open_component_source(config)?;
        let expected_len = self.bytes.len() as u64;
        if file
            .metadata()
            .map_err(|_| component_source_error(config))?
            .len()
            != expected_len
        {
            return Ok(false);
        }
        let mut source = std::io::Read::take(file, expected_len + 1);
        let mut buffer = [0_u8; 8192];
        let mut hasher = blake3::Hasher::new();
        let mut total = 0_u64;
        loop {
            let read = match std::io::Read::read(&mut source, &mut buffer) {
                Ok(read) => read,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return Err(component_source_error(config)),
            };
            if read == 0 {
                break;
            }
            total += read as u64;
            if total > expected_len {
                return Ok(false);
            }
            hasher.update(&buffer[..read]);
        }
        Ok(total == expected_len && hasher.finalize().as_bytes() == &self.digest)
    }
}

fn component_source_error(config: &ConnectorConfig) -> HostError {
    HostError::RegistryError(format!(
        "WASI connector '{}' requires a readable, nonempty regular component file no larger than {MAX_COMPONENT_BYTES} bytes",
        config.id
    ))
}

fn open_component_source(config: &ConnectorConfig) -> HostResult<std::fs::File> {
    let metadata = std::fs::metadata(&config.binary).map_err(|_| component_source_error(config))?;
    if !metadata.is_file() || metadata.len() == 0 || metadata.len() > MAX_COMPONENT_BYTES {
        return Err(component_source_error(config));
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // A path replacement between metadata and open must not block on a
        // FIFO. The opened descriptor's type and size are checked again below.
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options
        .open(&config.binary)
        .map_err(|_| component_source_error(config))?;
    let metadata = file
        .metadata()
        .map_err(|_| component_source_error(config))?;
    if !metadata.is_file() || metadata.len() == 0 || metadata.len() > MAX_COMPONENT_BYTES {
        return Err(component_source_error(config));
    }
    Ok(file)
}

#[derive(Default)]
pub(super) struct WasiSessions {
    slots: StdMutex<BTreeMap<(String, String), Arc<SessionSlot>>>,
    /// A lifecycle stop permanently closes this runtime, including retained
    /// references and callers already waiting for a guest. Only a replacement
    /// runtime can admit preparation again.
    closed: AtomicBool,
}

#[derive(Default)]
struct SessionSlot {
    guest: SessionMutex<Option<PreparedGuest>>,
    ready: Arc<AtomicBool>,
}

struct PreparedGuest {
    session: WasiConnectorSession,
    instance_id: InstanceId,
    ready: Arc<AtomicBool>,
}

pub(super) enum SessionRetirement {
    Absent,
    Retired(InstanceId),
    InstanceChanged,
}

impl Drop for PreparedGuest {
    fn drop(&mut self) {
        self.ready.store(false, Ordering::Release);
    }
}

fn unavailable(message: &str) -> HostError {
    HostError::PreflightFailed(message.to_owned())
}

fn protocol_failure() -> HostError {
    HostError::RegistryError(
        "WASI guest returned an invalid FCP response; prepare a new session".into(),
    )
}

fn encode<T: serde::Serialize>(value: &T) -> HostResult<Vec<u8>> {
    let bytes = fcp_cbor::to_canonical_cbor(value)
        .map_err(|_| unavailable("WASI request cannot be encoded as bounded canonical CBOR"))?;
    if bytes.len() > MAX_WASI_RPC_BYTES {
        return Err(unavailable(
            "WASI request exceeds the component transport limit",
        ));
    }
    Ok(bytes)
}

fn decode<T: DeserializeOwned>(bytes: &[u8]) -> HostResult<T> {
    let mut input = bytes;
    let value: ciborium::Value = ciborium::de::from_reader_with_recursion_limit(
        &mut input,
        fcp_cbor::MAX_DESERIALIZATION_RECURSION_LIMIT,
    )
    .map_err(|_| protocol_failure())?;
    if !input.is_empty()
        || fcp_cbor::to_canonical_cbor(&value).map_err(|_| protocol_failure())? != bytes
    {
        return Err(protocol_failure());
    }
    value.deserialized().map_err(|_| protocol_failure())
}

async fn call<T: serde::Serialize, R: DeserializeOwned>(
    session: &mut WasiConnectorSession,
    method: &str,
    request: &T,
    limit: usize,
) -> HostResult<R> {
    let request = encode(request)?;
    let response = session
        .call(method, &request, limit.min(MAX_WASI_RPC_BYTES))
        .await
        .map_err(|_| {
            HostError::RegistryError(
                "WASI component call failed; prepare a new session before further work".into(),
            )
        })?;
    decode(&response)
}

impl WasiSessions {
    fn require_open(&self) -> HostResult<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(unavailable(
                "WASI connector runtime is retiring or retired; enable a replacement before preparing or invoking a session",
            ));
        }
        Ok(())
    }

    fn close_admission(&self) -> HostResult<Vec<Arc<SessionSlot>>> {
        let slots = self
            .slots
            .lock()
            .map_err(|_| HostError::Internal("WASI session registry is unavailable".into()))?;
        // Selection and closure share this lock. Every slot that could own a
        // guest is retained in this snapshot; no new slot can appear afterward.
        self.closed.store(true, Ordering::Release);
        Ok(slots.values().map(Arc::clone).collect())
    }

    fn retain_guest(
        &self,
        held: &mut Option<PreparedGuest>,
        guest: PreparedGuest,
    ) -> HostResult<()> {
        let _slots = self
            .slots
            .lock()
            .map_err(|_| HostError::Internal("WASI session registry is unavailable".into()))?;
        self.require_open()?;
        guest.ready.store(true, Ordering::Release);
        *held = Some(guest);
        Ok(())
    }

    fn existing_slot(
        &self,
        zone: &ZoneId,
        operation: &OperationId,
    ) -> HostResult<Option<Arc<SessionSlot>>> {
        let slots = self
            .slots
            .lock()
            .map_err(|_| HostError::Internal("WASI session registry is unavailable".into()))?;
        Ok(slots
            .get(&(zone.to_string(), operation.to_string()))
            .map(Arc::clone))
    }

    fn slot(
        &self,
        zone: &ZoneId,
        operation: &OperationId,
        create: bool,
    ) -> HostResult<Arc<SessionSlot>> {
        let mut slots = self
            .slots
            .lock()
            .map_err(|_| HostError::Internal("WASI session registry is unavailable".into()))?;
        self.require_open()?;
        let key = (zone.to_string(), operation.to_string());
        if let Some(slot) = slots.get(&key) {
            return Ok(Arc::clone(slot));
        }
        if !create {
            return Err(unavailable(
                "WASI operation session is not prepared; prepare it before issuing an instance-bound token",
            ));
        }
        // Reclaim only empty retired slots with no owner or waiting caller.
        slots.retain(|_, slot| slot.ready.load(Ordering::Acquire) || Arc::strong_count(slot) != 1);
        if slots.len() >= MAX_RESIDENT_SESSIONS {
            return Err(unavailable(
                "WASI connector has reached its eight resident operation-session limit",
            ));
        }
        let slot = Arc::new(SessionSlot::default());
        slots.insert(key, Arc::clone(&slot));
        Ok(slot)
    }

    pub(super) fn has_ready_session(&self) -> bool {
        self.slots.lock().is_ok_and(|slots| {
            !self.closed.load(Ordering::Acquire)
                && slots
                    .values()
                    .any(|slot| slot.ready.load(Ordering::Acquire))
        })
    }
}

impl WasiConnector {
    /// Seal the exact runtime before waiting for its selected guest calls.
    /// Dropping a retained Store after its owner releases the slot proves that
    /// guest cannot continue. A timeout or cancelled waiter keeps admission
    /// closed and retains every undrained slot for a later explicit retry.
    pub(super) async fn retire_runtime(&self, deadline: Instant) -> HostResult<()> {
        let expired = || {
            HostError::Unavailable(
                "WASI runtime retirement deadline expired before all guest sessions drained".into(),
            )
        };
        if Instant::now() >= deadline {
            return Err(expired());
        }
        let slots = self.sessions.close_admission()?;
        for slot in slots {
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .ok_or_else(expired)?;
            let mut held = fcp_async_core::time::timeout(remaining, slot.guest.lock())
                .await
                .map_err(|_| expired())?;
            if Instant::now() >= deadline {
                return Err(expired());
            }
            drop(held.take());
        }
        if Instant::now() >= deadline {
            return Err(expired());
        }
        Ok(())
    }

    pub(super) async fn retire_session(
        &self,
        zone: &ZoneId,
        operation: &OperationId,
        expected_instance: &InstanceId,
        fence: &InventoryDispatchFence,
        deadline: Instant,
    ) -> HostResult<SessionRetirement> {
        self.operation_authority(zone, operation)?;
        let require_current = || {
            if Instant::now() >= deadline {
                return Err(HostError::Unavailable(
                    "WASI session retirement deadline expired before selection".into(),
                ));
            }
            fence.require_current()
        };
        let Some(slot) = self.sessions.existing_slot(zone, operation)? else {
            require_current()?;
            return Ok(SessionRetirement::Absent);
        };
        let mut held = slot.guest.lock().await;
        // Inventory and time may have changed while another call owned this
        // guest. Check before taking it, not after retirement has happened.
        require_current()?;
        let Some(guest) = held.as_ref() else {
            return Ok(SessionRetirement::Absent);
        };
        if &guest.instance_id != expected_instance {
            return Ok(SessionRetirement::InstanceChanged);
        }
        let instance_id = guest.instance_id.clone();
        // No awaited operation follows selection. Existing waiters keep this
        // exact slot; only normal unowned-empty reclamation may remove it.
        drop(held.take());
        Ok(SessionRetirement::Retired(instance_id))
    }

    /// Observe the admitted component's own catalog before replacing a live
    /// deployment. Discovery uses host-authored metadata and cannot provide
    /// this evidence. The probe has no operation session, mounted paths,
    /// environment, inherited stdio, network, or capability token.
    pub(super) async fn rollback_introspection(&self) -> HostResult<Introspection> {
        let sandbox = self.manifest.sandbox.as_ref().ok_or_else(|| {
            unavailable("verified WASI rollback requires admitted sandbox limits")
        })?;
        let probe = WasiConfig {
            memory_limit_bytes: u64::from(sandbox.memory_mb.min(64)) * 1024 * 1024,
            max_fuel: 10_000_000,
            wall_clock_timeout: Duration::from_millis(sandbox.wall_clock_timeout_ms)
                .min(verified_rollback::ROLLBACK_TIMEOUT),
            ..WasiConfig::default()
        };
        let runner = WasiConnectorRunner::new(probe)
            .map_err(|_| unavailable("verified WASI rollback could not initialize its probe"))?;
        let component = runner
            .load_fcp_component(self.component.bytes.as_ref())
            .map_err(|_| unavailable("verified WASI rollback could not load the admitted image"))?;
        let mut guest = runner
            .instantiate_session(&component.component)
            .await
            .map_err(|_| unavailable("verified WASI rollback could not instantiate its probe"))?;
        let empty = json!({});
        let _: Value = call(
            &mut guest,
            "configure",
            self.config.config.as_ref().unwrap_or(&empty),
            CONTROL_BYTES,
        )
        .await?;
        call(
            &mut guest,
            "introspect",
            &empty,
            native_framing::INTROSPECTION_RESPONSE_BYTES,
        )
        .await
    }

    pub(super) fn admitted_introspection(&self) -> HostResult<Introspection> {
        if self.manifest.source.is_none() || self.manifest.operation_authorities.is_empty() {
            return Err(unavailable(
                "WASI connector requires an admitted manifest operation catalog",
            ));
        }
        let operations = self
            .manifest
            .operation_authorities
            .iter()
            .map(|(id, operation)| {
                Ok(fcp_core::OperationInfo {
                    id: OperationId::new(id)
                        .map_err(|_| unavailable("WASI manifest operation ID is invalid"))?,
                    summary: operation.description.clone(),
                    description: Some(operation.description.clone()),
                    input_schema: operation.input_schema.clone(),
                    output_schema: operation.output_schema.clone(),
                    capability: operation.capability.clone(),
                    risk_level: operation.risk_level,
                    safety_tier: operation.safety_tier,
                    idempotency: operation.idempotency,
                    ai_hints: operation.ai_hints.clone(),
                    rate_limit: operation.rate_limit.clone(),
                    requires_approval: Some(operation.approval_mode),
                })
            })
            .collect::<HostResult<Vec<_>>>()?;
        Ok(Introspection {
            operations,
            events: Vec::new(),
            resource_types: Vec::new(),
            auth_caps: None,
            event_caps: None,
        })
    }

    fn operation_authority(
        &self,
        zone: &ZoneId,
        operation: &OperationId,
    ) -> HostResult<&ManifestOperationAuthority> {
        if !self
            .config
            .allowed_zones
            .iter()
            .any(|allowed| allowed == zone.as_str())
        {
            return Err(unavailable(
                "WASI connector is not admitted to the requested zone",
            ));
        }
        if (!self.config.allowed_operations.is_empty() || self.config.enforce_empty_allow_lists)
            && !self
                .config
                .allowed_operations
                .iter()
                .any(|allowed| allowed == operation.as_str())
        {
            return Err(unavailable(
                "WASI connector is not admitted for the requested operation",
            ));
        }
        self.manifest
            .operation_authority(&self.summary.id, operation.as_str())?
            .ok_or_else(|| unavailable("WASI connector requires an admitted manifest"))
    }

    /// Only the explicit admin preparation path may instantiate a guest.
    pub(super) async fn prepare_session(
        &self,
        zone: &ZoneId,
        operation: &OperationId,
    ) -> HostResult<session::PreparedSession> {
        let authority = self.operation_authority(zone, operation)?;
        let host_public_key = self
            .capability_verifying_key
            .ok_or_else(|| unavailable("host capability verification is not configured"))?;
        self.state_policy.require_admitted_manifest(&self.config)?;
        let slot = self.sessions.slot(zone, operation, true)?;
        let mut held = slot.guest.lock().await;
        self.sessions.require_open()?;
        // Taking before awaited guest work ensures cancellation cannot restore
        // an instance whose state or canonical return area is uncertain.
        let mut guest = if let Some(guest) = held.take() {
            guest
        } else {
            let (runner, _) = self.runner_for_operation(operation, "", zone)?;
            let validated = runner
                .load_and_validate(self.component.bytes.as_ref())
                .map_err(|_| {
                    unavailable("WASI component cannot be loaded for session preparation")
                })?;
            let mut runtime = runner
                .instantiate_session(&validated.component)
                .await
                .map_err(|_| {
                    unavailable("WASI component does not provide the required FCP dispatch ABI")
                })?;
            let _: Value = call(
                &mut runtime,
                "configure",
                &self.config.config.clone().unwrap_or_else(|| json!({})),
                CONTROL_BYTES,
            )
            .await?;
            let nonce = *blake3::hash(RequestId::random().0.as_bytes()).as_bytes();
            let request = HandshakeRequest {
                protocol_version: "2.0.0".into(),
                zone: zone.clone(),
                zone_dir: None,
                host_public_key,
                nonce,
                capabilities_requested: vec![authority.capability.clone()],
                host: None,
                transport_caps: None,
                requested_instance_id: None,
            };
            let response: HandshakeResponse =
                call(&mut runtime, "handshake", &request, CONTROL_BYTES).await?;
            let catalog = self.admitted_introspection()?;
            session::validate_negotiated_grants(&request, &response, &catalog)?;
            if response.status != "accepted"
                || response.nonce != nonce
                || !response.capabilities_granted.iter().any(|grant| {
                    grant.capability == authority.capability
                        && grant
                            .operation
                            .as_ref()
                            .is_none_or(|granted| granted == operation)
                })
            {
                return Err(protocol_failure());
            }
            let health: Value = call(&mut runtime, "health", &json!({}), CONTROL_BYTES).await?;
            let prepared =
                session::prepared_from_health(self.summary.id.clone(), zone.clone(), health)
                    .map_err(|_| protocol_failure())?;
            PreparedGuest {
                session: runtime,
                instance_id: prepared.instance_id,
                ready: Arc::clone(&slot.ready),
            }
        };
        let health: Value = call(&mut guest.session, "health", &json!({}), CONTROL_BYTES).await?;
        let mut prepared =
            session::prepared_from_health(self.summary.id.clone(), zone.clone(), health)
                .map_err(|_| protocol_failure())?;
        if prepared.instance_id != guest.instance_id {
            return Err(protocol_failure());
        }
        // A stop may have sealed admission while configure/handshake/health
        // was executing. Do not publish that instance to waiting callers.
        prepared.operation_id = Some(operation.clone());
        self.sessions.retain_guest(&mut held, guest)?;
        Ok(prepared)
    }

    fn verify_instance(
        &self,
        connector: &ConnectorId,
        zone: &ZoneId,
        operation: &OperationId,
        input: &Value,
        token: &fcp_core::CapabilityToken,
        instance: &InstanceId,
    ) -> HostResult<()> {
        if connector != &self.summary.id {
            return Err(unavailable("WASI invocation targets another connector"));
        }
        let operation_authority = self.operation_authority(zone, operation)?;
        let key = self
            .capability_verifying_key
            .ok_or_else(|| unavailable("host capability verification is not configured"))?;
        // The ordinary gateway checks are intentionally unbound. This is the
        // actual selected guest boundary: enforce the original signed binding.
        let resources = live_constraint_resource_uri(input)
            .into_iter()
            .collect::<Vec<_>>();
        CapabilityVerifier::new(key, zone.clone(), instance.clone())
            .verify_bound(
                token.clone(),
                &operation_authority.capability,
                operation,
                &resources,
            )
            .map_err(|_| unavailable("capability does not authorize the prepared WASI instance"))?;
        Ok(())
    }

    pub(super) async fn invoke_prepared(
        &self,
        request: InvokeRequest,
        inventory_fence: Option<&InventoryDispatchFence>,
        deployment_guard: Option<&deployment_evidence::DeploymentDispatchGuard>,
        authority_guard: Option<&live_authority::LiveAuthorityDispatchGuard>,
    ) -> HostResult<InvokeResponse> {
        let result = self
            .invoke_prepared_inner(request, inventory_fence, deployment_guard, authority_guard)
            .await;
        if result.is_err()
            && let Some(guard) = authority_guard
        {
            // The shared effect marker still wins if guest execution began.
            guard.record_dispatch_refusal();
        }
        result
    }

    /// Simulation uses the exact prepared operation instance, with the same
    /// signed binding and queued-authority checks as an invocation. It never
    /// instantiates a guest or falls back to the invoke method.
    pub(super) async fn simulate_prepared(
        &self,
        request: SimulateRequest,
        guards: Option<&SimulationDispatchGuards<'_>>,
    ) -> HostResult<SimulateResponse> {
        if request.r#type != "simulate" {
            return Err(unavailable("WASI simulation requires a simulate request"));
        }
        let slot = self
            .sessions
            .slot(&request.zone_id, &request.operation, false)?;
        let mut held = slot.guest.lock().await;
        self.sessions.require_open()?;
        let guest = held.as_ref().ok_or_else(|| {
            unavailable("WASI operation session was retired; prepare a new instance")
        })?;
        self.verify_instance(
            &request.connector_id,
            &request.zone_id,
            &request.operation,
            &request.input,
            &request.capability_token,
            &guest.instance_id,
        )?;
        let payload = encode(&request)?;
        if let Some(guards) = guards {
            // Admission may have changed while invoke/simulate owned this
            // session. Refusal preserves the guest because it has not run.
            let authority = self.operation_authority(&request.zone_id, &request.operation)?;
            guards.require_current(authority.safety_tier).await?;
            // Lifecycle retirement may have sealed this runtime while current
            // policy and revocation evidence were being refreshed.
            self.sessions.require_open()?;
        }
        let mut guest = held
            .take()
            .expect("prepared guest was checked under the session lock");
        // Taking before await retires the Store if this future is dropped,
        // traps, exceeds its limit, or returns an invalid canonical response.
        let bytes = guest
            .session
            .call("simulate", &payload, CONTROL_BYTES.min(MAX_WASI_RPC_BYTES))
            .await
            .map_err(|_| {
                HostError::RegistryError(
                    "WASI simulation failed and its session was retired; prepare a new session"
                        .into(),
                )
            })?;
        let response: SimulateResponse = decode(&bytes)?;
        if response.r#type != "simulate_response" || response.id != request.id {
            return Err(protocol_failure());
        }
        // A normal provider/precondition denial is a valid simulation result.
        // Preserve that outcome during drain without reviving a closed runtime.
        let _ = self.sessions.retain_guest(&mut held, guest);
        Ok(response)
    }

    async fn invoke_prepared_inner(
        &self,
        request: InvokeRequest,
        inventory_fence: Option<&InventoryDispatchFence>,
        deployment_guard: Option<&deployment_evidence::DeploymentDispatchGuard>,
        authority_guard: Option<&live_authority::LiveAuthorityDispatchGuard>,
    ) -> HostResult<InvokeResponse> {
        let slot = self
            .sessions
            .slot(&request.zone_id, &request.operation, false)?;
        let mut held = slot.guest.lock().await;
        self.sessions.require_open()?;
        let guest = held.as_ref().ok_or_else(|| {
            unavailable("WASI operation session was retired; prepare a new instance")
        })?;
        self.verify_instance(
            &request.connector_id,
            &request.zone_id,
            &request.operation,
            &request.input,
            &request.capability_token,
            &guest.instance_id,
        )?;
        let payload = encode(&request)?;
        let response_limit = native_rpc_response_limits(&self.config, &self.manifest)
            .for_request("invoke", Some(request.operation.as_str()))
            .min(MAX_WASI_RPC_BYTES);
        // The session mutex wait may outlive admission. Refresh after waiting,
        // immediately before executing this guest's actual operation.
        let deployment = deployment_guard
            .map(deployment_evidence::DeploymentDispatchGuard::refresh)
            .transpose()?;
        let authority = authority_guard
            .map(live_authority::LiveAuthorityDispatchGuard::refresh)
            .transpose()?;
        if let Some(fence) = inventory_fence {
            fence.require_current()?;
        }
        if let Some(permit) = deployment {
            permit.require_current()?;
        }
        if let Some(permit) = authority {
            permit.require_current()?;
        }
        let mut guest = held
            .take()
            .expect("prepared guest was checked under the session lock");
        if let Some(guard) = authority_guard {
            guard.mark_effect_started();
        }
        let bytes = guest.session.call("invoke", &payload, response_limit).await
            .map_err(|_| HostError::RegistryError("WASI invocation failed; its outcome may be unknown and its session was retired".into()))?;
        let response: InvokeResponse = decode(&bytes)?;
        if response.r#type != "response"
            || response.id != request.id
            || match response.status {
                fcp_kernel::InvokeStatus::Ok => {
                    response.result.is_none() || response.error.is_some()
                }
                fcp_kernel::InvokeStatus::Error => {
                    response.error.is_none() || response.result.is_some()
                }
            }
        {
            return Err(protocol_failure());
        }
        // Already selected calls retain their real outcome during drain, but
        // the completed guest must not become reusable after closure.
        let _ = self.sessions.retain_guest(&mut held, guest);
        Ok(response)
    }
}

#[cfg(test)]
#[path = "wasi_connector/tests.rs"]
mod tests;

#[cfg(test)]
pub(super) fn write_test_fixture(
    directory: &StdPath,
    connector_id: &'static str,
) -> ConnectorConfig {
    tests::write_fixture(directory, connector_id)
}
