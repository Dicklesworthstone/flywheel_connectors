//! Authorized transfer and explicit scope-follow synchronization between host stores.
//!
//! Peer authentication does not authorize disclosure or adoption of state.
//! Each direction needs a locally configured, expiring grant and a registered
//! adapter with pinned writer keys. Imports populate a retained replica store;
//! they do not activate connector state, acquire a lease, or authorize execution.
//! Exact-root grants remain immutable. Separate follow grants authorize bounded
//! root discovery, then freeze that observation for the ordinary transfer path.

use std::collections::HashMap;
use std::io::{self, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use fcp_evidence::{ObjectIdKey, StoredObject};
use fcp_kernel::{ConnectorId, InstanceId, ObjectId, ZoneId};
use fcp_store::{
    ConnectorStateReplicaBundle, ConnectorStateReplicaLimits, ConnectorStateStoreError,
    DurableObjectStore, DurableObjectStoreConfig, FcpStoreConnectorStateStore,
};
use serde::{Deserialize, Serialize};

use crate::{HostError, HostResult};

mod observation;
pub mod runtime;

pub use observation::ConnectorStateReplicationObservation;

/// Maximum number of objects in one transfer, including the root.
pub const MAX_CONNECTOR_STATE_TRANSFER_OBJECTS: usize = 4096;
/// Maximum canonical object bytes in one transfer, independently of JSON size.
pub const MAX_CONNECTOR_STATE_TRANSFER_CANONICAL_BYTES: usize = 4 * 1024 * 1024;
/// Maximum inner JSON response size; the signed mesh wrapper has its own cap.
pub const MAX_CONNECTOR_STATE_TRANSFER_WIRE_BYTES: usize = 4 * 1024 * 1024;
/// Maximum serialized export request before deserialization.
pub const MAX_CONNECTOR_STATE_EXPORT_REQUEST_BYTES: usize = 16 * 1024;
/// Version of the explicitly scoped state-transfer response.
pub const CONNECTOR_STATE_TRANSFER_SCHEMA_VERSION: &str = "fcp.host.state-transfer.v1";
/// Version of a read-only, exact-root replica inspection receipt.
pub const CONNECTOR_STATE_INSPECTION_SCHEMA_VERSION: &str = "fcp.host.state-inspection.v1";
/// Version of a read-only retained-head observation under follow authority.
pub const CONNECTOR_STATE_FOLLOW_INSPECTION_SCHEMA_VERSION: &str =
    "fcp.host.state-follow-inspection.v1";
/// Inspection returns bounded metadata, never serialized state objects.
pub const MAX_CONNECTOR_STATE_INSPECTION_RESPONSE_BYTES: usize = 16 * 1024;
/// Version of the explicitly authorized current-root observation.
pub const CONNECTOR_STATE_DISCOVERY_SCHEMA_VERSION: &str = "fcp.host.state-discovery.v1";

const MAX_REGISTERED_STATE_STORES: usize = 256;
const MAX_STATE_TRANSFER_GRANTS: usize = 1024;
const MAX_TRANSFER_METADATA_BYTES: usize = 512;

/// Direction for which a store and peer have been explicitly authorized.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectorStateTransferDirection {
    /// Disclose a registered source root to the authenticated requesting peer.
    Export,
    /// Import a root from the configured donor into a retained replica store.
    Import,
}

/// Exact connector identity of one locally registered state adapter.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectorStateTransferScope {
    /// Canonical connector identity.
    pub connector_id: ConnectorId,
    /// State confidentiality and authorization boundary.
    pub zone_id: ZoneId,
    /// Exact connector instance, or explicitly unscoped state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_id: Option<InstanceId>,
}

/// Independent bounds on objects, canonical bytes, and serialized JSON bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectorStateTransferLimits {
    /// State objects plus their single root.
    pub max_objects: usize,
    /// Sum of canonical object headers and bodies.
    pub max_canonical_bytes: usize,
    /// Entire inner JSON export response, including metadata and framing.
    pub max_wire_bytes: usize,
}

impl ConnectorStateTransferLimits {
    fn validate(self) -> HostResult<()> {
        if self.max_objects == 0
            || self.max_objects > MAX_CONNECTOR_STATE_TRANSFER_OBJECTS
            || self.max_canonical_bytes == 0
            || self.max_canonical_bytes > MAX_CONNECTOR_STATE_TRANSFER_CANONICAL_BYTES
            || self.max_wire_bytes == 0
            || self.max_wire_bytes > MAX_CONNECTOR_STATE_TRANSFER_WIRE_BYTES
        {
            return Err(invalid(
                "state-transfer limits are zero or exceed host bounds",
            ));
        }
        Ok(())
    }

    fn permits(self, requested: Self) -> bool {
        requested.max_objects <= self.max_objects
            && requested.max_canonical_bytes <= self.max_canonical_bytes
            && requested.max_wire_bytes <= self.max_wire_bytes
    }

    const fn store_limits(self) -> ConnectorStateReplicaLimits {
        ConnectorStateReplicaLimits {
            max_objects: self.max_objects,
            max_bytes: self.max_canonical_bytes,
        }
    }
}

/// Operator-selected authority for one exact root and transfer direction.
///
/// Grant identifiers identify local configuration; they are not bearer tokens.
/// The authenticated peer, direction, identity, root, expiry and bounds all
/// have to match. A donor and recipient each configure their own direction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectorStateTransferGrant {
    /// Locally unique grant identifier, shared by the two configured peers.
    pub grant_id: String,
    /// Whether this host may disclose or import the root.
    pub direction: ConnectorStateTransferDirection,
    /// Requesting peer for export; authenticated donor for import.
    pub peer_node: String,
    /// Exact state identity admitted by this grant.
    pub scope: ConnectorStateTransferScope,
    /// Root selected by the operator from trusted state evidence.
    pub root_object_id: ObjectId,
    /// Exclusive validity boundary; checked again at publication admission.
    pub expires_at: DateTime<Utc>,
    /// Maximum resources this grant permits a request to consume.
    pub limits: ConnectorStateTransferLimits,
}

/// Explicit authority to discover and transfer advancing state in one scope.
///
/// This grant also permits transferring any retained, verified historical root
/// in the exact scope, even if that root was never discovered in this session.
/// A root observed during discovery stays frozen throughout its transfer.
/// Exact-root grants do not imply this broader authority, and omitting a root
/// from an ordinary export request never becomes a wildcard.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectorStateFollowGrant {
    /// Identifier unique across exact-root and follow grants on this host.
    pub grant_id: String,
    /// Whether this host may disclose or import roots in this scope.
    pub direction: ConnectorStateTransferDirection,
    /// Requesting peer for export; authenticated donor for import.
    pub peer_node: String,
    /// Exact connector, zone and instance admitted by this grant.
    pub scope: ConnectorStateTransferScope,
    /// Exclusive validity boundary, rechecked before disclosure/publication.
    pub expires_at: DateTime<Utc>,
    /// Independent bounds for discovery and transfer. Discovery charges every
    /// object in the donor's zone catalog, including history and other scopes.
    pub limits: ConnectorStateTransferLimits,
}

/// Bounded root discovery under independently configured follow authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectorStateDiscoveryRequest {
    /// Follow grant configured independently at donor and recipient.
    pub grant_id: String,
    /// Exact connector, zone and instance binding.
    pub scope: ConnectorStateTransferScope,
    /// Requested limits must narrow the configured follow grant.
    pub limits: ConnectorStateTransferLimits,
}

impl ConnectorStateDiscoveryRequest {
    /// Decode a bounded request without accepting unrecognized authority fields.
    ///
    /// # Errors
    /// Rejects oversized JSON, malformed metadata and invalid resource limits.
    pub fn from_json(json: &str) -> HostResult<Self> {
        if json.len() > MAX_CONNECTOR_STATE_EXPORT_REQUEST_BYTES {
            return Err(invalid(
                "connector-state discovery request exceeds its wire limit",
            ));
        }
        let request: Self = serde_json::from_str(json)
            .map_err(|_| invalid("connector-state discovery request is malformed"))?;
        request.validate()?;
        Ok(request)
    }

    /// Encode the exact body to place inside a signed discovery request.
    ///
    /// # Errors
    /// Rejects invalid metadata, invalid bounds and oversized encodings.
    pub fn to_json(&self) -> HostResult<String> {
        self.validate()?;
        bounded_json(self, MAX_CONNECTOR_STATE_EXPORT_REQUEST_BYTES)
    }

    fn validate(&self) -> HostResult<()> {
        validate_metadata(&self.grant_id)?;
        validate_scope(&self.scope)?;
        self.limits.validate()
    }

    fn at_root(&self, root_object_id: ObjectId) -> ConnectorStateExportRequest {
        ConnectorStateExportRequest {
            grant_id: self.grant_id.clone(),
            scope: self.scope.clone(),
            root_object_id,
            limits: self.limits,
        }
    }
}

/// Authenticated observation of one complete immutable root, with no state bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectorStateDiscoveryResponse {
    /// Always `CONNECTOR_STATE_DISCOVERY_SCHEMA_VERSION`.
    pub schema_version: String,
    /// Exact request to which the signed response must be bound.
    pub request: ConnectorStateDiscoveryRequest,
    /// Root selected from a bounded, fully validated source observation.
    pub root_object_id: ObjectId,
}

impl ConnectorStateDiscoveryResponse {
    // Both synchronization and read-only comparisons must bind the signed
    // transport's inner body to this exact discovery request.
    fn verified_root(wire: &str, request: &ConnectorStateDiscoveryRequest) -> HostResult<ObjectId> {
        if wire.len() > MAX_CONNECTOR_STATE_EXPORT_REQUEST_BYTES
            || wire.len() > request.limits.max_wire_bytes
        {
            return Err(invalid(
                "connector-state discovery response exceeds its wire limit",
            ));
        }
        let observed: Self = serde_json::from_str(wire)
            .map_err(|_| invalid("connector-state discovery response is malformed"))?;
        if observed.schema_version != CONNECTOR_STATE_DISCOVERY_SCHEMA_VERSION
            || observed.request != *request
        {
            return Err(invalid(
                "connector-state discovery response does not match its request",
            ));
        }
        Ok(observed.root_object_id)
    }
}

/// Protected operator request to discover and retain one root from one donor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectorStateSyncRequest {
    /// Authenticated configured donor, never an arbitrary URL.
    pub peer_node: String,
    /// Explicit follow request, distinct from an exact-root pull.
    pub request: ConnectorStateDiscoveryRequest,
}

/// Payload signed by a requesting mesh peer for one exact-root export.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectorStateExportRequest {
    /// Grant configured independently at donor and recipient.
    pub grant_id: String,
    /// Exact connector, zone and instance binding.
    pub scope: ConnectorStateTransferScope,
    /// Exact selected root; no latest-root discovery occurs on this surface.
    pub root_object_id: ObjectId,
    /// Requested limits must narrow the configured grant.
    pub limits: ConnectorStateTransferLimits,
}

impl ConnectorStateExportRequest {
    /// Decode a bounded request without accepting unrecognized authority fields.
    ///
    /// # Errors
    /// Rejects oversized JSON, malformed fields and invalid resource limits.
    pub fn from_json(json: &str) -> HostResult<Self> {
        if json.len() > MAX_CONNECTOR_STATE_EXPORT_REQUEST_BYTES {
            return Err(invalid(
                "connector-state export request exceeds its wire limit",
            ));
        }
        let request: Self = serde_json::from_str(json)
            .map_err(|_| invalid("connector-state export request is malformed"))?;
        request.validate()?;
        Ok(request)
    }

    /// Encode the exact body to place inside a signed mesh request.
    ///
    /// # Errors
    /// Rejects invalid metadata, invalid bounds or an oversized JSON encoding.
    pub fn to_json(&self) -> HostResult<String> {
        self.validate()?;
        bounded_json(self, MAX_CONNECTOR_STATE_EXPORT_REQUEST_BYTES)
    }

    fn validate(&self) -> HostResult<()> {
        validate_metadata(&self.grant_id)?;
        validate_scope(&self.scope)?;
        self.limits.validate()
    }
}

/// Protected operator request to populate a host-owned replica from one donor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectorStatePullRequest {
    /// Authenticated configured donor, never an arbitrary URL.
    pub peer_node: String,
    /// Exact-root request sent to the donor.
    pub request: ConnectorStateExportRequest,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConnectorStateExportResponse {
    schema_version: String,
    request: ConnectorStateExportRequest,
    bundle: ConnectorStateReplicaBundle,
}

/// Metadata returned after a verified replica has been retained by this host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectorStatePullResponse {
    /// State-transfer schema version.
    pub schema_version: String,
    /// Authenticated donor that supplied this exact root.
    pub peer_node: String,
    /// Local import grant used for admission.
    pub grant_id: String,
    /// Identity checked against the registered replica adapter.
    pub scope: ConnectorStateTransferScope,
    /// Requested root whose complete ancestry was validated.
    pub root_object_id: ObjectId,
    /// Number of transferred objects, including the root.
    pub object_count: usize,
    /// Sum of canonical object bytes, excluding transport overhead.
    pub canonical_bytes: usize,
    /// Actual inner JSON response bytes.
    pub wire_bytes: usize,
    /// Whether import published a newer comparable root in the replica store.
    pub replica_root_published: bool,
    /// Always true: this operation never activates the live connector's state.
    pub replica_only: bool,
}

/// Protected read-only request, distinct from a pull or a recovery plan.
///
/// The existing local import grant selects the replica and exact root. The
/// named donor is not contacted and need not currently be reachable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectorStateInspectionRequest {
    /// Exact request whose retained replica should be verified, not imported.
    pub inspect: ConnectorStatePullRequest,
}

impl ConnectorStateInspectionRequest {
    /// Encode a bounded, unambiguous read-only command.
    ///
    /// # Errors
    /// Rejects invalid metadata, invalid limits and oversized request wrappers.
    pub fn to_json(&self) -> HostResult<String> {
        validate_metadata(&self.inspect.peer_node)?;
        self.inspect.request.validate()?;
        bounded_json(self, MAX_CONNECTOR_STATE_EXPORT_REQUEST_BYTES)
    }
}

/// Local observation of an explicitly authorized immutable root.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectorStateInspectionStatus {
    /// The exact root and its complete ancestry passed the adapter's checks.
    Verified,
    /// The exact root object was absent at the time of the read.
    /// An earlier admitted import may still publish it later.
    RootNotFound,
}

/// Metadata from checking the recipient's existing replica without writing.
///
/// This is not an import receipt, current-head assertion, durability proof,
/// mesh-wide replica count, or evidence that a previous writer has settled.
/// In particular, neither status authorizes an automatic retry of an import.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectorStateInspectionResponse {
    /// Always `CONNECTOR_STATE_INSPECTION_SCHEMA_VERSION`.
    pub schema_version: String,
    /// Exact request whose local import grant authorized this inspection.
    pub request: ConnectorStatePullRequest,
    /// Verified history or a narrowly classified missing root observation.
    pub status: ConnectorStateInspectionStatus,
    /// Validated objects including the root; zero only for a missing root.
    pub object_count: usize,
    /// Canonical bytes validated locally; no state bytes are disclosed.
    pub canonical_bytes: usize,
    /// Always true: live connector state was neither activated nor selected.
    pub replica_only: bool,
}

impl ConnectorStateInspectionResponse {
    /// Bind a receipt to the exact requested grant, donor, scope, root and limits.
    ///
    /// # Errors
    /// Rejects mismatched identities, unknown schemas and inconsistent counts.
    /// This checks metadata only; the caller must authenticate its host transport.
    pub fn validate_for(&self, request: &ConnectorStatePullRequest) -> HostResult<()> {
        validate_metadata(&request.peer_node)?;
        request.request.validate()?;
        let counts_valid = match self.status {
            ConnectorStateInspectionStatus::Verified => {
                self.object_count > 0
                    && self.object_count <= request.request.limits.max_objects
                    && self.canonical_bytes > 0
                    && self.canonical_bytes <= request.request.limits.max_canonical_bytes
            }
            ConnectorStateInspectionStatus::RootNotFound => {
                self.object_count == 0 && self.canonical_bytes == 0
            }
        };
        if self.schema_version != CONNECTOR_STATE_INSPECTION_SCHEMA_VERSION
            || self.request != *request
            || !self.replica_only
            || !counts_valid
        {
            return Err(invalid(
                "connector-state inspection receipt does not match its request",
            ));
        }
        Ok(())
    }
}

/// Protected read-only discovery of the locally retained head in one scope.
///
/// An independent local import-follow grant is required. The named donor only
/// selects that grant: it is never looked up or contacted, even if unavailable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectorStateFollowInspectionRequest {
    /// Exact follow authority whose retained replica should be inspected.
    pub inspect_follow: ConnectorStateSyncRequest,
}

impl ConnectorStateFollowInspectionRequest {
    /// Encode a bounded read-only command that cannot be mistaken for a sync.
    ///
    /// # Errors
    /// Rejects invalid metadata, invalid limits and oversized request wrappers.
    pub fn to_json(&self) -> HostResult<String> {
        validate_metadata(&self.inspect_follow.peer_node)?;
        self.inspect_follow.request.validate()?;
        bounded_json(self, MAX_CONNECTOR_STATE_EXPORT_REQUEST_BYTES)
    }
}

/// Result of a bounded fresh catalog observation, never an import outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectorStateFollowInspectionStatus {
    /// One comparable retained head and its complete ancestry were verified.
    Verified,
    /// The bounded catalog contained no root for the requested scope.
    /// An already admitted import may still publish one after this observation.
    NoRetainedRoot,
}

/// Metadata from inspecting a retained replica without knowing its root hash.
///
/// The root is the head selected from the observed catalog. A later concurrent
/// publication can advance it. This is not a donor-head, durability, mesh quorum,
/// live-activation or prior-attempt-settlement claim, and neither status permits
/// an automatic retry of an uncertain import. No state payloads are returned.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectorStateFollowInspectionResponse {
    /// Always CONNECTOR_STATE_FOLLOW_INSPECTION_SCHEMA_VERSION.
    pub schema_version: String,
    /// Exact peer, import-follow grant, scope and bounds for this observation.
    pub request: ConnectorStateSyncRequest,
    /// Verified observed head, or absence in the bounded catalog.
    pub status: ConnectorStateFollowInspectionStatus,
    /// Immutable observed root, present only for a verified history.
    pub root_object_id: Option<ObjectId>,
    /// Objects in the selected root's validated closure, including the root.
    /// Other catalog entries consume discovery bounds but are not counted here.
    pub object_count: usize,
    /// Canonical bytes in that closure; zero only when no root was observed.
    pub canonical_bytes: usize,
    /// Always true: no live state was activated or selected for execution.
    pub replica_only: bool,
}

impl ConnectorStateFollowInspectionResponse {
    /// Bind an observation to its exact request and require consistent metadata.
    ///
    /// # Errors
    /// Rejects mismatched identities, unknown schemas, inconsistent root presence
    /// and invalid counts. The caller must authenticate its host transport.
    pub fn validate_for(&self, request: &ConnectorStateSyncRequest) -> HostResult<()> {
        validate_metadata(&request.peer_node)?;
        request.request.validate()?;
        let counts_valid = match self.status {
            ConnectorStateFollowInspectionStatus::Verified => {
                self.root_object_id.is_some()
                    && self.object_count > 0
                    && self.object_count <= request.request.limits.max_objects
                    && self.canonical_bytes > 0
                    && self.canonical_bytes <= request.request.limits.max_canonical_bytes
            }
            ConnectorStateFollowInspectionStatus::NoRetainedRoot => {
                self.root_object_id.is_none() && self.object_count == 0 && self.canonical_bytes == 0
            }
        };
        if self.schema_version != CONNECTOR_STATE_FOLLOW_INSPECTION_SCHEMA_VERSION
            || self.request != *request
            || !self.replica_only
            || !counts_valid
        {
            return Err(invalid(
                "connector-state follow inspection does not match its request",
            ));
        }
        Ok(())
    }
}

/// Explicitly registered source/replica adapters and immutable transfer grants.
///
/// Construct at host startup, then share one `Arc` for the host's lifetime.
/// Shared registrations retain the same adapter and backing-store ownership.
/// Explicit durable sources reopen a bounded read-only view for each uncached
/// export so committed state written after host startup can be replicated.
///
/// Shared admission permits at most eight active service operations, two per
/// peer, and aggregate reservations of 16 MiB each for canonical and wire bytes
/// plus 8192 objects. Admission is fail-fast, with no waiter queue. Reservations
/// end with the service future; this is not a bound on allocator overhead or
/// already-admitted persistent work inside the underlying object store.
#[derive(Default)]
pub struct ConnectorStateReplicationService {
    stores: HashMap<
        (ConnectorStateTransferDirection, ConnectorStateTransferScope),
        RegisteredTransferStore,
    >,
    grants: HashMap<String, RegisteredTransferGrant>,
    follow_grants: HashMap<String, RegisteredFollowGrant>,
    observations: observation::ObservationHistory,
    pub(super) runtime: runtime::TransferRuntime,
    pub(super) page_concurrency: crate::connector_state_pages::PageConcurrency,
}

enum RegisteredTransferStore {
    Shared(Arc<FcpStoreConnectorStateStore>),
    DurableSource(Arc<DurableTransferSource>),
}

impl RegisteredTransferStore {
    fn shared(&self) -> HostResult<&Arc<FcpStoreConnectorStateStore>> {
        match self {
            Self::Shared(store) => Ok(store),
            Self::DurableSource(_) => {
                Err(invalid("a read-only transfer source cannot import state"))
            }
        }
    }
}

// No Debug: the durable configuration and object ID key contain secret material.
struct DurableTransferSource {
    config: DurableObjectStoreConfig,
    max_recovery_bytes: u64,
    object_id_key: ObjectIdKey,
    scope: ConnectorStateTransferScope,
    writers: Vec<[u8; 32]>,
}

impl DurableTransferSource {
    fn open(&self) -> HostResult<Arc<FcpStoreConnectorStateStore>> {
        // This never acquires writer ownership, repairs a WAL, or checkpoints.
        // One captured snapshot/WAL boundary supplies the complete export.
        let objects = DurableObjectStore::open_read_only_bounded(
            self.config.clone(),
            self.max_recovery_bytes,
        )
        .map_err(|_| {
            HostError::Unavailable(
                "state-transfer source could not be recovered within its configured limits; check the snapshot, WAL, and source MAC configuration"
                    .to_owned(),
            )
        })?;
        let mut store = FcpStoreConnectorStateStore::new(
            Arc::new(objects),
            self.object_id_key,
            self.scope.connector_id.clone(),
            self.scope.zone_id.clone(),
        )
        .with_trusted_writer_keys(self.writers.iter().copied());
        if let Some(instance) = &self.scope.instance_id {
            store = store.with_instance_id(instance.clone());
        }
        Ok(Arc::new(store))
    }
}

struct RegisteredTransferGrant {
    grant: ConnectorStateTransferGrant,
    deadline: Instant,
    expired: AtomicBool,
}

impl RegisteredTransferGrant {
    fn new(grant: ConnectorStateTransferGrant) -> HostResult<Self> {
        let lifetime = (grant.expires_at - Utc::now())
            .to_std()
            .map_err(|_| invalid("connector-state transfer grant is already expired"))?;
        if lifetime.is_zero() {
            return Err(invalid("connector-state transfer grant is already expired"));
        }
        let deadline = Instant::now()
            .checked_add(lifetime)
            .ok_or_else(|| invalid("state-transfer grant lifetime cannot be represented"))?;
        Ok(Self {
            grant,
            deadline,
            expired: AtomicBool::new(false),
        })
    }

    fn check_at(&self, now: DateTime<Utc>, monotonic_now: Instant) -> HostResult<()> {
        if self.expired.load(Ordering::Acquire)
            || now >= self.grant.expires_at
            || monotonic_now >= self.deadline
        {
            // Once expiry was observed, a wall-clock rollback cannot revive
            // this grant. The captured monotonic deadline also limits a
            // rollback that happened before the first expiry observation.
            self.expired.store(true, Ordering::Release);
            return Err(HostError::PreflightFailed(
                "connector-state transfer grant expired".to_string(),
            ));
        }
        Ok(())
    }
}

struct RegisteredFollowGrant {
    grant: ConnectorStateFollowGrant,
    deadline: Instant,
    expired: AtomicBool,
}

impl RegisteredFollowGrant {
    fn new(grant: ConnectorStateFollowGrant) -> HostResult<Self> {
        let lifetime = (grant.expires_at - Utc::now())
            .to_std()
            .map_err(|_| invalid("connector-state follow grant is already expired"))?;
        if lifetime.is_zero() {
            return Err(invalid("connector-state follow grant is already expired"));
        }
        let deadline = Instant::now()
            .checked_add(lifetime)
            .ok_or_else(|| invalid("state-follow grant lifetime cannot be represented"))?;
        Ok(Self {
            grant,
            deadline,
            expired: AtomicBool::new(false),
        })
    }

    fn check_at(&self, now: DateTime<Utc>, monotonic_now: Instant) -> HostResult<()> {
        if self.expired.load(Ordering::Acquire)
            || now >= self.grant.expires_at
            || monotonic_now >= self.deadline
        {
            // Follow authority has the same irreversible expiry fence as exact
            // grants: neither observed expiry nor the monotonic limit can reset.
            self.expired.store(true, Ordering::Release);
            return Err(HostError::PreflightFailed(
                "connector-state follow grant expired".to_owned(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum TransferAuthorization<'a> {
    Exact(&'a RegisteredTransferGrant),
    Follow(&'a RegisteredFollowGrant),
}

impl TransferAuthorization<'_> {
    const fn deadline(self) -> Instant {
        match self {
            Self::Exact(grant) => grant.deadline,
            Self::Follow(grant) => grant.deadline,
        }
    }

    const fn expires_at(self) -> DateTime<Utc> {
        match self {
            Self::Exact(grant) => grant.grant.expires_at,
            Self::Follow(grant) => grant.grant.expires_at,
        }
    }
}

impl ConnectorStateReplicationService {
    /// Start with no accessible state and no transfer authority.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a shared source or retained-replica adapter.
    ///
    /// # Errors
    /// Rejects missing writer pins, scope mismatches, duplicates and capacity.
    pub fn register_store(
        &mut self,
        direction: ConnectorStateTransferDirection,
        scope: ConnectorStateTransferScope,
        store: Arc<FcpStoreConnectorStateStore>,
    ) -> HostResult<()> {
        validate_scope(&scope)?;
        if !store.has_trusted_writer_keys() {
            return Err(invalid(
                "state-transfer registration requires nonempty trusted writer pins",
            ));
        }
        if store.connector_id() != &scope.connector_id
            || store.zone_id() != &scope.zone_id
            || store.instance_id() != scope.instance_id.as_ref()
        {
            return Err(invalid(
                "state-transfer registration differs from its adapter identity",
            ));
        }
        let key = (direction, scope);
        if self.stores.contains_key(&key) {
            return Err(invalid(
                "state-transfer adapter is already registered for this direction",
            ));
        }
        if self.stores.len() >= MAX_REGISTERED_STATE_STORES {
            return Err(invalid("state-transfer adapter capacity exhausted"));
        }
        self.stores
            .insert(key, RegisteredTransferStore::Shared(store));
        Ok(())
    }

    /// Register an operator-selected durable donor that observes new writes.
    ///
    /// Startup validates the current bounded read-only view, then releases it.
    /// Each uncached authorized export reopens that same path with the same
    /// object key, writer pins, MAC policy and recovery limits. Immutable paged
    /// exports keep their original bytes until the existing cache expires.
    /// Sources cannot be used for import or discover/authorize a different root.
    ///
    /// # Errors
    /// Rejects duplicate or oversized registrations, relative paths, invalid
    /// recovery limits, empty/invalid writer pins, and unreadable source state.
    pub fn register_durable_source(
        &mut self,
        scope: ConnectorStateTransferScope,
        config: DurableObjectStoreConfig,
        object_id_key: ObjectIdKey,
        writers: Vec<[u8; 32]>,
        max_recovery_bytes: u64,
    ) -> HostResult<()> {
        validate_scope(&scope)?;
        if !config.root_dir.is_absolute()
            || config.max_bytes == 0
            || !(1..=1024 * 1024 * 1024).contains(&max_recovery_bytes)
            || writers.is_empty()
            || writers.len() > 64
            || writers
                .iter()
                .any(|key| fcp_crypto::Ed25519VerifyingKey::from_bytes(key).is_err())
        {
            return Err(invalid(
                "invalid durable state-transfer source configuration",
            ));
        }
        let key = (ConnectorStateTransferDirection::Export, scope.clone());
        if self.stores.contains_key(&key) || self.stores.len() >= MAX_REGISTERED_STATE_STORES {
            return Err(invalid(
                "state-transfer source is already registered or capacity is exhausted",
            ));
        }
        let source = Arc::new(DurableTransferSource {
            config,
            max_recovery_bytes,
            object_id_key,
            scope,
            writers,
        });
        // Keep startup's existing validation behavior, without pinning an old
        // in-memory view for the lifetime of a long-running donor host.
        drop(source.open()?);
        self.stores
            .insert(key, RegisteredTransferStore::DurableSource(source));
        Ok(())
    }

    /// Admit one operator-configured grant against an already registered store.
    ///
    /// # Errors
    /// Rejects malformed, expired, duplicate, oversized or unregistered grants.
    pub fn add_grant(&mut self, grant: ConnectorStateTransferGrant) -> HostResult<()> {
        validate_metadata(&grant.grant_id)?;
        validate_metadata(&grant.peer_node)?;
        validate_scope(&grant.scope)?;
        grant.limits.validate()?;
        if !self
            .stores
            .contains_key(&(grant.direction, grant.scope.clone()))
        {
            return Err(invalid("state-transfer grant has no registered adapter"));
        }
        if self.grants.contains_key(&grant.grant_id)
            || self.follow_grants.contains_key(&grant.grant_id)
        {
            return Err(invalid(
                "state-transfer grant identifier is already configured",
            ));
        }
        if self.grants.len().saturating_add(self.follow_grants.len()) >= MAX_STATE_TRANSFER_GRANTS {
            return Err(invalid("state-transfer grant capacity exhausted"));
        }
        self.grants
            .insert(grant.grant_id.clone(), RegisteredTransferGrant::new(grant)?);
        Ok(())
    }

    /// Admit explicit scope-follow authority against an already registered store.
    ///
    /// Exact and follow identifiers share one namespace; an existing grant can
    /// never silently acquire a broader interpretation through another entry.
    ///
    /// # Errors
    /// Rejects malformed, expired, duplicate, oversized or unregistered grants.
    pub fn add_follow_grant(&mut self, grant: ConnectorStateFollowGrant) -> HostResult<()> {
        validate_metadata(&grant.grant_id)?;
        validate_metadata(&grant.peer_node)?;
        validate_scope(&grant.scope)?;
        grant.limits.validate()?;
        if !self
            .stores
            .contains_key(&(grant.direction, grant.scope.clone()))
        {
            return Err(invalid("state-follow grant has no registered adapter"));
        }
        if self.grants.contains_key(&grant.grant_id)
            || self.follow_grants.contains_key(&grant.grant_id)
        {
            return Err(invalid(
                "state-transfer grant identifier is already configured",
            ));
        }
        if self.grants.len().saturating_add(self.follow_grants.len()) >= MAX_STATE_TRANSFER_GRANTS {
            return Err(invalid("state-transfer grant capacity exhausted"));
        }
        self.follow_grants
            .insert(grant.grant_id.clone(), RegisteredFollowGrant::new(grant)?);
        Ok(())
    }

    /// Check recipient-side import authority before starting any network work.
    ///
    /// # Errors
    /// Rejects requests that do not exactly match a current local import grant.
    pub fn validate_pull(&self, request: &ConnectorStatePullRequest) -> HostResult<()> {
        self.authorize(
            ConnectorStateTransferDirection::Import,
            &request.peer_node,
            &request.request,
        )?;
        Ok(())
    }

    /// Check explicit recipient follow authority before resolving any donor.
    ///
    /// # Errors
    /// Rejects exact-only grants and any peer, direction, scope, expiry or limit
    /// mismatch. Successful admission does not authorize live state activation.
    pub fn validate_sync(&self, request: &ConnectorStateSyncRequest) -> HostResult<()> {
        self.authorize_follow(
            ConnectorStateTransferDirection::Import,
            &request.peer_node,
            &request.request,
        )?;
        Ok(())
    }

    /// Observe a current root under explicit export-follow authority.
    ///
    /// The caller must authenticate the signed discovery method before calling
    /// this service and continuously recheck the same peer and confidential
    /// transport. Discovery uses a fresh bounded source view, validates the
    /// complete selected history, and never publishes a root or a cache entry.
    /// One admission permit and a 60-second budget cover all source work.
    ///
    /// # Errors
    /// Rejects exact-only grants, unauthorized peers/scopes, invalid or missing
    /// histories, unsupported bounded catalogs, expiry and resource exhaustion.
    pub async fn discover_for_peer<A>(
        &self,
        authenticated_peer: &str,
        request_json: &str,
        authorize_transport: A,
    ) -> HostResult<String>
    where
        A: Fn() -> HostResult<()> + Send + Sync,
    {
        use crate::connector_state_recovery::{read_while_authorized, within_recovery_budget};

        let started = Instant::now();
        let budget = Duration::from_secs(60);
        let operation = async {
            let request = ConnectorStateDiscoveryRequest::from_json(request_json)?;
            let (grant, store) = self.authorize_follow(
                ConnectorStateTransferDirection::Export,
                authenticated_peer,
                &request,
            )?;
            let authority = || {
                if started.elapsed() >= budget {
                    return Err(state_sync_deadline_error());
                }
                check_grant_expiry(grant)?;
                authorize_transport()
            };
            authority()?;
            let permit = self.runtime.admit(authenticated_peer, request.limits)?;
            let source_snapshot = match store {
                RegisteredTransferStore::Shared(store) => (Arc::clone(store), None),
                RegisteredTransferStore::DurableSource(source) => {
                    let source = Arc::clone(source);
                    let deadline = grant.deadline();
                    let expires_at = grant.expires_at();
                    let refresh = self.runtime.refresh_source(move || {
                        if started.elapsed() >= budget {
                            return Err(state_sync_deadline_error());
                        }
                        if Instant::now() >= deadline || Utc::now() >= expires_at {
                            return Err(HostError::PreflightFailed(
                                "connector-state follow grant expired".to_owned(),
                            ));
                        }
                        source.open()
                    });
                    let (store, reader) = read_while_authorized(refresh, &authority).await?;
                    (store, Some(reader))
                }
            };
            // The view drops before its reader slot, including when cancelled.
            let store = &source_snapshot.0;
            let root = read_while_authorized(
                async {
                    store
                        .read_current_root_checked(request.limits.store_limits(), || {
                            authority().map_err(|_| ConnectorStateStoreError::InvalidReplica {
                                reason: "state-discovery authority expired or changed".to_owned(),
                            })
                        })
                        .await
                        .map_err(state_transfer_error)
                },
                &authority,
            )
            .await?;
            authority()?;
            let root_object_id = root.ok_or_else(|| {
                HostError::Unavailable("no complete connector-state root is available".to_owned())
            })?;
            let response = ConnectorStateDiscoveryResponse {
                schema_version: CONNECTOR_STATE_DISCOVERY_SCHEMA_VERSION.to_owned(),
                request: request.clone(),
                root_object_id,
            };
            let wire = bounded_json(
                &response,
                request
                    .limits
                    .max_wire_bytes
                    .min(MAX_CONNECTOR_STATE_EXPORT_REQUEST_BYTES),
            )?;
            authority()?;
            permit.check(&self.runtime, authenticated_peer, request.limits)?;
            Ok(wire)
        };
        within_recovery_budget(started, budget, operation)
            .await
            .map_err(|_| state_sync_deadline_error())?
    }

    /// Discover one root, download its immutable history, and retain one replica.
    ///
    /// Both callbacks must return only successful, signature-verified, nonce-bound
    /// replies from the same pinned donor incarnation. The transport callback is
    /// checked across discovery, every page and final publication. One admission
    /// reservation and one 60-second deadline cover the entire operation. The
    /// discovered root never changes mid-transfer, even when the donor advances.
    /// No import, page or discovery is automatically retried and no runtime is
    /// activated. A timeout after write admission can leave an uncertain result.
    ///
    /// # Errors
    /// Rejects missing follow authority, malformed or mismatched observations,
    /// invalid histories, donor changes, deadline expiry and persistence failures.
    pub async fn sync_from_peer<D, DFut, P, PFut, A>(
        &self,
        request: &ConnectorStateSyncRequest,
        discover: D,
        fetch_page: P,
        authorize_transport: A,
    ) -> HostResult<ConnectorStatePullResponse>
    where
        D: FnOnce(String) -> DFut,
        DFut: std::future::Future<Output = HostResult<String>>,
        P: FnMut(String) -> PFut,
        PFut: std::future::Future<Output = HostResult<String>>,
        A: Fn() -> HostResult<()> + Send + Sync,
    {
        self.sync_with_budget(
            request,
            discover,
            fetch_page,
            authorize_transport,
            Instant::now(),
            Duration::from_secs(60),
        )
        .await
    }

    async fn sync_with_budget<D, DFut, P, PFut, A>(
        &self,
        request: &ConnectorStateSyncRequest,
        discover: D,
        fetch_page: P,
        authorize_transport: A,
        started: Instant,
        budget: Duration,
    ) -> HostResult<ConnectorStatePullResponse>
    where
        D: FnOnce(String) -> DFut,
        DFut: std::future::Future<Output = HostResult<String>>,
        P: FnMut(String) -> PFut,
        PFut: std::future::Future<Output = HostResult<String>>,
        A: Fn() -> HostResult<()> + Send + Sync,
    {
        use crate::connector_state_recovery::{read_while_authorized, within_recovery_budget};

        let operation = async {
            let authority = || {
                if started.elapsed() >= budget {
                    return Err(state_sync_deadline_error());
                }
                self.validate_sync(request)?;
                authorize_transport()
            };
            authority()?;
            let permit = self
                .runtime
                .admit(&request.peer_node, request.request.limits)?;
            let wire =
                read_while_authorized(discover(request.request.to_json()?), &authority).await?;
            authority()?;
            let root = ConnectorStateDiscoveryResponse::verified_root(&wire, &request.request)?;
            let frozen = ConnectorStatePullRequest {
                peer_node: request.peer_node.clone(),
                request: request.request.at_root(root),
            };
            self.validate_pull(&frozen)?;
            let download = self.download_paged_admitted(&frozen, fetch_page, &authority, &permit);
            let wire = read_while_authorized(download, &authority).await?;
            // Do not wrap admitted persistence in periodic cancellation or
            // restart it on failure. Existing publication fences remain final.
            self.import_admitted(&frozen, &wire, &authority, &permit)
                .await
        };
        within_recovery_budget(started, budget, operation)
            .await
            .map_err(|_| state_sync_deadline_error())?
    }

    /// Verify one exact root already in the registered retained-replica store.
    ///
    /// Call only through a protected local operator surface. Current local
    /// import authority is required before any store read and rechecked after
    /// awaited validation. No donor lookup, network request, import, root scan,
    /// cache publication, or state activation occurs. The caller must impose
    /// a total deadline, just as for the other state-transfer service methods.
    ///
    /// Reuses full keyed-ID, writer-pin and ancestry validation with the
    /// request's object/canonical-byte limits and the shared admission quota.
    /// The store releases each validated object instead of retaining a complete
    /// export, and returns canonical byte counts from that same validation pass.
    /// Grant expiry is checked between objects even when store reads stay ready.
    /// `max_wire_bytes` remains reserved conservatively, but no export payload
    /// is serialized; the metadata response has its own fixed 16 KiB bound.
    /// Missing ancestors, malformed objects and storage failures are errors,
    /// never a successful missing-root report. An absent root is only a local
    /// read observation: an earlier cancelled import may still finish later.
    ///
    /// # Errors
    /// Rejects missing/expired authority, resource exhaustion, incomplete or
    /// invalid history, and storage failures without disclosing state or paths.
    pub async fn inspect_replica(
        &self,
        request: &ConnectorStatePullRequest,
    ) -> HostResult<ConnectorStateInspectionResponse> {
        let (grant, store) = self.authorize(
            ConnectorStateTransferDirection::Import,
            &request.peer_node,
            &request.request,
        )?;
        let store = store.shared()?;
        let permit = self
            .runtime
            .admit(&request.peer_node, request.request.limits)?;
        let result = store
            .inspect_replica_checked(
                request.request.root_object_id,
                request.request.limits.store_limits(),
                || {
                    check_grant_expiry(grant).map_err(|_| {
                        ConnectorStateStoreError::InvalidReplica {
                            reason: "state-inspection authority expired during verification"
                                .to_string(),
                        }
                    })
                },
            )
            .await;
        check_grant_expiry(grant)?;
        let (status, object_count, canonical_bytes) = match result {
            Ok(inspection) => (
                ConnectorStateInspectionStatus::Verified,
                inspection.object_count,
                inspection.canonical_bytes,
            ),
            Err(ConnectorStateStoreError::ObjectStore(fcp_store::ObjectStoreError::NotFound(
                id,
            ))) if id == request.request.root_object_id => {
                (ConnectorStateInspectionStatus::RootNotFound, 0, 0)
            }
            Err(error) => return Err(state_transfer_error(error)),
        };
        let response = ConnectorStateInspectionResponse {
            schema_version: CONNECTOR_STATE_INSPECTION_SCHEMA_VERSION.to_owned(),
            request: request.clone(),
            status,
            object_count,
            canonical_bytes,
            replica_only: true,
        };
        response.validate_for(request)?;
        // Metadata can contain escaped operator identifiers. Bound the actual
        // encoding, not just character counts, without serializing state bytes.
        bounded_json(&response, MAX_CONNECTOR_STATE_INSPECTION_RESPONSE_BYTES)?;
        check_grant_expiry(grant)?;
        permit.check(&self.runtime, &request.peer_node, request.request.limits)?;
        Ok(response)
    }

    /// Inspect the locally retained head under explicit import-follow authority.
    ///
    /// This protected operator read never resolves or contacts the donor, imports
    /// state, updates the canonical-root cache, or activates a connector. A fresh
    /// bounded catalog validates comparable histories and selects an immutable
    /// root; a second bounded walk verifies that exact closure and counts it.
    /// The catalog and closure each obey the requested object and canonical-byte
    /// limits, independently, under one shared admission permit and a 60-second
    /// total deadline. Catalog work includes older roots and unrelated objects.
    /// Bodies from the catalog are released before the closure walk begins.
    ///
    /// Authority is checked between objects, around every await and while reads
    /// remain pending. The response counts only the selected root's closure.
    /// Its metadata uses the fixed inspection-response limit; max_wire_bytes
    /// remains a conservative admission reservation, not a payload export.
    /// No-root status describes this catalog observation, not the settlement of
    /// an earlier uncertain import. A later publication may advance either result.
    ///
    /// # Errors
    /// Rejects absent, exact-only, expired or mismatched grants, unsupported or
    /// oversized catalogs, invalid or competing history, missing selected roots,
    /// storage errors, admission exhaustion and total-deadline expiry.
    pub async fn inspect_follow_replica(
        &self,
        request: &ConnectorStateSyncRequest,
    ) -> HostResult<ConnectorStateFollowInspectionResponse> {
        self.inspect_follow_replica_with_budget(request, Instant::now(), Duration::from_secs(60))
            .await
    }

    async fn inspect_follow_replica_with_budget(
        &self,
        request: &ConnectorStateSyncRequest,
        started: Instant,
        budget: Duration,
    ) -> HostResult<ConnectorStateFollowInspectionResponse> {
        use crate::connector_state_recovery::{read_while_authorized, within_recovery_budget};

        let operation = async {
            let (grant, store) = self.authorize_follow(
                ConnectorStateTransferDirection::Import,
                &request.peer_node,
                &request.request,
            )?;
            let authority = || {
                if started.elapsed() >= budget {
                    return Err(state_follow_inspection_deadline_error());
                }
                check_grant_expiry(grant)
            };
            authority()?;
            let store = store.shared()?;
            let permit = self
                .runtime
                .admit(&request.peer_node, request.request.limits)?;
            let authorize_read = || {
                authority().map_err(|_| ConnectorStateStoreError::InvalidReplica {
                    reason: "state-follow inspection authority expired".to_owned(),
                })
            };
            let root_object_id = read_while_authorized(
                async {
                    store
                        .read_current_root_checked(
                            request.request.limits.store_limits(),
                            &authorize_read,
                        )
                        .await
                        .map_err(state_transfer_error)
                },
                &authority,
            )
            .await?;
            authority()?;
            let (status, object_count, canonical_bytes) = if let Some(root) = root_object_id {
                let inspection = read_while_authorized(
                    async {
                        store
                            .inspect_replica_checked(
                                root,
                                request.request.limits.store_limits(),
                                &authorize_read,
                            )
                            .await
                            .map_err(state_transfer_error)
                    },
                    &authority,
                )
                .await?;
                (
                    ConnectorStateFollowInspectionStatus::Verified,
                    inspection.object_count,
                    inspection.canonical_bytes,
                )
            } else {
                (ConnectorStateFollowInspectionStatus::NoRetainedRoot, 0, 0)
            };
            authority()?;
            let response = ConnectorStateFollowInspectionResponse {
                schema_version: CONNECTOR_STATE_FOLLOW_INSPECTION_SCHEMA_VERSION.to_owned(),
                request: request.clone(),
                status,
                root_object_id,
                object_count,
                canonical_bytes,
                replica_only: true,
            };
            response.validate_for(request)?;
            bounded_json(&response, MAX_CONNECTOR_STATE_INSPECTION_RESPONSE_BYTES)?;
            authority()?;
            permit.check(&self.runtime, &request.peer_node, request.request.limits)?;
            Ok(response)
        };
        within_recovery_budget(started, budget, operation)
            .await
            .map_err(|_| state_follow_inspection_deadline_error())?
    }

    /// Export only a granted root for an authenticated requesting peer.
    ///
    /// `authorize_transport` must check current peer membership and the host's
    /// confidential-transport policy. It is checked before and after all
    /// awaited reads, then again after bounded response serialization.
    ///
    /// # Errors
    /// Refuses missing/expired grants, wrong identity/root/direction, invalid
    /// state ancestry, untrusted writers and resource-limit violations.
    pub async fn export_for_peer<F>(
        &self,
        authenticated_peer: &str,
        request: &ConnectorStateExportRequest,
        authorize_transport: F,
    ) -> HostResult<String>
    where
        F: Fn() -> HostResult<()> + Send + Sync,
    {
        self.validate_export(authenticated_peer, request)?;
        authorize_transport()?;
        let permit = self.runtime.admit(authenticated_peer, request.limits)?;
        self.export_admitted(authenticated_peer, request, authorize_transport, &permit)
            .await
    }

    pub(super) async fn export_admitted<F>(
        &self,
        authenticated_peer: &str,
        request: &ConnectorStateExportRequest,
        authorize_transport: F,
        permit: &runtime::TransferPermit<'_>,
    ) -> HostResult<String>
    where
        F: Fn() -> HostResult<()> + Send + Sync,
    {
        permit.check(&self.runtime, authenticated_peer, request.limits)?;
        let (grant, store) = self.authorize(
            ConnectorStateTransferDirection::Export,
            authenticated_peer,
            request,
        )?;
        authorize_transport()?;
        let source_snapshot = match store {
            RegisteredTransferStore::Shared(store) => (Arc::clone(store), None),
            RegisteredTransferStore::DurableSource(source) => {
                let source = Arc::clone(source);
                let deadline = grant.deadline();
                let expires_at = grant.expires_at();
                let opened = self
                    .runtime
                    .refresh_source(move || {
                        if Instant::now() >= deadline || Utc::now() >= expires_at {
                            return Err(HostError::PreflightFailed(
                                "connector-state transfer grant expired".to_owned(),
                            ));
                        }
                        source.open()
                    })
                    .await;
                // Expiry or peer removal while reading must win over a storage
                // error and must prevent any export bytes being disclosed.
                check_grant_expiry(grant)?;
                authorize_transport()?;
                let (store, permit) = opened?;
                (store, Some(permit))
            }
        };
        // Tuple fields drop in declaration order: release the captured view
        // before its reader slot, including on cancellation and early errors.
        let store = &source_snapshot.0;
        let result = store
            .export_replica_checked(
                request.root_object_id,
                request.limits.store_limits(),
                || {
                    check_grant_expiry(grant)
                        .and_then(|()| authorize_transport())
                        .map_err(|_| ConnectorStateStoreError::InvalidReplica {
                            reason: "state-transfer authority expired or changed during export"
                                .to_string(),
                        })
                },
            )
            .await;
        // Preserve the host refusal instead of relabeling an expired grant or
        // revoked transport as a missing or corrupt replica. No bytes escape.
        check_grant_expiry(grant)?;
        authorize_transport()?;
        let bundle = result.map_err(state_transfer_error)?;
        let response = ConnectorStateExportResponse {
            schema_version: CONNECTOR_STATE_TRANSFER_SCHEMA_VERSION.to_string(),
            request: request.clone(),
            bundle,
        };
        let wire = bounded_json(&response, request.limits.max_wire_bytes)?;
        check_grant_expiry(grant)?;
        authorize_transport()?;
        tracing::info!(
            event = "fcp.connector_state.exported",
            connector_id = %request.scope.connector_id,
            zone_id = %request.scope.zone_id,
            object_count = response.bundle.objects.len(),
            wire_bytes = wire.len(),
            "exported an authorized exact connector-state root"
        );
        Ok(wire)
    }

    /// Validate a signed donor response and retain its exact root in the replica.
    ///
    /// A successful response retains the requested root even when local state
    /// has already advanced. Historical retention reports no canonical advance
    /// and never rolls back newer state. All ancestry and writer checks apply.
    ///
    /// Call only with the body of a reply whose signature, donor and request
    /// nonce have been verified. The transport callback is also run inside
    /// the store's publication gate, after awaited validation and immediately
    /// before root-write admission. Expiry prevents new publication work; it
    /// cannot undo a persistent write already admitted by the object store.
    ///
    /// # Errors
    /// Rejects unauthorized donors, expired grants, oversized or mismatched
    /// responses, invalid history, conflicting roots and persistence failures.
    pub async fn import_from_peer<F>(
        &self,
        request: &ConnectorStatePullRequest,
        wire: &str,
        authorize_transport: F,
    ) -> HostResult<ConnectorStatePullResponse>
    where
        F: Fn() -> HostResult<()> + Send + Sync,
    {
        self.validate_pull(request)?;
        authorize_transport()?;
        let permit = self
            .runtime
            .admit(&request.peer_node, request.request.limits)?;
        self.import_admitted(request, wire, authorize_transport, &permit)
            .await
    }

    pub(super) async fn import_admitted<F>(
        &self,
        request: &ConnectorStatePullRequest,
        wire: &str,
        authorize_transport: F,
        permit: &runtime::TransferPermit<'_>,
    ) -> HostResult<ConnectorStatePullResponse>
    where
        F: Fn() -> HostResult<()> + Send + Sync,
    {
        permit.check(&self.runtime, &request.peer_node, request.request.limits)?;
        let (grant, store) = self.authorize(
            ConnectorStateTransferDirection::Import,
            &request.peer_node,
            &request.request,
        )?;
        let store = store.shared()?;
        authorize_transport()?;
        if wire.len() > request.request.limits.max_wire_bytes {
            return Err(invalid(
                "connector-state export response exceeds its wire limit",
            ));
        }
        let response: ConnectorStateExportResponse = serde_json::from_str(wire)
            .map_err(|_| invalid("connector-state export response is malformed"))?;
        if response.schema_version != CONNECTOR_STATE_TRANSFER_SCHEMA_VERSION
            || response.request != request.request
            || response.bundle.root_object_id != request.request.root_object_id
        {
            return Err(invalid(
                "connector-state export response does not match the authorized request",
            ));
        }
        let object_count = response.bundle.objects.len();
        if object_count > request.request.limits.max_objects {
            return Err(invalid(
                "connector-state export response exceeds its object limit",
            ));
        }
        let canonical_bytes = canonical_size(&response.bundle, request.request.limits)?;
        // An advance-only import may skip an older comparable root entirely.
        // A successful exact-root transfer must retain that root as well as its
        // ancestry, without selecting it over a newer canonical head. Exact
        // retention also repairs absent local ancestry from this authenticated
        // bundle; corrupt stored bytes and competing histories remain errors.
        let change = store
            .retain_replica_checked(
                response.bundle,
                request.request.limits.store_limits(),
                || {
                    check_grant_expiry(grant)
                        .and_then(|()| authorize_transport())
                        .map_err(|_| ConnectorStateStoreError::InvalidReplica {
                            reason:
                                "state-transfer authority expired or changed before publication"
                                    .to_string(),
                        })
                },
            )
            .await
            .map_err(state_transfer_error)?;
        tracing::info!(
            event = "fcp.connector_state.replica_retained",
            connector_id = %request.request.scope.connector_id,
            zone_id = %request.request.scope.zone_id,
            object_count,
            canonical_bytes,
            replica_root_published = change.is_some(),
            "retained an authorized connector-state replica"
        );
        Ok(ConnectorStatePullResponse {
            schema_version: CONNECTOR_STATE_TRANSFER_SCHEMA_VERSION.to_string(),
            peer_node: request.peer_node.clone(),
            grant_id: request.request.grant_id.clone(),
            scope: request.request.scope.clone(),
            root_object_id: request.request.root_object_id,
            object_count,
            canonical_bytes,
            wire_bytes: wire.len(),
            replica_root_published: change.is_some(),
            replica_only: true,
        })
    }

    pub(super) fn validate_export(
        &self,
        authenticated_peer: &str,
        request: &ConnectorStateExportRequest,
    ) -> HostResult<()> {
        self.authorize(
            ConnectorStateTransferDirection::Export,
            authenticated_peer,
            request,
        )?;
        Ok(())
    }

    fn authorize(
        &self,
        direction: ConnectorStateTransferDirection,
        peer: &str,
        request: &ConnectorStateExportRequest,
    ) -> HostResult<(TransferAuthorization<'_>, &RegisteredTransferStore)> {
        validate_metadata(peer)?;
        request.validate()?;
        let denied =
            || HostError::PreflightFailed("connector-state transfer is not authorized".to_string());
        let Some(registered) = self.grants.get(&request.grant_id) else {
            // Only an explicit follow entry can authorize another retained
            // immutable root. Missing exact-root fields never reach this path.
            return self.authorize_follow(
                direction,
                peer,
                &ConnectorStateDiscoveryRequest {
                    grant_id: request.grant_id.clone(),
                    scope: request.scope.clone(),
                    limits: request.limits,
                },
            );
        };
        let grant = &registered.grant;
        if grant.direction != direction
            || grant.peer_node != peer
            || grant.scope != request.scope
            || grant.root_object_id != request.root_object_id
            || !grant.limits.permits(request.limits)
        {
            return Err(denied());
        }
        let authority = TransferAuthorization::Exact(registered);
        check_grant_expiry(authority)?;
        let store = self
            .stores
            .get(&(direction, request.scope.clone()))
            .ok_or_else(denied)?;
        Ok((authority, store))
    }

    fn authorize_follow(
        &self,
        direction: ConnectorStateTransferDirection,
        peer: &str,
        request: &ConnectorStateDiscoveryRequest,
    ) -> HostResult<(TransferAuthorization<'_>, &RegisteredTransferStore)> {
        validate_metadata(peer)?;
        request.validate()?;
        let denied =
            || HostError::PreflightFailed("connector-state follow is not authorized".to_owned());
        // Exact grants are deliberately absent from this lookup. Possessing
        // authority for one known root cannot reveal any other current root.
        let registered = self
            .follow_grants
            .get(&request.grant_id)
            .ok_or_else(denied)?;
        let grant = &registered.grant;
        if grant.direction != direction
            || grant.peer_node != peer
            || grant.scope != request.scope
            || !grant.limits.permits(request.limits)
        {
            return Err(denied());
        }
        let authority = TransferAuthorization::Follow(registered);
        check_grant_expiry(authority)?;
        let store = self
            .stores
            .get(&(direction, request.scope.clone()))
            .ok_or_else(denied)?;
        Ok((authority, store))
    }
}

fn canonical_size(
    bundle: &ConnectorStateReplicaBundle,
    limits: ConnectorStateTransferLimits,
) -> HostResult<usize> {
    let mut total = 0usize;
    for object in &bundle.objects {
        let bytes = StoredObject::canonical_bytes(&object.header, &object.body)
            .map_err(|_| invalid("connector-state replica object cannot be canonically encoded"))?;
        total = total
            .checked_add(bytes.len())
            .ok_or_else(|| invalid("state-transfer byte count overflow"))?;
        if total > limits.max_canonical_bytes {
            return Err(invalid(
                "connector-state export response exceeds its canonical byte limit",
            ));
        }
    }
    Ok(total)
}

fn validate_scope(scope: &ConnectorStateTransferScope) -> HostResult<()> {
    validate_metadata(scope.connector_id.as_str())?;
    validate_metadata(scope.zone_id.as_str())?;
    if let Some(instance_id) = &scope.instance_id {
        validate_metadata(instance_id.as_str())?;
    }
    Ok(())
}

fn validate_metadata(value: &str) -> HostResult<()> {
    if value.trim().is_empty()
        || value.len() > MAX_TRANSFER_METADATA_BYTES
        || value.chars().any(char::is_control)
    {
        return Err(invalid(
            "state-transfer metadata is empty, oversized or contains control characters",
        ));
    }
    Ok(())
}

fn check_grant_expiry(grant: TransferAuthorization<'_>) -> HostResult<()> {
    match grant {
        TransferAuthorization::Exact(grant) => grant.check_at(Utc::now(), Instant::now()),
        TransferAuthorization::Follow(grant) => grant.check_at(Utc::now(), Instant::now()),
    }
}

fn state_sync_deadline_error() -> HostError {
    HostError::Unavailable(
        "state synchronization deadline elapsed; an admitted durable write may still complete"
            .to_owned(),
    )
}

fn state_follow_inspection_deadline_error() -> HostError {
    HostError::Unavailable(
        "state-follow inspection deadline elapsed; no conclusive observation was returned and this read started no import"
            .to_owned(),
    )
}

fn invalid(message: &str) -> HostError {
    HostError::InvalidFilter(message.to_string())
}

#[allow(clippy::needless_pass_by_value)]
fn state_transfer_error(error: ConnectorStateStoreError) -> HostError {
    // Decoder errors can include CBOR values, and storage errors can include
    // local paths. These diagnostics cross the HTTP and signed mesh boundary;
    // classify the failure without formatting any embedded data or reason.
    let reason = match error {
        ConnectorStateStoreError::ObjectStore(_) => "state storage is unavailable",
        ConnectorStateStoreError::AppendAuthorization(_)
        | ConnectorStateStoreError::UntrustedWriterKey { .. }
        | ConnectorStateStoreError::InvalidStateSignature(_)
        | ConnectorStateStoreError::InvalidSnapshotSignature(_)
        | ConnectorStateStoreError::SnapshotSigningUnavailable { .. } => {
            "state writer authentication failed"
        }
        ConnectorStateStoreError::IdentityMismatch { .. } => {
            "state identity differs from the registered scope"
        }
        ConnectorStateStoreError::MissingHead(_)
        | ConnectorStateStoreError::MissingLeaseReference(_) => {
            "complete authenticated state ancestry is unavailable"
        }
        ConnectorStateStoreError::ReplayLimitExceeded { .. }
        | ConnectorStateStoreError::ReplicaObjectLimitExceeded { .. }
        | ConnectorStateStoreError::ReplicaByteLimitExceeded { .. } => {
            "state exceeds configured resource limits"
        }
        ConnectorStateStoreError::ForkDetected { .. }
        | ConnectorStateStoreError::SnapshotNotAncestor { .. }
        | ConnectorStateStoreError::SequenceMismatch { .. }
        | ConnectorStateStoreError::SequenceOverflow(_)
        | ConnectorStateStoreError::StaleLease { .. }
        | ConnectorStateStoreError::WriterLeaseReuse { .. }
        | ConnectorStateStoreError::ChainCycle(_)
        | ConnectorStateStoreError::ReplicaObjectConflict { .. } => {
            "state history is conflicting or discontinuous"
        }
        ConnectorStateStoreError::Serialization(_)
        | ConnectorStateStoreError::UnexpectedSchema { .. }
        | ConnectorStateStoreError::HeaderBodyMismatch
        | ConnectorStateStoreError::ContentIdMismatch { .. }
        | ConnectorStateStoreError::EmptyStateCbor
        | ConnectorStateStoreError::InvalidStateCbor(_)
        | ConnectorStateStoreError::InvalidCrdtState { .. }
        | ConnectorStateStoreError::SnapshotStateMismatch { .. }
        | ConnectorStateStoreError::InvalidReplica { .. } => "state validation failed",
    };
    HostError::Unavailable(format!("connector-state transfer failed: {reason}"))
}

struct BoundedJsonWriter {
    bytes: Vec<u8>,
    limit: usize,
}

impl Write for BoundedJsonWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > self.limit.saturating_sub(self.bytes.len()) {
            return Err(io::Error::other("state-transfer JSON wire limit exceeded"));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn bounded_json(value: &impl Serialize, limit: usize) -> HostResult<String> {
    let mut writer = BoundedJsonWriter {
        bytes: Vec::with_capacity(limit.min(4096)),
        limit,
    };
    serde_json::to_writer(&mut writer, value).map_err(|_| {
        invalid("connector-state transfer JSON exceeds its wire limit or cannot be encoded")
    })?;
    String::from_utf8(writer.bytes)
        .map_err(|_| HostError::Internal("JSON serializer produced invalid UTF-8".to_string()))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use fcp_cbor::{CanonicalSerializer, SchemaId};
    use fcp_crypto::Ed25519SigningKey;
    use fcp_evidence::{ObjectHeader, ObjectIdKey, RetentionClass, StorageMeta};
    use fcp_kernel::{ConnectorStateModel, ConnectorStateObject, ConnectorStateRoot};
    use fcp_policy::Provenance;
    use fcp_prelude::Signature;
    use fcp_store::{MemoryObjectStore, MemoryObjectStoreConfig, ObjectStore};

    use super::*;

    fn run<F: std::future::Future>(future: F) -> F::Output {
        fcp_async_core::runtime::block_on_sync(future).expect("test runtime")
    }

    fn scope() -> ConnectorStateTransferScope {
        ConnectorStateTransferScope {
            connector_id: ConnectorId::from_static("slack:chat:v1"),
            zone_id: ZoneId::work(),
            instance_id: None,
        }
    }

    fn limits() -> ConnectorStateTransferLimits {
        ConnectorStateTransferLimits {
            max_objects: 16,
            max_canonical_bytes: 64 * 1024,
            max_wire_bytes: 128 * 1024,
        }
    }

    fn key() -> ObjectIdKey {
        ObjectIdKey::from_bytes([42; 32])
    }

    fn writer() -> Ed25519SigningKey {
        Ed25519SigningKey::from_bytes(&[0x5a; 32]).unwrap()
    }

    fn adapter(objects: Arc<dyn ObjectStore>) -> Arc<FcpStoreConnectorStateStore> {
        Arc::new(
            FcpStoreConnectorStateStore::new(objects, key(), scope().connector_id, scope().zone_id)
                .with_trusted_writer_keys([writer().verifying_key().to_bytes()]),
        )
    }

    fn header(schema: SchemaId, refs: Vec<ObjectId>) -> ObjectHeader {
        ObjectHeader {
            encryption_kind: Default::default(),
            schema,
            zone_id: scope().zone_id,
            created_at: 1_700_000_000,
            provenance: Provenance::new(scope().zone_id),
            refs,
            foreign_refs: Vec::new(),
            ttl_secs: None,
            placement: None,
        }
    }

    fn stored(header: &ObjectHeader, value: &impl Serialize) -> StoredObject {
        let body = CanonicalSerializer::serialize(value, &header.schema).unwrap();
        StoredObject {
            object_id: StoredObject::derive_id(header, &body, &key()).unwrap(),
            header: header.clone(),
            body,
            storage: StorageMeta {
                retention: RetentionClass::Pinned,
            },
        }
    }

    struct Fixture {
        donor: ConnectorStateReplicationService,
        recipient: ConnectorStateReplicationService,
        replica: Arc<FcpStoreConnectorStateStore>,
        request: ConnectorStatePullRequest,
    }

    fn fixture() -> Fixture {
        fixture_with_state(vec![0xa1, 0x61, b'n', 0x00], limits())
    }

    fn fixture_with_state(
        state_cbor: Vec<u8>,
        transfer_limits: ConnectorStateTransferLimits,
    ) -> Fixture {
        let source_objects = Arc::new(MemoryObjectStore::new(MemoryObjectStoreConfig::default()));
        let lease_id = ObjectId::from_bytes([0x17; 32]);
        let mut state = ConnectorStateObject {
            header: header(
                FcpStoreConnectorStateStore::state_object_schema_id(),
                vec![lease_id],
            ),
            connector_id: scope().connector_id,
            instance_id: None,
            zone_id: scope().zone_id,
            prev: None,
            seq: 0,
            state_cbor,
            updated_at: 1_700_000_000,
            lease_seq: 17,
            lease_object_id: lease_id,
            writer_public_key: [0; 32],
            signature: Signature::zero(),
        };
        state.sign_with(&writer()).unwrap();
        let state_object = stored(&state.header, &state);
        let root = ConnectorStateRoot {
            header: header(
                FcpStoreConnectorStateStore::root_schema_id(),
                vec![state_object.object_id],
            ),
            connector_id: scope().connector_id,
            instance_id: None,
            zone_id: scope().zone_id,
            model: ConnectorStateModel::SingletonWriter,
            head: Some(state_object.object_id),
            state_schema_version: 1,
        };
        let root_object = stored(&root.header, &root);
        let root_object_id = root_object.object_id;
        run(source_objects.put(state_object)).unwrap();
        run(source_objects.put(root_object)).unwrap();
        let source = adapter(source_objects);
        let replica = adapter(Arc::new(MemoryObjectStore::new(
            MemoryObjectStoreConfig::default(),
        )));
        let mut donor = ConnectorStateReplicationService::new();
        donor
            .register_store(ConnectorStateTransferDirection::Export, scope(), source)
            .unwrap();
        let mut recipient = ConnectorStateReplicationService::new();
        recipient
            .register_store(
                ConnectorStateTransferDirection::Import,
                scope(),
                Arc::clone(&replica),
            )
            .unwrap();
        let grant = ConnectorStateTransferGrant {
            grant_id: "restore-state".to_string(),
            direction: ConnectorStateTransferDirection::Export,
            peer_node: "recipient".to_string(),
            scope: scope(),
            root_object_id,
            expires_at: Utc::now() + chrono::Duration::hours(1),
            limits: transfer_limits,
        };
        donor.add_grant(grant.clone()).unwrap();
        recipient
            .add_grant(ConnectorStateTransferGrant {
                direction: ConnectorStateTransferDirection::Import,
                peer_node: "donor".to_string(),
                ..grant
            })
            .unwrap();
        Fixture {
            donor,
            recipient,
            replica,
            request: ConnectorStatePullRequest {
                peer_node: "donor".to_string(),
                request: ConnectorStateExportRequest {
                    grant_id: "restore-state".to_string(),
                    scope: scope(),
                    root_object_id,
                    limits: transfer_limits,
                },
            },
        }
    }

    fn export(fixture: &Fixture) -> String {
        run(fixture
            .donor
            .export_for_peer("recipient", &fixture.request.request, || Ok(())))
        .unwrap()
    }

    fn follow_request(fixture: &mut Fixture) -> ConnectorStateSyncRequest {
        let grant = ConnectorStateFollowGrant {
            grant_id: "follow-state".to_owned(),
            direction: ConnectorStateTransferDirection::Export,
            peer_node: "recipient".to_owned(),
            scope: scope(),
            expires_at: Utc::now() + chrono::Duration::hours(1),
            limits: limits(),
        };
        fixture.donor.add_follow_grant(grant.clone()).unwrap();
        fixture
            .recipient
            .add_follow_grant(ConnectorStateFollowGrant {
                direction: ConnectorStateTransferDirection::Import,
                peer_node: "donor".to_owned(),
                ..grant
            })
            .unwrap();
        ConnectorStateSyncRequest {
            peer_node: "donor".to_owned(),
            request: ConnectorStateDiscoveryRequest {
                grant_id: "follow-state".to_owned(),
                scope: scope(),
                limits: limits(),
            },
        }
    }

    fn next_follow_bundle(fixture: &Fixture) -> ConnectorStateReplicaBundle {
        let response: ConnectorStateExportResponse =
            serde_json::from_str(&export(fixture)).unwrap();
        let older = response.bundle.objects[0].clone();
        let old_state: ConnectorStateObject = CanonicalSerializer::deserialize(
            &older.body,
            &FcpStoreConnectorStateStore::state_object_schema_id(),
        )
        .unwrap();
        let lease = ObjectId::from_bytes([0x18; 32]);
        let mut next = ConnectorStateObject {
            header: header(
                FcpStoreConnectorStateStore::state_object_schema_id(),
                vec![older.object_id, lease],
            ),
            prev: Some(older.object_id),
            seq: 1,
            lease_seq: 18,
            lease_object_id: lease,
            ..old_state
        };
        next.sign_with(&writer()).unwrap();
        let next = stored(&next.header, &next);
        let root = ConnectorStateRoot {
            header: header(
                FcpStoreConnectorStateStore::root_schema_id(),
                vec![next.object_id],
            ),
            connector_id: scope().connector_id,
            instance_id: None,
            zone_id: scope().zone_id,
            model: ConnectorStateModel::SingletonWriter,
            head: Some(next.object_id),
            state_schema_version: 1,
        };
        let root = stored(&root.header, &root);
        ConnectorStateReplicaBundle {
            root_object_id: root.object_id,
            objects: vec![older, next, root],
        }
    }

    type InspectionReadHook = Box<dyn Fn(usize) + Send + Sync>;

    /// Only bounded catalog and body reads are valid inspection operations.
    struct InspectionReadStore {
        objects: Arc<MemoryObjectStore>,
        catalogs: AtomicUsize,
        reads: AtomicUsize,
        stall_at_read: AtomicUsize,
        missing_at_read: AtomicUsize,
        after_read: std::sync::Mutex<Option<InspectionReadHook>>,
    }

    #[async_trait::async_trait]
    impl ObjectStore for InspectionReadStore {
        async fn put(&self, _object: StoredObject) -> Result<(), fcp_store::ObjectStoreError> {
            panic!("inspection must not publish objects")
        }

        async fn get(&self, id: &ObjectId) -> Result<StoredObject, fcp_store::ObjectStoreError> {
            let read = self.reads.fetch_add(1, Ordering::SeqCst) + 1;
            if read == self.stall_at_read.load(Ordering::SeqCst) {
                return std::future::pending().await;
            }
            let result = if read == self.missing_at_read.load(Ordering::SeqCst) {
                Err(fcp_store::ObjectStoreError::NotFound(*id))
            } else {
                self.objects.get(id).await
            };
            if let Some(hook) = self.after_read.lock().unwrap().as_ref() {
                hook(read);
            }
            result
        }

        async fn exists(&self, _id: &ObjectId) -> bool {
            panic!("inspection must validate bodies rather than presence")
        }

        async fn delete(&self, _id: &ObjectId) -> Result<(), fcp_store::ObjectStoreError> {
            panic!("inspection must not delete objects")
        }

        async fn get_header(
            &self,
            _id: &ObjectId,
        ) -> Result<ObjectHeader, fcp_store::ObjectStoreError> {
            panic!("inspection must validate complete objects")
        }

        async fn get_storage_meta(
            &self,
            _id: &ObjectId,
        ) -> Result<StorageMeta, fcp_store::ObjectStoreError> {
            panic!("inspection must not inspect retention")
        }

        async fn set_retention(
            &self,
            _id: &ObjectId,
            _retention: RetentionClass,
        ) -> Result<(), fcp_store::ObjectStoreError> {
            panic!("inspection must not change retention")
        }

        async fn list_zone(&self, _zone: &ZoneId) -> Vec<ObjectId> {
            panic!("inspection must use bounded catalog enumeration")
        }

        async fn list_zone_bounded(
            &self,
            zone: &ZoneId,
            max_objects: usize,
        ) -> Result<Vec<ObjectId>, fcp_store::ObjectStoreError> {
            self.catalogs.fetch_add(1, Ordering::SeqCst);
            self.objects.list_zone_bounded(zone, max_objects).await
        }

        async fn storage_used(&self) -> u64 {
            self.objects.storage_used().await
        }

        async fn storage_quota(&self) -> u64 {
            self.objects.storage_quota().await
        }
    }

    fn inspection_read_store(fixture: &mut Fixture) -> Arc<InspectionReadStore> {
        let observed = Arc::new(InspectionReadStore {
            objects: Arc::new(MemoryObjectStore::new(MemoryObjectStoreConfig::default())),
            catalogs: AtomicUsize::new(0),
            reads: AtomicUsize::new(0),
            stall_at_read: AtomicUsize::new(usize::MAX),
            missing_at_read: AtomicUsize::new(usize::MAX),
            after_read: std::sync::Mutex::new(None),
        });
        let objects: Arc<dyn ObjectStore> = observed.clone();
        fixture.replica = adapter(objects);
        fixture.recipient.stores.insert(
            (ConnectorStateTransferDirection::Import, scope()),
            RegisteredTransferStore::Shared(Arc::clone(&fixture.replica)),
        );
        observed
    }

    fn seed_inspection_store(objects: &MemoryObjectStore, bundle: &ConnectorStateReplicaBundle) {
        for object in &bundle.objects {
            if !run(objects.exists(&object.object_id)) {
                run(objects.put(object.clone())).unwrap();
            }
        }
    }

    #[test]
    fn follow_inspection_observes_empty_and_advancing_replicas_without_mutation() {
        let mut fixture = fixture();
        let request = follow_request(&mut fixture);
        let original: ConnectorStateExportResponse =
            serde_json::from_str(&export(&fixture)).unwrap();
        let next = next_follow_bundle(&fixture);
        let observed = inspection_read_store(&mut fixture);
        let empty = run(fixture.recipient.inspect_follow_replica(&request)).unwrap();
        assert_eq!(
            empty.status,
            ConnectorStateFollowInspectionStatus::NoRetainedRoot
        );
        assert_eq!(empty.root_object_id, None);
        assert_eq!((empty.object_count, empty.canonical_bytes), (0, 0));
        empty.validate_for(&request).unwrap();
        assert_eq!(observed.reads.load(Ordering::SeqCst), 0);

        for bundle in [&original.bundle, &next] {
            seed_inspection_store(&observed.objects, bundle);
            let before = run(observed.objects.storage_used());
            let response = run(fixture.recipient.inspect_follow_replica(&request)).unwrap();
            response.validate_for(&request).unwrap();
            assert_eq!(
                response.status,
                ConnectorStateFollowInspectionStatus::Verified
            );
            assert_eq!(response.root_object_id, Some(bundle.root_object_id));
            assert_eq!(response.object_count, bundle.objects.len());
            assert_eq!(
                response.canonical_bytes,
                canonical_size(bundle, limits()).unwrap()
            );
            assert!(response.replica_only);
            assert_eq!(run(observed.objects.storage_used()), before);
            let payload = serde_json::to_value(&response).unwrap();
            for absent in [
                "bundle",
                "objects",
                "state_cbor",
                "replica_root_published",
                "attempt_settled",
            ] {
                assert!(payload.get(absent).is_none(), "{absent}");
            }
            assert_eq!(fixture.recipient.runtime.active(), 0);
        }
        assert_eq!(observed.catalogs.load(Ordering::SeqCst), 3);
        assert_eq!(fixture.donor.runtime.cache_builds_started(), 0);
    }

    #[test]
    fn follow_inspection_bounds_the_entire_catalog_and_counts_only_selected_history() {
        let mut fixture = fixture();
        let mut request = follow_request(&mut fixture);
        let exported: ConnectorStateExportResponse =
            serde_json::from_str(&export(&fixture)).unwrap();
        let observed = inspection_read_store(&mut fixture);
        seed_inspection_store(&observed.objects, &exported.bundle);
        let unrelated = stored(
            &header(
                SchemaId::new("test", "unrelated", semver::Version::new(1, 0, 0)),
                Vec::new(),
            ),
            &"unrelated catalog body",
        );
        let unrelated_bytes = StoredObject::canonical_bytes(&unrelated.header, &unrelated.body)
            .unwrap()
            .len();
        run(observed.objects.put(unrelated)).unwrap();
        let closure_bytes = canonical_size(&exported.bundle, limits()).unwrap();
        let catalog_objects = exported.bundle.objects.len() + 1;
        let catalog_bytes = closure_bytes + unrelated_bytes;
        request.request.limits.max_wire_bytes = 1;
        for (objects, bytes) in [
            (catalog_objects - 1, catalog_bytes),
            (catalog_objects, catalog_bytes - 1),
        ] {
            request.request.limits.max_objects = objects;
            request.request.limits.max_canonical_bytes = bytes;
            assert!(run(fixture.recipient.inspect_follow_replica(&request)).is_err());
            assert_eq!(fixture.recipient.runtime.active(), 0);
        }
        request.request.limits.max_objects = catalog_objects;
        request.request.limits.max_canonical_bytes = catalog_bytes;
        let response = run(fixture.recipient.inspect_follow_replica(&request)).unwrap();
        response.validate_for(&request).unwrap();
        assert_eq!(response.object_count, exported.bundle.objects.len());
        assert_eq!(response.canonical_bytes, closure_bytes);
        assert!(response.canonical_bytes < request.request.limits.max_canonical_bytes);
    }

    #[test]
    fn follow_inspection_refuses_incomplete_corrupt_and_competing_histories() {
        for damage in [
            "missing-head",
            "corrupt-object",
            "untrusted-writer",
            "fork",
            "root-disappears",
        ] {
            let mut fixture = fixture();
            let request = follow_request(&mut fixture);
            let exported: ConnectorStateExportResponse =
                serde_json::from_str(&export(&fixture)).unwrap();
            let observed = inspection_read_store(&mut fixture);
            let mut bundle = exported.bundle;
            if damage == "missing-head" {
                bundle
                    .objects
                    .retain(|object| object.object_id == bundle.root_object_id);
            } else if damage == "corrupt-object" {
                bundle.objects[0].body[0] ^= 1;
            }
            seed_inspection_store(&observed.objects, &bundle);
            if damage == "untrusted-writer" {
                let other = Ed25519SigningKey::from_bytes(&[0x6b; 32]).unwrap();
                let store = FcpStoreConnectorStateStore::new(
                    observed.clone(),
                    key(),
                    scope().connector_id,
                    scope().zone_id,
                )
                .with_trusted_writer_keys([other.verifying_key().to_bytes()]);
                fixture.recipient.stores.insert(
                    (ConnectorStateTransferDirection::Import, scope()),
                    RegisteredTransferStore::Shared(Arc::new(store)),
                );
            } else if damage == "fork" {
                let mut alternate: ConnectorStateObject = CanonicalSerializer::deserialize(
                    &bundle.objects[0].body,
                    &FcpStoreConnectorStateStore::state_object_schema_id(),
                )
                .unwrap();
                alternate.state_cbor = vec![0xa1, 0x61, b'n', 0x01];
                alternate.sign_with(&writer()).unwrap();
                let state = stored(&alternate.header, &alternate);
                let root = ConnectorStateRoot {
                    header: header(
                        FcpStoreConnectorStateStore::root_schema_id(),
                        vec![state.object_id],
                    ),
                    connector_id: scope().connector_id,
                    instance_id: None,
                    zone_id: scope().zone_id,
                    model: ConnectorStateModel::SingletonWriter,
                    head: Some(state.object_id),
                    state_schema_version: 1,
                };
                run(observed.objects.put(state)).unwrap();
                run(observed.objects.put(stored(&root.header, &root))).unwrap();
            } else if damage == "root-disappears" {
                // The catalog was complete; losing the selected exact root
                // during verification must not produce an empty-store receipt.
                observed
                    .missing_at_read
                    .store(bundle.objects.len() + 1, Ordering::SeqCst);
            }
            assert!(
                matches!(
                    run(fixture.recipient.inspect_follow_replica(&request)),
                    Err(HostError::Unavailable(_))
                ),
                "{damage}"
            );
            assert_eq!(fixture.recipient.runtime.active(), 0);
        }
    }

    #[test]
    fn follow_inspection_requires_exact_follow_authority_before_reading_or_capacity() {
        let mut fixture = fixture();
        let request = follow_request(&mut fixture);
        let observed = inspection_read_store(&mut fixture);
        let first = fixture.recipient.runtime.admit("donor", limits()).unwrap();
        let second = fixture.recipient.runtime.admit("donor", limits()).unwrap();
        let original = serde_json::to_value(&request).unwrap();
        for (pointer, replacement) in [
            ("/peer_node", serde_json::json!("other")),
            ("/request/grant_id", serde_json::json!("restore-state")),
            (
                "/request/scope/connector_id",
                serde_json::json!("github:code:v1"),
            ),
            ("/request/scope/zone_id", serde_json::json!("z:private")),
            ("/request/limits/max_objects", serde_json::json!(17)),
        ] {
            let mut changed = original.clone();
            *changed.pointer_mut(pointer).unwrap() = replacement;
            let changed: ConnectorStateSyncRequest = serde_json::from_value(changed).unwrap();
            assert!(
                matches!(
                    run(fixture.recipient.inspect_follow_replica(&changed)),
                    Err(HostError::PreflightFailed(_))
                ),
                "{pointer}"
            );
        }
        assert!(matches!(
            run(fixture.recipient.inspect_follow_replica(&request)),
            Err(HostError::Unavailable(_))
        ));
        assert!(run(fixture.donor.inspect_follow_replica(&request)).is_err());
        assert_eq!(observed.catalogs.load(Ordering::SeqCst), 0);
        drop((first, second));
        fixture.recipient.follow_grants["follow-state"]
            .expired
            .store(true, Ordering::Release);
        assert!(matches!(
            run(fixture.recipient.inspect_follow_replica(&request)),
            Err(HostError::PreflightFailed(_))
        ));
        assert_eq!(fixture.recipient.runtime.active(), 0);
        assert_eq!(observed.catalogs.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn follow_inspection_rechecks_grant_expiry_within_both_ready_read_passes() {
        // Two catalog objects followed by a two-object exact history walk.
        for revoke_after in 1..=4 {
            let mut fixture = fixture();
            let request = follow_request(&mut fixture);
            let exported: ConnectorStateExportResponse =
                serde_json::from_str(&export(&fixture)).unwrap();
            let observed = inspection_read_store(&mut fixture);
            seed_inspection_store(&observed.objects, &exported.bundle);
            let recipient = Arc::new(fixture.recipient);
            let weak = Arc::downgrade(&recipient);
            *observed.after_read.lock().unwrap() = Some(Box::new(move |read| {
                if read == revoke_after {
                    weak.upgrade().unwrap().follow_grants["follow-state"]
                        .expired
                        .store(true, Ordering::Release);
                }
            }));
            assert!(
                matches!(
                    run(recipient.inspect_follow_replica(&request)),
                    Err(HostError::PreflightFailed(_))
                ),
                "read {revoke_after}"
            );
            assert_eq!(observed.reads.load(Ordering::SeqCst), revoke_after);
            assert_eq!(recipient.runtime.active(), 0);
        }
    }

    #[test]
    fn follow_inspection_releases_admission_on_cancel_or_expiry_while_reading() {
        for stall_at in [1, 3] {
            for expire in [false, true] {
                let mut fixture = fixture();
                let request = follow_request(&mut fixture);
                let exported: ConnectorStateExportResponse =
                    serde_json::from_str(&export(&fixture)).unwrap();
                let observed = inspection_read_store(&mut fixture);
                seed_inspection_store(&observed.objects, &exported.bundle);
                observed.stall_at_read.store(stall_at, Ordering::SeqCst);
                run(async {
                    let mut inspection =
                        Box::pin(fixture.recipient.inspect_follow_replica(&request));
                    let pending = std::future::poll_fn(|cx| {
                        std::task::Poll::Ready(inspection.as_mut().poll(cx).is_pending())
                    })
                    .await;
                    assert!(pending);
                    assert_eq!(fixture.recipient.runtime.active(), 1);
                    assert_eq!(observed.reads.load(Ordering::SeqCst), stall_at);
                    if expire {
                        fixture.recipient.follow_grants["follow-state"]
                            .expired
                            .store(true, Ordering::Release);
                        assert!(matches!(
                            inspection.await,
                            Err(HostError::PreflightFailed(_))
                        ));
                    } else {
                        drop(inspection);
                    }
                });
                assert_eq!(fixture.recipient.runtime.active(), 0);
                assert_eq!(observed.reads.load(Ordering::SeqCst), stall_at);
            }
        }
    }

    #[test]
    fn follow_inspection_total_deadline_covers_pending_reads_and_admission() {
        let mut fixture = fixture();
        let request = follow_request(&mut fixture);
        let exported: ConnectorStateExportResponse =
            serde_json::from_str(&export(&fixture)).unwrap();
        let observed = inspection_read_store(&mut fixture);
        seed_inspection_store(&observed.objects, &exported.bundle);
        assert!(
            run(fixture.recipient.inspect_follow_replica_with_budget(
                &request,
                Instant::now(),
                Duration::ZERO,
            ))
            .is_err()
        );
        assert_eq!(observed.catalogs.load(Ordering::SeqCst), 0);
        observed.stall_at_read.store(1, Ordering::SeqCst);
        let error = run(fixture.recipient.inspect_follow_replica_with_budget(
            &request,
            Instant::now(),
            Duration::from_millis(20),
        ))
        .unwrap_err();
        assert!(error.to_string().contains("no conclusive observation"));
        assert_eq!(fixture.recipient.runtime.active(), 0);
        assert!(observed.reads.load(Ordering::SeqCst) <= 1);
    }

    #[test]
    fn follow_inspection_receipts_bind_authority_root_presence_and_counts() {
        let mut fixture = fixture();
        let request = follow_request(&mut fixture);
        let empty = run(fixture.recipient.inspect_follow_replica(&request)).unwrap();
        let wire = export(&fixture);
        run(fixture
            .recipient
            .import_from_peer(&fixture.request, &wire, || Ok(())))
        .unwrap();
        let verified = run(fixture.recipient.inspect_follow_replica(&request)).unwrap();
        for response in [&empty, &verified] {
            let original = serde_json::to_value(response).unwrap();
            for (pointer, replacement) in [
                ("/schema_version", serde_json::json!("other")),
                ("/request/peer_node", serde_json::json!("other")),
                ("/request/request/grant_id", serde_json::json!("other")),
                (
                    "/request/request/scope/zone_id",
                    serde_json::json!("z:private"),
                ),
                ("/request/request/limits/max_objects", serde_json::json!(15)),
                ("/replica_only", serde_json::json!(false)),
                ("/object_count", serde_json::json!(17)),
                (
                    "/canonical_bytes",
                    serde_json::json!(limits().max_canonical_bytes + 1),
                ),
            ] {
                let mut changed = original.clone();
                *changed.pointer_mut(pointer).unwrap() = replacement;
                let changed: ConnectorStateFollowInspectionResponse =
                    serde_json::from_value(changed).unwrap();
                assert!(changed.validate_for(&request).is_err(), "{pointer}");
            }
            let mut changed = response.clone();
            changed.root_object_id = if changed.root_object_id.is_some() {
                None
            } else {
                Some(fixture.request.request.root_object_id)
            };
            assert!(changed.validate_for(&request).is_err());
            changed = response.clone();
            changed.status = match changed.status {
                ConnectorStateFollowInspectionStatus::Verified => {
                    ConnectorStateFollowInspectionStatus::NoRetainedRoot
                }
                ConnectorStateFollowInspectionStatus::NoRetainedRoot => {
                    ConnectorStateFollowInspectionStatus::Verified
                }
            };
            assert!(changed.validate_for(&request).is_err());
            let mut unexpected = original;
            unexpected["raw_state"] = serde_json::json!("private");
            assert!(
                serde_json::from_value::<ConnectorStateFollowInspectionResponse>(unexpected)
                    .is_err()
            );
        }
        let command = ConnectorStateFollowInspectionRequest {
            inspect_follow: request,
        };
        let wire = command.to_json().unwrap();
        assert_eq!(
            serde_json::from_str::<ConnectorStateFollowInspectionRequest>(&wire).unwrap(),
            command
        );
        assert!(serde_json::from_str::<ConnectorStateSyncRequest>(&wire).is_err());
        assert!(serde_json::from_str::<ConnectorStateInspectionRequest>(&wire).is_err());
        let mut ambiguous = serde_json::to_value(command).unwrap();
        ambiguous["sync"] = serde_json::json!({});
        assert!(
            serde_json::from_value::<ConnectorStateFollowInspectionRequest>(ambiguous).is_err()
        );
    }

    #[test]
    fn follow_authority_is_explicit_and_cannot_reinterpret_exact_grants() {
        let mut fixture = fixture();
        let exact_discovery = ConnectorStateDiscoveryRequest {
            grant_id: fixture.request.request.grant_id.clone(),
            scope: scope(),
            limits: limits(),
        };
        assert!(
            run(fixture.donor.discover_for_peer(
                "recipient",
                &exact_discovery.to_json().unwrap(),
                || Ok(()),
            ))
            .is_err()
        );
        let exact_sync = ConnectorStateSyncRequest {
            peer_node: "donor".to_owned(),
            request: exact_discovery,
        };
        assert!(
            run(fixture.recipient.sync_from_peer(
                &exact_sync,
                |_| async { panic!("an exact-root grant must not discover state") },
                |_| async { panic!("unauthorized discovery must not fetch pages") },
                || Ok(()),
            ))
            .is_err()
        );
        let request = follow_request(&mut fixture);
        let mut collision = fixture.donor.follow_grants["follow-state"].grant.clone();
        collision.grant_id = "restore-state".to_owned();
        assert!(fixture.donor.add_follow_grant(collision).is_err());
        let mut exact_collision = fixture.donor.grants["restore-state"].grant.clone();
        exact_collision.grant_id = "follow-state".to_owned();
        assert!(fixture.donor.add_grant(exact_collision).is_err());
        let mut missing_root = serde_json::to_value(&fixture.request.request).unwrap();
        missing_root
            .as_object_mut()
            .unwrap()
            .remove("root_object_id");
        assert!(serde_json::from_value::<ConnectorStateExportRequest>(missing_root).is_err());
        assert!(fixture.recipient.validate_sync(&request).is_ok());
        let original = serde_json::to_value(&request).unwrap();
        for (pointer, replacement) in [
            ("/peer_node", serde_json::json!("other-donor")),
            ("/request/grant_id", serde_json::json!("restore-state")),
            ("/request/scope/zone_id", serde_json::json!("z:private")),
            ("/request/limits/max_objects", serde_json::json!(17)),
        ] {
            let mut changed = original.clone();
            *changed.pointer_mut(pointer).unwrap() = replacement;
            let changed: ConnectorStateSyncRequest = serde_json::from_value(changed).unwrap();
            assert!(
                fixture.recipient.validate_sync(&changed).is_err(),
                "{pointer}"
            );
        }
        assert_eq!(fixture.recipient.runtime.active(), 0);
    }

    #[test]
    fn follow_sync_freezes_discovered_root_and_advances_on_a_later_sync() {
        let mut fixture = fixture();
        let request = follow_request(&mut fixture);
        let next = next_follow_bundle(&fixture);
        let next_root = next.root_object_id;
        let source = Arc::clone(
            fixture.donor.stores[&(ConnectorStateTransferDirection::Export, scope())]
                .shared()
                .unwrap(),
        );
        let donor = &fixture.donor;
        let retained = run(fixture.recipient.sync_from_peer(
            &request,
            |wire| async move {
                let observed = donor
                    .discover_for_peer("recipient", &wire, || Ok(()))
                    .await?;
                source
                    .import_replica(next, limits().store_limits())
                    .await
                    .unwrap()
                    .unwrap();
                Ok(observed)
            },
            |wire| async move {
                donor
                    .export_transfer_for_peer("recipient", &wire, || Ok(()))
                    .await
            },
            || Ok(()),
        ))
        .unwrap();
        assert_eq!(
            retained.root_object_id,
            fixture.request.request.root_object_id
        );
        assert!(retained.replica_root_published && retained.replica_only);
        assert_eq!(
            run(fixture.replica.read_root()).unwrap().unwrap().0,
            retained.root_object_id
        );
        for advances in [true, false] {
            let retained = run(fixture.recipient.sync_from_peer(
                &request,
                |wire| async move { donor.discover_for_peer("recipient", &wire, || Ok(())).await },
                |wire| async move {
                    donor
                        .export_transfer_for_peer("recipient", &wire, || Ok(()))
                        .await
                },
                || Ok(()),
            ))
            .unwrap();
            assert_eq!(retained.root_object_id, next_root);
            assert_eq!(retained.replica_root_published, advances);
            assert!(retained.replica_only);
        }
        assert_eq!(
            run(fixture.replica.read_root()).unwrap().unwrap().0,
            next_root
        );
        assert_eq!(fixture.recipient.runtime.active(), 0);
        assert_eq!(fixture.donor.runtime.active(), 0);
    }

    #[test]
    fn follow_sync_rejects_mismatched_discovery_before_fetching_any_page() {
        let mut fixture = fixture();
        let request = follow_request(&mut fixture);
        let valid = ConnectorStateDiscoveryResponse {
            schema_version: CONNECTOR_STATE_DISCOVERY_SCHEMA_VERSION.to_owned(),
            request: request.request.clone(),
            root_object_id: fixture.request.request.root_object_id,
        };
        let original = serde_json::to_value(valid).unwrap();
        for (pointer, replacement) in [
            ("/schema_version", serde_json::json!("unrecognized")),
            ("/request/grant_id", serde_json::json!("another-grant")),
            ("/request/scope/zone_id", serde_json::json!("z:private")),
            ("/request/limits/max_objects", serde_json::json!(15)),
        ] {
            let mut response = original.clone();
            *response.pointer_mut(pointer).unwrap() = replacement;
            let wire = response.to_string();
            assert!(
                run(fixture.recipient.sync_from_peer(
                    &request,
                    |_| async { Ok(wire) },
                    |_| async { panic!("mismatched observation must not fetch pages") },
                    || Ok(()),
                ))
                .is_err(),
                "{pointer}"
            );
        }
        assert!(run(fixture.replica.read_root()).unwrap().is_none());
        assert_eq!(fixture.recipient.runtime.active(), 0);
    }

    #[test]
    fn follow_sync_rechecks_expiry_and_peer_continuity_after_discovery() {
        for expire_grant in [true, false] {
            let mut fixture = fixture();
            let request = follow_request(&mut fixture);
            let donor = &fixture.donor;
            let grant = &fixture.recipient.follow_grants["follow-state"];
            let revoked = AtomicBool::new(false);
            let revoked_ref = &revoked;
            let result = run(fixture.recipient.sync_from_peer(
                &request,
                |wire| async move {
                    let observed = donor
                        .discover_for_peer("recipient", &wire, || Ok(()))
                        .await?;
                    if expire_grant {
                        grant.expired.store(true, Ordering::Release);
                    } else {
                        revoked_ref.store(true, Ordering::Release);
                    }
                    Ok(observed)
                },
                |_| async { panic!("withdrawn authority must stop before paging") },
                || {
                    if revoked.load(Ordering::Acquire) {
                        Err(invalid("donor replaced"))
                    } else {
                        Ok(())
                    }
                },
            ));
            assert!(result.is_err());
            assert!(run(fixture.replica.read_root()).unwrap().is_none());
            assert_eq!(fixture.recipient.runtime.active(), 0);
        }
    }

    #[test]
    fn follow_sync_uses_one_budget_and_fences_revocation_before_publication() {
        let mut fixture = fixture();
        let request = follow_request(&mut fixture);
        assert!(
            run(fixture.recipient.sync_with_budget(
                &request,
                |_| async { panic!("exhausted budget must not discover") },
                |_| async { panic!("exhausted budget must not fetch pages") },
                || Ok(()),
                Instant::now(),
                Duration::ZERO,
            ))
            .is_err()
        );
        let donor = &fixture.donor;
        let grant = &fixture.recipient.follow_grants["follow-state"];
        assert!(
            run(fixture.recipient.sync_from_peer(
                &request,
                |wire| async move { donor.discover_for_peer("recipient", &wire, || Ok(())).await },
                |wire| async move {
                    let page = donor
                        .export_transfer_for_peer("recipient", &wire, || Ok(()))
                        .await?;
                    grant.expired.store(true, Ordering::Release);
                    Ok(page)
                },
                || Ok(()),
            ))
            .is_err()
        );
        assert!(run(fixture.replica.read_root()).unwrap().is_none());
        assert_eq!(fixture.recipient.runtime.active(), 0);
        assert_eq!(fixture.donor.runtime.active(), 0);
    }

    #[test]
    fn inspection_missing_root_is_read_only_and_does_not_contact_the_donor() {
        let fixture = fixture();
        let response = run(fixture.recipient.inspect_replica(&fixture.request)).unwrap();
        assert_eq!(
            response.status,
            ConnectorStateInspectionStatus::RootNotFound
        );
        assert_eq!((response.object_count, response.canonical_bytes), (0, 0));
        response.validate_for(&fixture.request).unwrap();
        assert!(response.replica_only);
        assert!(run(fixture.replica.read_root()).unwrap().is_none());
        assert_eq!(fixture.recipient.runtime.active(), 0);
        assert_eq!(fixture.donor.runtime.cache_builds_started(), 0);
    }

    #[test]
    fn inspection_revalidates_retained_history_without_a_publication_claim() {
        let fixture = fixture();
        let wire = export(&fixture);
        let retained = run(fixture
            .recipient
            .import_from_peer(&fixture.request, &wire, || Ok(())))
        .unwrap();
        for _ in 0..2 {
            let response = run(fixture.recipient.inspect_replica(&fixture.request)).unwrap();
            assert_eq!(response.status, ConnectorStateInspectionStatus::Verified);
            assert_eq!(response.object_count, retained.object_count);
            assert_eq!(response.canonical_bytes, retained.canonical_bytes);
            response.validate_for(&fixture.request).unwrap();
            let value = serde_json::to_value(&response).unwrap();
            for absent in [
                "bundle",
                "objects",
                "state_cbor",
                "current_root",
                "replica_root_published",
            ] {
                assert!(
                    value.get(absent).is_none(),
                    "unexpected claim or state field: {absent}"
                );
            }
            assert_eq!(
                run(fixture.replica.read_root()).unwrap().unwrap().0,
                retained.root_object_id
            );
            assert_eq!(fixture.recipient.runtime.active(), 0);
        }
    }

    #[test]
    fn inspection_incomplete_ancestry_is_an_error_not_a_missing_root_receipt() {
        let mut fixture = fixture();
        let response: ConnectorStateExportResponse =
            serde_json::from_str(&export(&fixture)).unwrap();
        let objects = Arc::new(MemoryObjectStore::new(MemoryObjectStoreConfig::default()));
        // Stage only the authenticated root. Its head is absent, as can happen
        // with damaged storage; presence of a root alone is not verification.
        let root = response
            .bundle
            .objects
            .into_iter()
            .find(|object| object.object_id == fixture.request.request.root_object_id)
            .unwrap();
        run(objects.put(root)).unwrap();
        fixture.recipient.stores.insert(
            (ConnectorStateTransferDirection::Import, scope()),
            RegisteredTransferStore::Shared(adapter(objects)),
        );
        let error = run(fixture.recipient.inspect_replica(&fixture.request)).unwrap_err();
        assert!(matches!(error, HostError::Unavailable(_)));
        assert_eq!(fixture.recipient.runtime.active(), 0);
    }

    #[test]
    fn inspection_requires_pinned_writers_even_for_locally_present_objects() {
        let mut fixture = fixture();
        let response: ConnectorStateExportResponse =
            serde_json::from_str(&export(&fixture)).unwrap();
        let objects = Arc::new(MemoryObjectStore::new(MemoryObjectStoreConfig::default()));
        for object in response.bundle.objects {
            run(objects.put(object)).unwrap();
        }
        let other = Ed25519SigningKey::from_bytes(&[0x6b; 32]).unwrap();
        let untrusted =
            FcpStoreConnectorStateStore::new(objects, key(), scope().connector_id, scope().zone_id)
                .with_trusted_writer_keys([other.verifying_key().to_bytes()]);
        fixture.recipient.stores.insert(
            (ConnectorStateTransferDirection::Import, scope()),
            RegisteredTransferStore::Shared(Arc::new(untrusted)),
        );
        let error = run(fixture.recipient.inspect_replica(&fixture.request)).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("state writer authentication failed")
        );
        assert_eq!(fixture.recipient.runtime.active(), 0);
    }

    #[test]
    fn inspection_checks_authority_before_exposing_presence_or_capacity() {
        let fixture = fixture();
        let first = fixture.recipient.runtime.admit("donor", limits()).unwrap();
        let second = fixture.recipient.runtime.admit("donor", limits()).unwrap();
        assert!(matches!(
            run(fixture.recipient.inspect_replica(&fixture.request)),
            Err(HostError::Unavailable(_))
        ));
        let mut wrong = fixture.request.clone();
        wrong.request.root_object_id = ObjectId::from_bytes([0xff; 32]);
        assert!(matches!(
            run(fixture.recipient.inspect_replica(&wrong)),
            Err(HostError::PreflightFailed(_))
        ));
        wrong = fixture.request.clone();
        wrong.peer_node = "other-peer".to_owned();
        assert!(matches!(
            run(fixture.recipient.inspect_replica(&wrong)),
            Err(HostError::PreflightFailed(_))
        ));
        assert!(
            run(fixture.donor.inspect_replica(&fixture.request)).is_err(),
            "an export-only registration is not a retained-replica read grant"
        );
        drop((first, second));
        fixture.recipient.grants["restore-state"]
            .expired
            .store(true, Ordering::Release);
        assert!(matches!(
            run(fixture.recipient.inspect_replica(&fixture.request)),
            Err(HostError::PreflightFailed(_))
        ));
        assert_eq!(fixture.recipient.runtime.active(), 0);
        assert!(run(fixture.replica.read_root()).unwrap().is_none());
    }

    #[test]
    fn ready_export_rechecks_transport_within_its_object_walk() {
        let fixture = fixture();
        let checks = AtomicUsize::new(0);
        let result =
            run(fixture
                .donor
                .export_for_peer("recipient", &fixture.request.request, || {
                    if checks.fetch_add(1, Ordering::SeqCst) >= 5 {
                        Err(HostError::PreflightFailed(
                            "fixture transport revoked".to_owned(),
                        ))
                    } else {
                        Ok(())
                    }
                }));
        // The former export performed only four transport checks, all outside
        // its ancestry walk, and would incorrectly return this export as allowed.
        assert!(matches!(result, Err(HostError::PreflightFailed(_))));
        assert!(checks.load(Ordering::SeqCst) >= 6);
        assert_eq!(fixture.donor.runtime.active(), 0);
        assert!(run(fixture.replica.read_root()).unwrap().is_none());
    }

    #[test]
    fn payload_heavy_inspection_preserves_receipt_and_independent_wire_budget() {
        let state = fcp_cbor::to_canonical_cbor(&vec![7u64; 4096]).unwrap();
        let fixture = fixture_with_state(state, limits());
        let wire = export(&fixture);
        let retained = run(fixture
            .recipient
            .import_from_peer(&fixture.request, &wire, || Ok(())))
        .unwrap();
        let mut request = fixture.request.clone();
        request.request.limits.max_objects = retained.object_count;
        request.request.limits.max_canonical_bytes = retained.canonical_bytes;
        request.request.limits.max_wire_bytes = 1;
        let inspected = run(fixture.recipient.inspect_replica(&request)).unwrap();
        inspected.validate_for(&request).unwrap();
        assert_eq!(inspected.status, ConnectorStateInspectionStatus::Verified);
        assert_eq!(inspected.object_count, retained.object_count);
        assert_eq!(inspected.canonical_bytes, retained.canonical_bytes);
        assert!(inspected.canonical_bytes > 4096);
        assert!(inspected.replica_only);
        let receipt = serde_json::to_value(&inspected).unwrap();
        for absent in ["bundle", "objects", "state_cbor", "current_root"] {
            assert!(receipt.get(absent).is_none());
        }
        assert_eq!(fixture.recipient.runtime.active(), 0);
    }

    #[test]
    fn successful_historical_pull_retains_exact_root_without_advancing_newer_state() {
        let fixture = fixture();
        let old_wire = export(&fixture);
        let old_response: ConnectorStateExportResponse = serde_json::from_str(&old_wire).unwrap();
        let old_state_object = old_response.bundle.objects[0].clone();
        let old_state: ConnectorStateObject = CanonicalSerializer::deserialize(
            &old_state_object.body,
            &FcpStoreConnectorStateStore::state_object_schema_id(),
        )
        .unwrap();
        let next_lease = ObjectId::from_bytes([0x18; 32]);
        let mut next_state = ConnectorStateObject {
            header: header(
                FcpStoreConnectorStateStore::state_object_schema_id(),
                vec![old_state_object.object_id, next_lease],
            ),
            prev: Some(old_state_object.object_id),
            seq: 1,
            lease_seq: 18,
            lease_object_id: next_lease,
            ..old_state
        };
        next_state.sign_with(&writer()).unwrap();
        let next_state_object = stored(&next_state.header, &next_state);
        let next_root = ConnectorStateRoot {
            header: header(
                FcpStoreConnectorStateStore::root_schema_id(),
                vec![next_state_object.object_id],
            ),
            connector_id: scope().connector_id,
            instance_id: None,
            zone_id: scope().zone_id,
            model: ConnectorStateModel::SingletonWriter,
            head: Some(next_state_object.object_id),
            state_schema_version: 1,
        };
        let next_root_object = stored(&next_root.header, &next_root);
        let next_root_id = next_root_object.object_id;
        let newer = ConnectorStateReplicaBundle {
            root_object_id: next_root_id,
            objects: vec![old_state_object, next_state_object, next_root_object],
        };
        run(fixture
            .replica
            .import_replica(newer, limits().store_limits()))
        .unwrap()
        .unwrap();
        // An ancestry bundle includes its state objects, not earlier root
        // envelopes. The requested historical root is therefore absent here.
        assert_eq!(
            run(fixture.recipient.inspect_replica(&fixture.request))
                .unwrap()
                .status,
            ConnectorStateInspectionStatus::RootNotFound,
        );
        let receipt = run(fixture
            .recipient
            .import_from_peer(&fixture.request, &old_wire, || Ok(())))
        .unwrap();
        assert_eq!(
            receipt.root_object_id,
            fixture.request.request.root_object_id
        );
        assert!(
            !receipt.replica_root_published,
            "historical retention must not advertise an advance"
        );
        assert!(receipt.replica_only);
        let inspected = run(fixture.recipient.inspect_replica(&fixture.request)).unwrap();
        assert_eq!(inspected.status, ConnectorStateInspectionStatus::Verified);
        assert_eq!(inspected.object_count, receipt.object_count);
        assert_eq!(inspected.canonical_bytes, receipt.canonical_bytes);
        assert_eq!(
            run(fixture.replica.read_root()).unwrap().unwrap().0,
            next_root_id
        );
        assert_eq!(
            run(fixture
                .replica
                .export_replica(receipt.root_object_id, limits().store_limits()))
            .unwrap(),
            old_response.bundle,
        );
    }

    #[test]
    fn inspection_enforces_exact_object_and_canonical_budgets_without_exporting_state() {
        let fixture = fixture();
        let wire = export(&fixture);
        let retained = run(fixture
            .recipient
            .import_from_peer(&fixture.request, &wire, || Ok(())))
        .unwrap();
        let mut exact = fixture.request.clone();
        exact.request.limits.max_objects = retained.object_count;
        exact.request.limits.max_canonical_bytes = retained.canonical_bytes;
        // No state export is serialized, so this transfer-payload bound is
        // not the bound on the small, separately capped inspection receipt.
        exact.request.limits.max_wire_bytes = 1;
        let receipt = run(fixture.recipient.inspect_replica(&exact)).unwrap();
        assert_eq!(receipt.status, ConnectorStateInspectionStatus::Verified);
        let mut too_small = exact.clone();
        too_small.request.limits.max_objects -= 1;
        assert!(run(fixture.recipient.inspect_replica(&too_small)).is_err());
        too_small = exact;
        too_small.request.limits.max_canonical_bytes -= 1;
        assert!(run(fixture.recipient.inspect_replica(&too_small)).is_err());
        assert_eq!(fixture.recipient.runtime.active(), 0);
        assert_eq!(
            run(fixture.replica.read_root()).unwrap().unwrap().0,
            retained.root_object_id
        );
    }

    #[test]
    fn inspection_receipt_binds_request_status_schema_and_resource_counts() {
        let fixture = fixture();
        let valid = run(fixture.recipient.inspect_replica(&fixture.request)).unwrap();
        let original = serde_json::to_value(&valid).unwrap();
        for (pointer, replacement) in [
            ("/schema_version", serde_json::json!("other")),
            ("/request/peer_node", serde_json::json!("other-peer")),
            (
                "/request/request/grant_id",
                serde_json::json!("other-grant"),
            ),
            (
                "/request/request/root_object_id",
                serde_json::json!("f".repeat(64)),
            ),
            (
                "/request/request/scope/zone_id",
                serde_json::json!("z:private"),
            ),
            ("/request/request/limits/max_objects", serde_json::json!(15)),
            ("/status", serde_json::json!("verified")),
            ("/object_count", serde_json::json!(1)),
            ("/canonical_bytes", serde_json::json!(1)),
            ("/replica_only", serde_json::json!(false)),
        ] {
            let mut changed = original.clone();
            *changed.pointer_mut(pointer).unwrap() = replacement;
            let changed: ConnectorStateInspectionResponse =
                serde_json::from_value(changed).unwrap();
            assert!(changed.validate_for(&fixture.request).is_err(), "{pointer}");
        }
        let mut unexpected = original;
        unexpected["raw_state"] = serde_json::json!("private");
        assert!(serde_json::from_value::<ConnectorStateInspectionResponse>(unexpected).is_err());
    }

    #[test]
    fn inspection_command_cannot_be_decoded_as_a_mutating_pull() {
        let fixture = fixture();
        let inspection = ConnectorStateInspectionRequest {
            inspect: fixture.request,
        };
        let wire = inspection.to_json().unwrap();
        assert_eq!(
            serde_json::from_str::<ConnectorStateInspectionRequest>(&wire).unwrap(),
            inspection
        );
        assert!(serde_json::from_str::<ConnectorStatePullRequest>(&wire).is_err());
        let mut changed = serde_json::to_value(&inspection).unwrap();
        changed["candidates"] = serde_json::json!([]);
        assert!(serde_json::from_value::<ConnectorStateInspectionRequest>(changed).is_err());
    }

    #[test]
    fn exact_root_transfer_populates_only_registered_replica_and_is_repeatable() {
        let fixture = fixture();
        assert!(run(fixture.replica.read_root()).unwrap().is_none());
        fixture.recipient.validate_pull(&fixture.request).unwrap();
        let wire = export(&fixture);
        let result = run(fixture
            .recipient
            .import_from_peer(&fixture.request, &wire, || Ok(())))
        .unwrap();
        assert_eq!(
            result.root_object_id,
            fixture.request.request.root_object_id
        );
        assert_eq!(result.peer_node, "donor");
        assert_eq!(result.object_count, 2);
        assert_eq!(result.wire_bytes, wire.len());
        assert!(result.canonical_bytes > 0);
        assert!(result.replica_only);
        assert!(result.replica_root_published);
        assert_eq!(
            run(fixture.replica.read_root()).unwrap().unwrap().0,
            result.root_object_id
        );
        let repeated = run(fixture
            .recipient
            .import_from_peer(&fixture.request, &wire, || Ok(())))
        .unwrap();
        assert!(!repeated.replica_root_published);
        assert!(repeated.replica_only);
    }

    #[test]
    fn exact_root_transfer_repairs_missing_local_ancestry_without_claiming_a_new_root() {
        let fixture = fixture();
        let wire = export(&fixture);
        let exported: ConnectorStateExportResponse = serde_json::from_str(&wire).unwrap();
        let objects = Arc::new(MemoryObjectStore::new(MemoryObjectStoreConfig::default()));
        let root = exported
            .bundle
            .objects
            .iter()
            .find(|object| object.object_id == exported.bundle.root_object_id)
            .unwrap();
        // Model an object-loss replica: its exact root remains, but the signed
        // state it points at is absent. No donor root may replace this evidence.
        run(objects.put(root.clone())).unwrap();
        let replica = adapter(objects);
        assert!(matches!(
            run(replica.read_root()),
            Err(ConnectorStateStoreError::MissingHead(_))
        ));
        let mut recipient = ConnectorStateReplicationService::new();
        recipient
            .register_store(
                ConnectorStateTransferDirection::Import,
                scope(),
                Arc::clone(&replica),
            )
            .unwrap();
        recipient
            .add_grant(fixture.recipient.grants["restore-state"].grant.clone())
            .unwrap();

        let repaired = run(recipient.import_from_peer(&fixture.request, &wire, || Ok(()))).unwrap();
        assert!(!repaired.replica_root_published);
        assert!(repaired.replica_only);
        assert_eq!(repaired.root_object_id, exported.bundle.root_object_id);
        assert_eq!(
            run(replica.export_replica(
                repaired.root_object_id,
                fixture.request.request.limits.store_limits(),
            ))
            .unwrap(),
            exported.bundle
        );
        let inspection = run(recipient.inspect_replica(&fixture.request)).unwrap();
        inspection.validate_for(&fixture.request).unwrap();
        assert_eq!(inspection.status, ConnectorStateInspectionStatus::Verified);
        assert_eq!(inspection.object_count, repaired.object_count);
        assert_eq!(recipient.runtime.active(), 0);
    }

    #[test]
    fn registration_requires_exact_identity_and_nonempty_writer_pins() {
        let objects = Arc::new(MemoryObjectStore::new(MemoryObjectStoreConfig::default()));
        let unpinned = FcpStoreConnectorStateStore::new(
            objects.clone(),
            key(),
            scope().connector_id,
            scope().zone_id,
        );
        let mut service = ConnectorStateReplicationService::new();
        assert!(
            service
                .register_store(
                    ConnectorStateTransferDirection::Export,
                    scope(),
                    Arc::new(unpinned.clone())
                )
                .is_err()
        );
        assert!(
            service
                .register_store(
                    ConnectorStateTransferDirection::Export,
                    scope(),
                    Arc::new(unpinned.with_trusted_writer_keys([]))
                )
                .is_err()
        );
        let mut other_scope = scope();
        other_scope.instance_id = Some(InstanceId::new());
        assert!(
            service
                .register_store(
                    ConnectorStateTransferDirection::Export,
                    other_scope,
                    adapter(objects.clone())
                )
                .is_err()
        );
        service
            .register_store(
                ConnectorStateTransferDirection::Export,
                scope(),
                adapter(objects.clone()),
            )
            .unwrap();
        assert!(
            service
                .register_store(
                    ConnectorStateTransferDirection::Export,
                    scope(),
                    adapter(objects)
                )
                .is_err()
        );
    }

    #[test]
    fn grants_deny_wrong_peer_direction_scope_root_and_wider_limits() {
        let fixture = fixture();
        let empty = ConnectorStateReplicationService::new();
        assert!(empty.validate_pull(&fixture.request).is_err());
        assert!(
            run(fixture
                .donor
                .export_for_peer("intruder", &fixture.request.request, || Ok(())))
            .is_err()
        );
        assert!(fixture.donor.validate_pull(&fixture.request).is_err());
        let original = serde_json::to_value(&fixture.request).unwrap();
        for (pointer, replacement) in [
            ("/peer_node", serde_json::json!("intruder")),
            ("/request/grant_id", serde_json::json!("unknown")),
            ("/request/scope/zone_id", serde_json::json!("z:private")),
            (
                "/request/scope/connector_id",
                serde_json::json!("github:request_response:v1"),
            ),
            ("/request/root_object_id", serde_json::json!("f".repeat(64))),
            ("/request/limits/max_objects", serde_json::json!(17)),
            (
                "/request/limits/max_canonical_bytes",
                serde_json::json!(64 * 1024 + 1),
            ),
            (
                "/request/limits/max_wire_bytes",
                serde_json::json!(128 * 1024 + 1),
            ),
        ] {
            let mut changed = original.clone();
            *changed.pointer_mut(pointer).unwrap() = replacement;
            let changed: ConnectorStatePullRequest = serde_json::from_value(changed).unwrap();
            assert!(
                fixture.recipient.validate_pull(&changed).is_err(),
                "{pointer}"
            );
        }
        let mut wrong_instance = fixture.request.clone();
        wrong_instance.request.scope.instance_id = Some(InstanceId::new());
        assert!(fixture.recipient.validate_pull(&wrong_instance).is_err());
        let mut narrower = fixture.request.clone();
        narrower.request.limits.max_objects = 2;
        fixture.recipient.validate_pull(&narrower).unwrap();
    }

    #[test]
    fn export_and_import_recheck_transport_authority_after_initial_admission() {
        let fixture = fixture();
        let calls = AtomicUsize::new(0);
        assert!(
            run(fixture
                .donor
                .export_for_peer("recipient", &fixture.request.request, || {
                    if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                        Ok(())
                    } else {
                        Err(invalid("peer revoked"))
                    }
                }))
            .is_err()
        );
        assert!(calls.load(Ordering::SeqCst) >= 2);
        let wire = export(&fixture);
        calls.store(0, Ordering::SeqCst);
        assert!(
            run(fixture
                .recipient
                .import_from_peer(&fixture.request, &wire, || {
                    if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                        Ok(())
                    } else {
                        Err(invalid("peer revoked"))
                    }
                }))
            .is_err()
        );
        assert!(calls.load(Ordering::SeqCst) >= 2);
        assert!(run(fixture.replica.read_root()).unwrap().is_none());
    }

    #[test]
    fn expired_grants_and_zero_or_excessive_budgets_fail_closed() {
        let mut fixture = fixture();
        fixture
            .recipient
            .grants
            .get_mut("restore-state")
            .unwrap()
            .grant
            .expires_at = Utc::now();
        assert!(fixture.recipient.validate_pull(&fixture.request).is_err());
        let mut grant = fixture.donor.grants["restore-state"].grant.clone();
        grant.expires_at = Utc::now();
        grant.grant_id = "expired".to_string();
        assert!(fixture.donor.add_grant(grant).is_err());
        for bad_limits in [
            ConnectorStateTransferLimits {
                max_objects: 0,
                ..limits()
            },
            ConnectorStateTransferLimits {
                max_objects: MAX_CONNECTOR_STATE_TRANSFER_OBJECTS + 1,
                ..limits()
            },
            ConnectorStateTransferLimits {
                max_canonical_bytes: 0,
                ..limits()
            },
            ConnectorStateTransferLimits {
                max_wire_bytes: MAX_CONNECTOR_STATE_TRANSFER_WIRE_BYTES + 1,
                ..limits()
            },
        ] {
            assert!(bad_limits.validate().is_err());
        }
    }

    #[test]
    fn wall_clock_rollback_cannot_extend_or_revive_transfer_authority() {
        let fixture = fixture();
        let registered = &fixture.recipient.grants["restore-state"];
        let earlier = Utc::now() - chrono::Duration::hours(2);
        assert!(registered.check_at(Utc::now(), Instant::now()).is_ok());
        assert!(registered.check_at(earlier, registered.deadline).is_err());
        assert!(registered.check_at(earlier, Instant::now()).is_err());

        let other = fixture.donor.grants.get("restore-state").unwrap();
        assert!(
            other
                .check_at(other.grant.expires_at, Instant::now())
                .is_err()
        );
        assert!(other.check_at(earlier, Instant::now()).is_err());
    }

    #[test]
    fn wire_and_canonical_limits_are_independent_and_enforced_before_import() {
        let fixture = fixture();
        let wire = export(&fixture);
        let mut request = fixture.request.clone();
        request.request.limits.max_wire_bytes = wire.len() - 1;
        assert!(
            run(fixture
                .recipient
                .import_from_peer(&request, &wire, || Ok(())))
            .is_err()
        );
        assert!(
            run(fixture
                .donor
                .export_for_peer("recipient", &request.request, || Ok(())))
            .is_err()
        );
        request.request.limits = limits();
        request.request.limits.max_canonical_bytes = 1;
        assert!(
            run(fixture
                .donor
                .export_for_peer("recipient", &request.request, || Ok(())))
            .is_err()
        );
        request.request.limits = limits();
        request.request.limits.max_objects = 1;
        assert!(
            run(fixture
                .donor
                .export_for_peer("recipient", &request.request, || Ok(())))
            .is_err()
        );
        assert!(run(fixture.replica.read_root()).unwrap().is_none());
    }

    #[test]
    fn mismatched_or_corrupted_replica_never_publishes_a_root() {
        let fixture = fixture();
        let wire = export(&fixture);
        let original: serde_json::Value = serde_json::from_str(&wire).unwrap();
        for (pointer, replacement) in [
            ("/schema_version", serde_json::json!("unknown")),
            ("/request/grant_id", serde_json::json!("other")),
            ("/request/scope/zone_id", serde_json::json!("z:private")),
            ("/bundle/root_object_id", serde_json::json!("f".repeat(64))),
            ("/bundle/objects/0/body", serde_json::json!([0])),
        ] {
            let mut changed = original.clone();
            *changed.pointer_mut(pointer).unwrap() = replacement;
            let changed = serde_json::to_string(&changed).unwrap();
            assert!(
                run(fixture
                    .recipient
                    .import_from_peer(&fixture.request, &changed, || Ok(())))
                .is_err(),
                "{pointer}"
            );
            assert!(run(fixture.replica.read_root()).unwrap().is_none());
        }
    }

    #[test]
    fn request_encoding_refuses_unknown_fields_and_oversized_input() {
        let fixture = fixture();
        let wire = fixture.request.request.to_json().unwrap();
        assert_eq!(
            ConnectorStateExportRequest::from_json(&wire).unwrap(),
            fixture.request.request
        );
        let mut value = serde_json::to_value(&fixture.request.request).unwrap();
        value["source_path"] = serde_json::json!("/operator-only/path");
        assert!(
            ConnectorStateExportRequest::from_json(&serde_json::to_string(&value).unwrap())
                .is_err()
        );
        assert!(
            ConnectorStateExportRequest::from_json(
                &" ".repeat(MAX_CONNECTOR_STATE_EXPORT_REQUEST_BYTES + 1)
            )
            .is_err()
        );
    }

    #[test]
    fn transfer_errors_never_echo_payloads_paths_or_untrusted_reasons() {
        let marker = "transfer-secret-body".repeat(256);
        let errors = [
            ConnectorStateStoreError::Serialization(
                fcp_cbor::SerializationError::DuplicateMapKey {
                    key_hex: marker.clone(),
                },
            ),
            ConnectorStateStoreError::InvalidStateCbor(
                fcp_cbor::SerializationError::DuplicateMapKey {
                    key_hex: marker.clone(),
                },
            ),
            ConnectorStateStoreError::InvalidStateSignature(marker.clone()),
            ConnectorStateStoreError::InvalidCrdtState {
                reason: marker.clone(),
            },
            ConnectorStateStoreError::InvalidReplica {
                reason: marker.clone(),
            },
            ConnectorStateStoreError::IdentityMismatch {
                field: "connector_id",
                expected: marker.clone(),
                got: marker.clone(),
            },
            ConnectorStateStoreError::UnexpectedSchema {
                kind: "state object",
                expected: marker.clone(),
                got: marker.clone(),
            },
            ConnectorStateStoreError::UntrustedWriterKey {
                writer_public_key: marker.clone(),
            },
            ConnectorStateStoreError::ObjectStore(fcp_store::ObjectStoreError::Io(format!(
                "/private/object-store/{marker}"
            ))),
        ];
        for error in errors {
            let public_error = state_transfer_error(error);
            let HostError::Unavailable(message) = public_error else {
                panic!("state-transfer error classification changed its HTTP error category");
            };
            assert!(message.starts_with("connector-state transfer failed: "));
            assert!(message.len() < 256);
            assert!(!message.contains("transfer-secret"));
            assert!(!message.contains("/private/object-store"));
        }
    }

    #[test]
    fn complete_export_and_import_share_per_service_admission() {
        let fixture = fixture();
        let first = fixture.donor.runtime.admit("recipient", limits()).unwrap();
        let second = fixture.donor.runtime.admit("recipient", limits()).unwrap();
        assert!(matches!(
            run(fixture
                .donor
                .export_for_peer("recipient", &fixture.request.request, || Ok(()))),
            Err(HostError::Unavailable(_))
        ));
        assert_eq!(fixture.donor.runtime.active(), 2);
        // Grant failure takes precedence over capacity: unknown callers do not
        // learn whether an authorized peer is currently consuming its budget.
        assert!(matches!(
            run(fixture
                .donor
                .export_for_peer("unknown", &fixture.request.request, || Ok(()))),
            Err(HostError::PreflightFailed(_))
        ));
        drop(first);
        let wire = export(&fixture);
        assert_eq!(fixture.donor.runtime.active(), 1);
        drop(second);

        let first = fixture.recipient.runtime.admit("donor", limits()).unwrap();
        let second = fixture.recipient.runtime.admit("donor", limits()).unwrap();
        assert!(matches!(
            run(fixture
                .recipient
                .import_from_peer(&fixture.request, &wire, || Ok(()))),
            Err(HostError::Unavailable(_))
        ));
        assert!(run(fixture.replica.read_root()).unwrap().is_none());
        drop(first);
        assert!(
            run(fixture
                .recipient
                .import_from_peer(&fixture.request, &wire, || Ok(())))
            .is_ok()
        );
        assert_eq!(fixture.recipient.runtime.active(), 1);
        drop(second);
        assert_eq!(fixture.recipient.runtime.active(), 0);
        assert_eq!(fixture.donor.runtime.active(), 0);
    }

    #[test]
    fn failed_import_releases_capacity_and_services_do_not_share_counters() {
        let fixture = fixture();
        let first = fixture.donor.runtime.admit("recipient", limits()).unwrap();
        let second = fixture.donor.runtime.admit("recipient", limits()).unwrap();
        for _ in 0..4 {
            assert!(
                run(fixture
                    .recipient
                    .import_from_peer(&fixture.request, "invalid", || Ok(())))
                .is_err()
            );
            assert_eq!(fixture.recipient.runtime.active(), 0);
        }
        assert_eq!(fixture.donor.runtime.active(), 2);
        assert!(run(fixture.replica.read_root()).unwrap().is_none());
        drop((first, second));
    }

    fn large_fixture() -> Fixture {
        // Canonical CBOR: {"n": <60,000-byte text>}. A real signed state,
        // not fabricated export bytes, forces more than one wire page.
        let mut state = vec![0xa1, 0x61, b'n', 0x79, 0xea, 0x60];
        state.resize(state.len() + 60_000, b'x');
        fixture_with_state(
            state,
            ConnectorStateTransferLimits {
                max_objects: 16,
                max_canonical_bytes: 256 * 1024,
                max_wire_bytes: 1024 * 1024,
            },
        )
    }

    fn first_page_request(request: &ConnectorStateExportRequest) -> String {
        serde_json::json!({
            "schema_version": "fcp.host.state-transfer-page.v1",
            "export": request,
            "offset": 0,
            "wire_digest": null,
        })
        .to_string()
    }

    #[test]
    fn paged_recovery_reuses_one_snapshot_and_one_import_reservation() {
        let fixture = large_fixture();
        let held = fixture
            .recipient
            .runtime
            .admit("donor", fixture.request.request.limits)
            .unwrap();
        let pages = AtomicUsize::new(0);
        let result = run(fixture.recipient.pull_paged_from_peer(
            &fixture.request,
            |request_json| {
                let (donor, recipient, pages) = (&fixture.donor, &fixture.recipient, &pages);
                async move {
                    assert_eq!(recipient.runtime.active(), 2);
                    pages.fetch_add(1, Ordering::SeqCst);
                    donor
                        .export_transfer_for_peer("recipient", &request_json, || Ok(()))
                        .await
                }
            },
            || Ok(()),
        ))
        .unwrap();
        assert!(pages.load(Ordering::SeqCst) > 1);
        assert!(result.wire_bytes > 48 * 1024);
        assert!(result.replica_root_published);
        assert_eq!(
            result.root_object_id,
            fixture.request.request.root_object_id
        );
        assert_eq!(
            run(fixture.replica.read_root()).unwrap().unwrap().0,
            result.root_object_id
        );
        assert_eq!(fixture.donor.runtime.cache_builds_started(), 1);
        assert_eq!(fixture.donor.runtime.active(), 0);
        assert_eq!(fixture.recipient.runtime.active(), 1);
        drop(held);
        assert_eq!(fixture.recipient.runtime.active(), 0);
    }

    #[test]
    fn parallel_paged_recovery_preserves_authentication_and_one_import_reservation() {
        let mut fixture = large_fixture();
        fixture.recipient = fixture.recipient.with_page_concurrency(2).unwrap();
        let held = fixture
            .recipient
            .runtime
            .admit("donor", fixture.request.request.limits)
            .unwrap();
        let pages = AtomicUsize::new(0);
        let result = run(fixture.recipient.pull_paged_from_peer(
            &fixture.request,
            |request_json| {
                let (donor, recipient, pages) = (&fixture.donor, &fixture.recipient, &pages);
                async move {
                    assert_eq!(recipient.runtime.active(), 2);
                    pages.fetch_add(1, Ordering::SeqCst);
                    donor
                        .export_transfer_for_peer("recipient", &request_json, || Ok(()))
                        .await
                }
            },
            || Ok(()),
        ))
        .unwrap();
        assert!(pages.load(Ordering::SeqCst) >= 3);
        assert!(result.replica_only);
        assert!(result.replica_root_published);
        assert_eq!(
            result.root_object_id,
            fixture.request.request.root_object_id
        );
        assert_eq!(
            run(fixture.replica.read_root()).unwrap().unwrap().0,
            result.root_object_id
        );
        assert_eq!(fixture.donor.runtime.cache_builds_started(), 1);
        assert_eq!(fixture.donor.runtime.active(), 0);
        assert_eq!(fixture.recipient.runtime.active(), 1);
        drop(held);
        assert_eq!(fixture.recipient.runtime.active(), 0);
    }

    #[test]
    fn parallel_paged_failure_never_imports_and_releases_the_assembly_reservation() {
        let mut fixture = large_fixture();
        fixture.recipient = fixture.recipient.with_page_concurrency(2).unwrap();
        let attempts = AtomicUsize::new(0);
        let result = run(fcp_async_core::time::timeout(
            std::time::Duration::from_secs(5),
            fixture.recipient.pull_paged_from_peer(
                &fixture.request,
                |request_json| {
                    let (donor, attempts) = (&fixture.donor, &attempts);
                    async move {
                        attempts.fetch_add(1, Ordering::SeqCst);
                        let page: serde_json::Value = serde_json::from_str(&request_json).unwrap();
                        let offset = page["offset"].as_u64().unwrap();
                        if offset == 48 * 1024 {
                            std::future::pending::<()>().await;
                        }
                        if offset == 2 * 48 * 1024 {
                            return Err(HostError::Unavailable(
                                "fixture later page failed".to_owned(),
                            ));
                        }
                        donor
                            .export_transfer_for_peer("recipient", &request_json, || Ok(()))
                            .await
                    }
                },
                || Ok(()),
            ),
        ))
        .expect("later-page failure must cancel the hung sibling");
        assert!(result.is_err());
        assert_eq!(
            attempts.load(Ordering::SeqCst),
            3,
            "no implicit retry or later window"
        );
        assert!(run(fixture.replica.read_root()).unwrap().is_none());
        assert_eq!(fixture.recipient.runtime.active(), 0);
        assert_eq!(fixture.donor.runtime.active(), 0);
    }

    #[test]
    fn parallel_pages_are_used_by_the_shared_multi_donor_download_boundary() {
        let mut fixture = large_fixture();
        fixture.recipient = fixture.recipient.with_page_concurrency(2).unwrap();
        let plan = crate::ConnectorStateRecoveryRequest {
            candidates: vec![fixture.request.clone()],
            attempt_timeout_ms: 5_000,
            total_timeout_ms: 10_000,
        };
        let pages = AtomicUsize::new(0);
        let result = run(fixture.recipient.recover_from_peers(
            &plan,
            |index, request_json| {
                assert_eq!(index, 0);
                let (donor, recipient, pages) = (&fixture.donor, &fixture.recipient, &pages);
                async move {
                    assert_eq!(recipient.runtime.active(), 1);
                    pages.fetch_add(1, Ordering::SeqCst);
                    donor
                        .export_transfer_for_peer("recipient", &request_json, || Ok(()))
                        .await
                }
            },
            |_| Ok(()),
        ))
        .unwrap();
        assert!(pages.load(Ordering::SeqCst) >= 3);
        assert_eq!(result.attempts.len(), 1);
        assert!(result.replica.replica_only);
        assert!(result.replica.replica_root_published);
        assert_eq!(
            result.replica.root_object_id,
            fixture.request.request.root_object_id
        );
        assert_eq!(fixture.recipient.runtime.active(), 0);
        assert_eq!(fixture.donor.runtime.active(), 0);
    }

    #[test]
    fn paged_capacity_refusal_precedes_fetch_and_preserves_the_replica() {
        let fixture = fixture();
        let first = fixture.recipient.runtime.admit("donor", limits()).unwrap();
        let second = fixture.recipient.runtime.admit("donor", limits()).unwrap();
        let result = run(fixture.recipient.pull_paged_from_peer(
            &fixture.request,
            |_| async { panic!("capacity refusal must precede network work") },
            || Ok(()),
        ));
        assert!(matches!(result, Err(HostError::Unavailable(_))));
        assert!(run(fixture.replica.read_root()).unwrap().is_none());
        assert_eq!(fixture.recipient.runtime.active(), 2);
        drop((first, second));
    }

    #[test]
    fn cancelling_a_paged_pull_releases_its_whole_assembly_reservation() {
        use std::future::Future;
        use std::task::{Context, Poll, Wake, Waker};
        struct Noop;
        impl Wake for Noop {
            fn wake(self: Arc<Self>) {}
        }
        let fixture = fixture();
        let mut future = Box::pin(fixture.recipient.pull_paged_from_peer(
            &fixture.request,
            |_| std::future::pending::<HostResult<String>>(),
            || Ok(()),
        ));
        let waker = Waker::from(Arc::new(Noop));
        assert!(matches!(
            future.as_mut().poll(&mut Context::from_waker(&waker)),
            Poll::Pending
        ));
        assert_eq!(fixture.recipient.runtime.active(), 1);
        drop(future);
        assert_eq!(fixture.recipient.runtime.active(), 0);
        assert!(run(fixture.replica.read_root()).unwrap().is_none());
    }

    #[test]
    fn failed_continuation_does_not_import_or_retain_a_reservation() {
        let fixture = large_fixture();
        let attempts = AtomicUsize::new(0);
        let result = run(fixture.recipient.pull_paged_from_peer(
            &fixture.request,
            |request_json| {
                let (donor, attempts) = (&fixture.donor, &attempts);
                async move {
                    if attempts.fetch_add(1, Ordering::SeqCst) == 1 {
                        return Err(HostError::Unavailable(
                            "fixture continuation failed".to_owned(),
                        ));
                    }
                    donor
                        .export_transfer_for_peer("recipient", &request_json, || Ok(()))
                        .await
                }
            },
            || Ok(()),
        ));
        assert!(result.is_err());
        assert_eq!(attempts.load(Ordering::SeqCst), 2, "no implicit retries");
        assert!(run(fixture.replica.read_root()).unwrap().is_none());
        assert_eq!(fixture.recipient.runtime.active(), 0);
        assert_eq!(fixture.donor.runtime.active(), 0);
        // A new caller-requested pull can reuse the immutable donor bytes;
        // the failed pull retained neither partial replica state nor authority.
        let result = run(fixture.recipient.pull_paged_from_peer(
            &fixture.request,
            |request_json| {
                let donor = &fixture.donor;
                async move {
                    donor
                        .export_transfer_for_peer("recipient", &request_json, || Ok(()))
                        .await
                }
            },
            || Ok(()),
        ))
        .unwrap();
        assert!(result.replica_root_published);
        assert_eq!(fixture.donor.runtime.cache_builds_started(), 1);
    }

    #[test]
    fn cached_pages_still_require_current_peer_and_grant_authority() {
        let mut fixture = fixture();
        let request = first_page_request(&fixture.request.request);
        let first = run(fixture
            .donor
            .export_transfer_for_peer("recipient", &request, || Ok(())))
        .unwrap();
        let again = run(fixture
            .donor
            .export_transfer_for_peer("recipient", &request, || Ok(())))
        .unwrap();
        assert_eq!(first, again);
        assert_eq!(fixture.donor.runtime.cache_builds_started(), 1);
        // Rejection AFTER a cache hit must still prevent disclosure.
        let checks = AtomicUsize::new(0);
        assert!(
            run(fixture
                .donor
                .export_transfer_for_peer("recipient", &request, || {
                    if checks.fetch_add(1, Ordering::SeqCst) == 0 {
                        Ok(())
                    } else {
                        Err(HostError::PreflightFailed(
                            "fixture peer revoked".to_owned(),
                        ))
                    }
                }))
            .is_err()
        );
        assert_eq!(checks.load(Ordering::SeqCst), 2);
        assert!(
            run(fixture
                .donor
                .export_transfer_for_peer("other-peer", &request, || Ok(())))
            .is_err()
        );
        fixture
            .donor
            .grants
            .get_mut("restore-state")
            .unwrap()
            .expired
            .store(true, Ordering::Release);
        assert!(
            run(fixture
                .donor
                .export_transfer_for_peer("recipient", &request, || Ok(())))
            .is_err()
        );
        assert_eq!(fixture.donor.runtime.cache_builds_started(), 1);
        assert_eq!(fixture.donor.runtime.active(), 0);
    }

    #[test]
    fn cached_export_never_satisfies_changed_limits_or_a_wrong_digest() {
        let fixture = large_fixture();
        let first = run(fixture.donor.export_transfer_for_peer(
            "recipient",
            &first_page_request(&fixture.request.request),
            || Ok(()),
        ))
        .unwrap();
        let mut continuation: serde_json::Value = serde_json::from_str(&first).unwrap();
        continuation["request"]["offset"] = serde_json::json!(48 * 1024);
        let digest = continuation["wire_digest"].as_str().unwrap();
        continuation["request"]["wire_digest"] = serde_json::json!(if digest == "0".repeat(64) {
            "1".repeat(64)
        } else {
            "0".repeat(64)
        });
        assert!(
            run(fixture.donor.export_transfer_for_peer(
                "recipient",
                &continuation["request"].to_string(),
                || Ok(()),
            ))
            .is_err()
        );
        let mut narrower = fixture.request.request.clone();
        narrower.limits.max_wire_bytes = 1;
        assert!(
            run(fixture.donor.export_transfer_for_peer(
                "recipient",
                &first_page_request(&narrower),
                || Ok(()),
            ))
            .is_err()
        );
        assert_eq!(fixture.donor.runtime.cache_builds_started(), 2);
        assert_eq!(fixture.donor.runtime.active(), 0);
        assert!(run(fixture.replica.read_root()).unwrap().is_none());
    }
}
