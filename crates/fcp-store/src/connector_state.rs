//! Connector-state persistence on top of the FCPS object store.
//!
//! The store treats mesh objects as canonical connector state. Local files can
//! cache these objects, but this module is the content-addressed storage seam
//! that host and SDK code can share as the mesh-native path lands.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ciborium::de::from_reader_with_recursion_limit;
use ciborium::value::Value as CborValue;
use fcp_async_core::channel::broadcast;
use fcp_cbor::{
    CanonicalSerializer, MAX_CANONICALIZATION_DEPTH, MAX_DESERIALIZATION_RECURSION_LIMIT, SchemaId,
    SerializationError,
};
use fcp_crypto::{Ed25519SigningKey, Ed25519VerifyingKey};
use fcp_prelude::{
    BackoffPolicy, ConnectorId, ConnectorStateAppendOutcome, ConnectorStateCanonicalStatus,
    ConnectorStateChange, ConnectorStateChangeKind, ConnectorStateChangeStream,
    ConnectorStateError, ConnectorStateModel, ConnectorStateObject, ConnectorStateRoot,
    ConnectorStateSnapshot, ConnectorStateStore, ConnectorStateWriteAuthorization, InstanceId,
    ObjectHeader, ObjectId, ObjectIdKey, RetentionClass, StorageMeta, StoredObject, ZoneId,
};
use futures_util::{lock::Mutex as AsyncMutex, stream};
use parking_lot::RwLock;
use semver::Version;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::object_store::retention_covers;
use crate::{ObjectStore, ObjectStoreError, SymbolStore};

/// Marker file name written by host-local connector-state cache directories.
///
/// The object store does not create cache directories, but keeping the marker
/// name here gives host adapters one canonical spelling when they expose the
/// cache-vs-canonical distinction to operators.
pub const CONNECTOR_STATE_CACHE_MARKER: &str = ".fcp-cache-only";

/// Tracing target for connector-state storage events.
pub const CONNECTOR_STATE_TRACING_TARGET: &str = "fcp.connector_state";
/// Structured event name emitted for connector-state reads.
pub const CONNECTOR_STATE_READ_EVENT: &str = "fcp.connector_state.read";
/// Structured event name emitted for connector-state writes.
pub const CONNECTOR_STATE_WRITE_EVENT: &str = "fcp.connector_state.write";
/// Structured event name emitted when connector-state root writes are retried.
pub const CONNECTOR_STATE_WRITE_RETRY_EVENT: &str = "fcp.connector_state.write.retry";
/// Structured event name emitted for connector-state snapshots.
pub const CONNECTOR_STATE_SNAPSHOT_EVENT: &str = "fcp.connector_state.snapshot";
/// Structured event name emitted for connector-state compaction.
pub const CONNECTOR_STATE_COMPACT_EVENT: &str = "fcp.connector_state.compact";
/// Structured event name reserved for host cache fall-through paths.
pub const CONNECTOR_STATE_FALL_THROUGH_EVENT: &str = "fcp.connector_state.fall_through";
/// Counter for connector-state writes by result.
pub const CONNECTOR_STATE_WRITES_TOTAL_METRIC: &str = "fcp_connector_state_writes_total";
/// Counter for host-local connector-state cache hits.
pub const CONNECTOR_STATE_CACHE_HITS_TOTAL_METRIC: &str = "fcp_connector_state_cache_hits_total";
/// Counter for cache misses falling through to canonical storage.
pub const CONNECTOR_STATE_FALL_THROUGH_TOTAL_METRIC: &str =
    "fcp_connector_state_fall_through_total";
/// Histogram for connector-state operation latency in seconds.
pub const CONNECTOR_STATE_LATENCY_SECONDS_METRIC: &str = "fcp_connector_state_latency_seconds";
const CONNECTOR_STATE_CHANGE_BUFFER_CAPACITY: usize = 1_024;
const DEFAULT_SNAPSHOT_EVERY_SECS: u64 = 24 * 60 * 60;
const MAX_CONNECTOR_STATE_CBOR_BYTES: usize = 1024 * 1024;
const MAX_REPLICA_PAYLOAD_REFERENCE_DEPTH: usize = 64;
const DEFAULT_CRDT_RECOVERY_LIMITS: ConnectorStateReplicaLimits = ConnectorStateReplicaLimits {
    max_objects: 65_536,
    max_bytes: 64 * 1024 * 1024,
};

/// Errors returned by [`FcpStoreConnectorStateStore`].
#[derive(Debug, Error)]
pub enum ConnectorStateStoreError {
    /// The verified append witness is outside its signed validity window.
    #[error("{0}")]
    AppendAuthorization(ConnectorStateError),

    /// Object store operation failed.
    #[error("object store error: {0}")]
    ObjectStore(#[from] ObjectStoreError),

    /// Canonical serialization failed.
    #[error("serialization error: {0}")]
    Serialization(#[from] SerializationError),

    /// Stored object used an unexpected schema.
    #[error("unexpected schema for {kind}: expected {expected}, got {got}")]
    UnexpectedSchema {
        /// Object kind being decoded.
        kind: &'static str,
        /// Expected schema.
        expected: String,
        /// Actual schema.
        got: String,
    },

    /// Decoded state belongs to a different identity than this store.
    #[error("connector state identity mismatch for {field}: expected {expected}, got {got}")]
    IdentityMismatch {
        /// Field that mismatched.
        field: &'static str,
        /// Expected value.
        expected: String,
        /// Actual value.
        got: String,
    },

    /// State-object header does not mirror its storage envelope.
    #[error("state object header does not match stored envelope")]
    HeaderBodyMismatch,

    /// Stored object id does not match the keyed content derivation.
    #[error("content-id mismatch: claimed {claimed}, computed {computed}")]
    ContentIdMismatch {
        /// Claimed object id.
        claimed: ObjectId,
        /// Computed object id.
        computed: ObjectId,
    },

    /// A state object omitted the lease object from its header refs.
    #[error("connector state object missing lease reference {0}")]
    MissingLeaseReference(ObjectId),

    /// A state object carries no canonical state bytes.
    #[error("connector state object has empty state_cbor")]
    EmptyStateCbor,

    /// A state object carries malformed or non-canonical CBOR state bytes.
    #[error("connector state object has invalid state_cbor: {0}")]
    InvalidStateCbor(SerializationError),

    /// A state object signature does not verify against the authorized writer.
    #[error("connector state object signature verification failed: {0}")]
    InvalidStateSignature(String),

    /// No configured snapshot signer can authenticate the covered state.
    #[error("connector state snapshot signing unavailable: {reason}")]
    SnapshotSigningUnavailable {
        /// Missing key or mismatch with the authenticated covered writer.
        reason: String,
    },

    /// A snapshot signature does not verify against the covered state writer.
    #[error("connector state snapshot signature verification failed: {0}")]
    InvalidSnapshotSignature(String),

    /// A snapshot does not contain the state declared by its covered head.
    #[error("connector state snapshot {field} does not match covered state {covers_head}")]
    SnapshotStateMismatch {
        /// Authenticated state object the snapshot claims to cover.
        covers_head: ObjectId,
        /// Projection field that differs from the covered state.
        field: &'static str,
    },

    /// The selected snapshot does not cover an ancestor of the exact root head.
    #[error(
        "connector state snapshot {snapshot_object_id} is not an ancestor of root {root_object_id}"
    )]
    SnapshotNotAncestor {
        /// Caller-selected root whose history must be recovered.
        root_object_id: ObjectId,
        /// Caller-selected snapshot that failed to join that history.
        snapshot_object_id: ObjectId,
    },

    /// Recovering the complete tail would exceed the caller's work budget.
    #[error("connector state snapshot replay exceeds tail limit {limit}")]
    ReplayLimitExceeded {
        /// Maximum number of state objects permitted after the snapshot.
        limit: usize,
    },

    /// A state object used a sequence number that does not follow the head.
    #[error("connector state sequence mismatch: expected {expected}, got {got}")]
    SequenceMismatch {
        /// Expected next sequence number.
        expected: u64,
        /// Incoming sequence number.
        got: u64,
    },

    /// A singleton writer's lease was superseded by the canonical head.
    #[error("connector state lease is stale: held {held_seq}, current {current_seq}")]
    StaleLease {
        /// Fencing token carried by the incoming state object.
        held_seq: u64,
        /// Fencing token on the canonical head.
        current_seq: u64,
    },

    /// A different singleton writer reused the preceding writer's fencing token.
    #[error("connector state writer change requires a strictly newer lease than {lease_seq}")]
    WriterLeaseReuse {
        /// Fencing token that cannot be shared by two distinct writer keys.
        lease_seq: u64,
    },

    /// Committed roots have incomparable authenticated heads without a signed merge.
    #[error(
        "connector state fork detected: roots {root_a} and {root_b} have incompatible heads {head_a} and {head_b}"
    )]
    ForkDetected {
        /// First conflicting committed root.
        root_a: ObjectId,
        /// Second conflicting committed root.
        root_b: ObjectId,
        /// Authenticated head referenced by the first root.
        head_a: Box<ObjectId>,
        /// Authenticated head referenced by the second root.
        head_b: Box<ObjectId>,
    },

    /// The root points at an object that cannot be loaded.
    #[error("connector state root references missing state object {0}")]
    MissingHead(ObjectId),

    /// Sequence increment overflowed.
    #[error("connector state sequence overflow at {0}")]
    SequenceOverflow(u64),

    /// The canonical state chain loops back to an already visited object.
    #[error("connector state chain contains a cycle at {0}")]
    ChainCycle(ObjectId),

    /// A state object was signed by a writer key outside the trusted set.
    #[error("connector state writer key {writer_public_key} is not in the trusted writer set")]
    UntrustedWriterKey {
        /// Hex-encoded writer public key embedded in the rejected object.
        writer_public_key: String,
    },

    /// A replica exceeds its caller-supplied object count budget.
    #[error("connector state replica exceeds object limit {limit}")]
    ReplicaObjectLimitExceeded {
        /// Maximum number of objects, including the root.
        limit: usize,
    },

    /// A replica exceeds its caller-supplied canonical object byte budget.
    #[error("connector state replica exceeds canonical byte limit {limit}")]
    ReplicaByteLimitExceeded {
        /// Maximum sum of canonical object lengths.
        limit: usize,
    },

    /// A replica does not contain one complete singleton history and its payload closure.
    #[error("invalid connector state replica: {reason}")]
    InvalidReplica {
        /// Structural violation detected before publication.
        reason: String,
    },

    /// An existing content-addressed object has different bytes.
    #[error("stored object {object_id} conflicts with connector state replica")]
    ReplicaObjectConflict {
        /// Content-addressed object whose stored bytes differ.
        object_id: ObjectId,
    },

    /// A CRDT payload or merge would discard authenticated concurrent state.
    #[error("invalid connector CRDT state: {reason}")]
    InvalidCrdtState {
        /// Structural or convergence violation; never includes state values.
        reason: String,
    },
}

type Result<T> = std::result::Result<T, ConnectorStateStoreError>;

/// Caller-supplied bounds for one complete connector-state replica.
///
/// The object budget includes the root, states, and referenced payloads.
/// The byte budget is the exact sum of
/// [`StoredObject::canonical_bytes`] lengths, including every object header
/// and body. Transport framing and the serialized bundle envelope are not
/// included; network callers must also bound received message bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectorStateReplicaLimits {
    /// Maximum number of state objects, referenced payloads, and the single root.
    pub max_objects: usize,
    /// Maximum sum of canonical object lengths in bytes.
    pub max_bytes: usize,
}

/// A complete authenticated join of the locally committed CRDT branches.
///
/// This is a proposal, not a signed state object or proof of mesh-wide freshness.
/// A writer creates a state with `prev = parent`, `seq = parent_seq + 1`, includes
/// `required_refs` in its signed header, and uses `state_cbor` as the starting
/// point for its next CRDT update. It then signs and submits the object through
/// [`ConnectorStateStore::append_object`], which rechecks every branch under the
/// append gate. A concurrent change can therefore refuse this proposal without
/// losing any committed branch. No private writer key is entrusted to storage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectorStateCrdtMerge {
    /// CRDT algebra shared by all authenticated source roots.
    pub crdt_type: fcp_core::CrdtType,
    /// Schema version shared by the source roots.
    pub state_schema_version: u32,
    /// Deterministic highest-sequence parent for the signed merge object.
    pub parent: ObjectId,
    /// Sequence of `parent`; the writer must check addition for overflow.
    pub parent_seq: u64,
    /// Concurrent heads not already reachable from `parent`.
    pub required_refs: Vec<ObjectId>,
    /// Canonical merged CRDT payload, including observed-remove tombstones.
    pub state_cbor: Vec<u8>,
}

struct CrdtRecovery {
    states: HashMap<ObjectId, ConnectorStateObject>,
    heads: Vec<ObjectId>,
    merge: Option<ConnectorStateCrdtMerge>,
}

impl CrdtRecovery {
    fn reachable_from(&self, head: ObjectId) -> HashSet<ObjectId> {
        let mut visited = HashSet::new();
        let mut pending = vec![head];
        while let Some(object_id) = pending.pop() {
            if !visited.insert(object_id) {
                continue;
            }
            if let Some(state) = self.states.get(&object_id) {
                pending.extend(state.prev);
                pending.extend(
                    state
                        .header
                        .refs
                        .iter()
                        .copied()
                        .filter(|id| *id != state.lease_object_id && self.states.contains_key(id)),
                );
            }
        }
        visited
    }
}

/// One immutable singleton root, its signed ancestry, and referenced payloads.
///
/// Payloads are exported first, followed by states in ascending sequence order
/// and the root last. Only authenticated state-header refs seed the transitive
/// payload closure; unsigned root refs cannot authorize more objects. Every
/// payload stays in the same zone and is verified by its keyed content ID;
/// its body remains opaque, including when encrypted. Shared payloads occur once.
/// Reference paths are limited to 64 payload objects, with cycles rejected.
///
/// Import accepts any order, but rejects duplicate IDs, missing dependencies,
/// foreign refs, and unrelated objects. State lease refs are excluded, as are
/// snapshots and other canonical histories: this bundle grants neither append
/// authority nor proof that a lease is currently valid.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectorStateReplicaBundle {
    /// Exact content-addressed root being transferred.
    pub root_object_id: ObjectId,
    /// One root, all states back to sequence zero, and their complete payload closure.
    pub objects: Vec<StoredObject>,
}

/// Selected singleton root and its authenticated state tip from one bounded catalog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectorStateReplicaHead {
    /// Exact content-addressed root, including its scope and model.
    pub root_object_id: ObjectId,
    /// Signed state object and sequence. An empty root has no tip, unlike genesis.
    pub tip: Option<(ObjectId, u64)>,
}

/// A verified, exact-root inspection without retained state bodies.
///
/// Counts include the root, authenticated singleton history, and payload closure.
/// Canonical bytes exclude JSON/transport framing and are measured by the same
/// budget as [`FcpStoreConnectorStateStore::export_replica_checked`]. This is
/// neither a current-head assertion nor proof of mesh-wide replica attainment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectorStateReplicaInspection {
    /// Exact immutable root selected by the caller.
    pub root_object_id: ObjectId,
    /// Number of validated state objects, payload objects, and the single root.
    pub object_count: usize,
    /// Sum of canonical object-envelope lengths, including headers and bodies.
    pub canonical_bytes: usize,
}

struct ReplicaBudget {
    limits: ConnectorStateReplicaLimits,
    objects: usize,
    bytes: usize,
}

impl ReplicaBudget {
    const fn new(limits: ConnectorStateReplicaLimits) -> Self {
        Self {
            limits,
            objects: 0,
            bytes: 0,
        }
    }

    fn check_next_object(&self) -> Result<()> {
        if self.objects >= self.limits.max_objects {
            return Err(ConnectorStateStoreError::ReplicaObjectLimitExceeded {
                limit: self.limits.max_objects,
            });
        }
        Ok(())
    }

    fn charge(&mut self, object: &StoredObject) -> Result<()> {
        self.check_next_object()?;
        let too_large = || ConnectorStateStoreError::ReplicaByteLimitExceeded {
            limit: self.limits.max_bytes,
        };
        // Reject an oversized body before allocating its canonical envelope.
        if object.body.len() > self.limits.max_bytes.saturating_sub(self.bytes) {
            return Err(too_large());
        }
        let object_bytes = StoredObject::canonical_bytes(&object.header, &object.body)?.len();
        let bytes = self.bytes.checked_add(object_bytes).ok_or_else(too_large)?;
        if bytes > self.limits.max_bytes {
            return Err(too_large());
        }
        self.bytes = bytes;
        self.objects += 1;
        Ok(())
    }
}

struct ValidatedReplica {
    root: ConnectorStateRoot,
    root_object: StoredObject,
    payloads: Vec<StoredObject>,
    states: Vec<StoredObject>,
    head_seq: Option<u64>,
}

struct ReplicaPayloadFrame {
    object_id: Option<ObjectId>,
    references: std::vec::IntoIter<ObjectId>,
    max_child_height: usize,
}

// An iterative DFS shared by export/inspection and import. It retains IDs and
// reference lists, never payload bodies. Completed subtree heights prevent a
// shared node first visited on a short path from hiding a later over-deep path.
struct ReplicaPayloadWalk {
    ancestry: HashSet<ObjectId>,
    leases: HashSet<ObjectId>,
    active: HashSet<ObjectId>,
    completed: HashMap<ObjectId, usize>,
    frames: Vec<ReplicaPayloadFrame>,
}

impl ReplicaPayloadWalk {
    fn new(
        references: Vec<ObjectId>,
        ancestry: HashSet<ObjectId>,
        leases: HashSet<ObjectId>,
    ) -> Self {
        Self {
            ancestry,
            leases,
            active: HashSet::new(),
            completed: HashMap::new(),
            frames: vec![ReplicaPayloadFrame {
                object_id: None,
                references: references.into_iter(),
                max_child_height: 0,
            }],
        }
    }

    fn next(&mut self) -> Result<Option<ObjectId>> {
        loop {
            let depth = self.frames.len();
            let Some(frame) = self.frames.last_mut() else {
                return Ok(None);
            };
            if let Some(object_id) = frame.references.next() {
                if self.ancestry.contains(&object_id) {
                    continue;
                }
                if self.leases.contains(&object_id) {
                    return Err(ConnectorStateStoreError::InvalidReplica {
                        reason: format!("payload reference reaches excluded lease {object_id}"),
                    });
                }
                if self.active.contains(&object_id) {
                    return Err(ConnectorStateStoreError::InvalidReplica {
                        reason: format!("payload reference cycle at {object_id}"),
                    });
                }
                if let Some(height) = self.completed.get(&object_id) {
                    if depth - 1 + *height > MAX_REPLICA_PAYLOAD_REFERENCE_DEPTH {
                        return Err(Self::depth_error());
                    }
                    frame.max_child_height = frame.max_child_height.max(*height);
                    continue;
                }
                if depth > MAX_REPLICA_PAYLOAD_REFERENCE_DEPTH {
                    return Err(Self::depth_error());
                }
                self.active.insert(object_id);
                return Ok(Some(object_id));
            }

            let frame = self.frames.pop().expect("frame was present");
            if let Some(object_id) = frame.object_id {
                let height = frame.max_child_height + 1;
                self.active.remove(&object_id);
                self.completed.insert(object_id, height);
                if let Some(parent) = self.frames.last_mut() {
                    parent.max_child_height = parent.max_child_height.max(height);
                }
            }
        }
    }

    fn descend(&mut self, object_id: ObjectId, references: Vec<ObjectId>) {
        self.frames.push(ReplicaPayloadFrame {
            object_id: Some(object_id),
            references: references.into_iter(),
            max_child_height: 0,
        });
    }

    fn depth_error() -> ConnectorStateStoreError {
        ConnectorStateStoreError::InvalidReplica {
            reason: format!(
                "payload reference path exceeds depth limit {MAX_REPLICA_PAYLOAD_REFERENCE_DEPTH}"
            ),
        }
    }
}

#[derive(Debug, Clone)]
struct CachedConnectorStateRoot {
    generation: u64,
    object_id: ObjectId,
    root: ConnectorStateRoot,
}

/// Canonical connector-state evidence collected immediately before yielding
/// a singleton-writer lease.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConnectorStateLeaseYieldFlush {
    /// Connector represented by this flush barrier.
    pub connector_id: ConnectorId,
    /// Optional connector instance represented by the root.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub instance_id: Option<InstanceId>,
    /// Zone that owns the canonical state.
    pub zone_id: ZoneId,
    /// Content-addressed root object that was verified, if one exists.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub root_object_id: Option<ObjectId>,
    /// Current canonical state-object head, if one exists.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub head_object_id: Option<ObjectId>,
    /// Last committed canonical sequence number.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_canonical_seq: Option<u64>,
    /// Fencing token on the canonical head.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lease_seq: Option<u64>,
    /// Lease object authorizing the canonical head.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lease_object_id: Option<ObjectId>,
}

impl ConnectorStateLeaseYieldFlush {
    #[must_use]
    fn missing(store: &FcpStoreConnectorStateStore) -> Self {
        Self {
            connector_id: store.connector_id.clone(),
            instance_id: store.instance_id.clone(),
            zone_id: store.zone_id.clone(),
            root_object_id: None,
            head_object_id: None,
            last_canonical_seq: None,
            lease_seq: None,
            lease_object_id: None,
        }
    }
}

/// An authenticated snapshot and the complete state tail to one exact root.
///
/// Instances are produced by [`FcpStoreConnectorStateStore::replay_from_snapshot`].
/// The snapshot's covered state is retained separately because its signed writer
/// identity authenticates the snapshot. Tail entries are in ascending sequence
/// order and exclude that covered state.
///
/// This proves the selected history, not that its root is the latest root.
/// Selecting sufficiently fresh, trusted anchor IDs remains the caller's job.
#[derive(Debug, Clone)]
pub struct ConnectorStateReplay {
    root_object_id: ObjectId,
    root: ConnectorStateRoot,
    snapshot_object_id: ObjectId,
    snapshot: ConnectorStateSnapshot,
    covered_state: ConnectorStateObject,
    tail: Vec<(ObjectId, ConnectorStateObject)>,
}

impl ConnectorStateReplay {
    /// Exact root object requested by the caller.
    #[must_use]
    pub const fn root_object_id(&self) -> ObjectId {
        self.root_object_id
    }

    /// Verified root envelope and connector identity.
    #[must_use]
    pub const fn root(&self) -> &ConnectorStateRoot {
        &self.root
    }

    /// Exact snapshot object requested by the caller.
    #[must_use]
    pub const fn snapshot_object_id(&self) -> ObjectId {
        self.snapshot_object_id
    }

    /// Independently signed snapshot with its covered-state projection checked.
    #[must_use]
    pub const fn snapshot(&self) -> &ConnectorStateSnapshot {
        &self.snapshot
    }

    /// Authenticated boundary state; its predecessor need not remain available.
    #[must_use]
    pub const fn covered_head(&self) -> (ObjectId, &ConnectorStateObject) {
        (self.snapshot.covers_head, &self.covered_state)
    }

    /// Complete ascending tail after the snapshot, ending at the requested root.
    #[must_use]
    pub const fn tail(&self) -> &[(ObjectId, ConnectorStateObject)] {
        self.tail.as_slice()
    }

    /// Authenticated state at the requested root, including a snapshot-only root.
    #[must_use]
    pub fn head(&self) -> (ObjectId, &ConnectorStateObject) {
        self.tail.last().map_or_else(
            || self.covered_head(),
            |(object_id, state)| (*object_id, state),
        )
    }

    /// Consume the replay and return the state at the requested root.
    #[must_use]
    pub fn into_head(mut self) -> (ObjectId, ConnectorStateObject) {
        self.tail
            .pop()
            .unwrap_or((self.snapshot.covers_head, self.covered_state))
    }
}

/// Connector-state store backed by an [`ObjectStore`].
#[derive(Clone)]
pub struct FcpStoreConnectorStateStore {
    object_store: Arc<dyn ObjectStore>,
    object_id_key: ObjectIdKey,
    connector_id: ConnectorId,
    zone_id: ZoneId,
    instance_id: Option<InstanceId>,
    state_model: ConnectorStateModel,
    retention: RetentionClass,
    snapshot_every_entries: u64,
    snapshot_every_secs: u64,
    state_object_write_retry_policy: BackoffPolicy,
    root_write_retry_policy: BackoffPolicy,
    crdt_recovery_limits: ConnectorStateReplicaLimits,
    change_bus: Arc<ConnectorStateChangeBus>,
    root_cache: Arc<RwLock<Option<CachedConnectorStateRoot>>>,
    trusted_writer_keys: Option<Arc<HashSet<[u8; 32]>>>,
    snapshot_signing_key: Option<Arc<Ed25519SigningKey>>,
}

impl FcpStoreConnectorStateStore {
    /// Create a connector-state store for one connector+zone identity.
    #[must_use]
    pub fn new(
        object_store: Arc<dyn ObjectStore>,
        object_id_key: ObjectIdKey,
        connector_id: ConnectorId,
        zone_id: ZoneId,
    ) -> Self {
        let change_bus = shared_change_bus(&object_store, &connector_id, &zone_id, None);
        Self {
            object_store,
            object_id_key,
            connector_id,
            zone_id,
            instance_id: None,
            state_model: ConnectorStateModel::SingletonWriter,
            retention: RetentionClass::Pinned,
            snapshot_every_entries: 1_000,
            snapshot_every_secs: DEFAULT_SNAPSHOT_EVERY_SECS,
            state_object_write_retry_policy: BackoffPolicy::new(
                0,
                Duration::ZERO,
                Duration::ZERO,
                1.0,
            ),
            root_write_retry_policy: BackoffPolicy::new(0, Duration::ZERO, Duration::ZERO, 1.0),
            crdt_recovery_limits: DEFAULT_CRDT_RECOVERY_LIMITS,
            change_bus,
            root_cache: Arc::new(RwLock::new(None)),
            trusted_writer_keys: None,
            snapshot_signing_key: None,
        }
    }

    /// Pin the writer public keys trusted on the canonical read path.
    ///
    /// The append boundary already binds each incoming state object's
    /// `writer_public_key` to a verified [`ConnectorStateWriteAuthorization`],
    /// but stored objects are otherwise verified only against their own
    /// embedded writer key. The keyed content-id blocks non-members, yet a
    /// zone member holding the shared [`ObjectIdKey`] could plant a
    /// self-signed chain for this connector and have it selected canonical.
    /// With a pin configured, every state object loaded on the read path must
    /// carry a writer key from this set; anything else fails closed with
    /// [`ConnectorStateStoreError::UntrustedWriterKey`]. Append authorizations
    /// whose writer key is outside the pin are refused at write time.
    #[must_use]
    pub fn with_trusted_writer_keys<I>(mut self, keys: I) -> Self
    where
        I: IntoIterator<Item = [u8; 32]>,
    {
        self.trusted_writer_keys = Some(Arc::new(keys.into_iter().collect()));
        // A cloned adapter may already share a root accepted under different
        // writer trust. Revalidate under this policy without clearing its peers.
        self.root_cache = Arc::new(RwLock::new(None));
        self
    }

    /// Whether canonical reads require at least one explicitly trusted writer.
    ///
    /// Network replication must not treat a self-signed chain or possession of
    /// the zone's object-ID key as writer authority.
    #[must_use]
    pub fn has_trusted_writer_keys(&self) -> bool {
        self.trusted_writer_keys
            .as_ref()
            .is_some_and(|keys| !keys.is_empty())
    }

    /// Connector identity bound to every canonical object in this adapter.
    #[must_use]
    pub const fn connector_id(&self) -> &ConnectorId {
        &self.connector_id
    }

    /// Zone identity bound to every canonical object in this adapter.
    #[must_use]
    pub const fn zone_id(&self) -> &ZoneId {
        &self.zone_id
    }

    /// Optional connector-instance identity bound to this adapter.
    #[must_use]
    pub const fn instance_id(&self) -> Option<&InstanceId> {
        self.instance_id.as_ref()
    }

    /// Supply the private key used to sign canonical snapshots.
    ///
    /// The key must match the authenticated covered state writer and any
    /// configured writer pin. This does not grant append authorization.
    /// Readers need only the verified covered state, not this private key.
    ///
    /// Without a matching key, explicit snapshots return
    /// [`ConnectorStateStoreError::SnapshotSigningUnavailable`]. Automatic
    /// snapshots are skipped with a warning after the append has committed;
    /// a state-object signature is never reused as a snapshot signature.
    #[must_use]
    pub fn with_snapshot_signing_key(mut self, signing_key: Arc<Ed25519SigningKey>) -> Self {
        self.snapshot_signing_key = Some(signing_key);
        self
    }

    /// Scope the store to one connector instance.
    #[must_use]
    pub fn with_instance_id(mut self, instance_id: InstanceId) -> Self {
        self.instance_id = Some(instance_id);
        self.change_bus = shared_change_bus(
            &self.object_store,
            &self.connector_id,
            &self.zone_id,
            self.instance_id.as_ref(),
        );
        self.root_cache = Arc::new(RwLock::new(None));
        self
    }

    /// Configure the state model used when append creates or advances a root.
    #[must_use]
    pub const fn with_state_model(mut self, state_model: ConnectorStateModel) -> Self {
        self.state_model = state_model;
        self
    }

    /// Bound the unique objects authenticated during CRDT recovery.
    ///
    /// The defaults are 65,536 objects and 64 MiB of canonical envelope bytes.
    /// Reads and append admission fail instead of returning a partial join when
    /// either limit is exceeded. Direct references are authenticated before their
    /// schema is classified, so an absent historical root cannot hide a merge
    /// source. Opaque application payloads count toward the budget but are not
    /// merged or traversed.
    #[must_use]
    pub fn with_crdt_recovery_limits(mut self, limits: ConnectorStateReplicaLimits) -> Self {
        self.crdt_recovery_limits = limits;
        self.root_cache = Arc::new(RwLock::new(None));
        self
    }

    /// Override retention for newly stored root/state/snapshot objects.
    #[must_use]
    pub const fn with_retention(mut self, retention: RetentionClass) -> Self {
        self.retention = retention;
        self
    }

    /// Emit a snapshot every N committed state objects.
    ///
    /// Zero disables count-based snapshots but leaves the elapsed-time policy unchanged.
    #[must_use]
    pub const fn with_snapshot_every_entries(mut self, snapshot_every_entries: u64) -> Self {
        self.snapshot_every_entries = snapshot_every_entries;
        self
    }

    /// Emit a snapshot when the latest snapshot is older than N seconds.
    ///
    /// Zero disables elapsed-time snapshots but leaves the count-based policy unchanged.
    #[must_use]
    pub const fn with_snapshot_every_secs(mut self, snapshot_every_secs: u64) -> Self {
        self.snapshot_every_secs = snapshot_every_secs;
        self
    }

    /// Configure retries for transient canonical state-object writes.
    ///
    /// The default policy has zero retries so fail-closed storage errors stay
    /// bounded for hot-path callers. Hosts that can tolerate a short bounded
    /// retry window can opt in when the backing mesh/object store may recover
    /// quickly after a transient I/O outage before the root is written.
    #[must_use]
    pub const fn with_state_object_write_retry_policy(mut self, policy: BackoffPolicy) -> Self {
        self.state_object_write_retry_policy = policy;
        self
    }

    /// Configure retries for transient canonical root writes.
    ///
    /// The default policy has zero retries so fail-closed storage errors stay
    /// bounded for hot-path callers. Hosts that can tolerate a short bounded
    /// retry window can opt in when the backing mesh/object store may recover
    /// quickly after a transient I/O outage.
    #[must_use]
    pub const fn with_root_write_retry_policy(mut self, policy: BackoffPolicy) -> Self {
        self.root_write_retry_policy = policy;
        self
    }

    /// Schema used for canonical state-root objects.
    #[must_use]
    pub fn root_schema_id() -> SchemaId {
        SchemaId::new("fcp.connector_state", "state_root", Version::new(1, 0, 0))
    }

    /// Schema used for canonical state-chain objects.
    #[must_use]
    pub fn state_object_schema_id() -> SchemaId {
        SchemaId::new("fcp.connector_state", "state_object", Version::new(1, 0, 0))
    }

    /// Schema used for canonical state snapshots.
    #[must_use]
    pub fn snapshot_schema_id() -> SchemaId {
        SchemaId::new(
            "fcp.connector_state",
            "state_snapshot",
            Version::new(1, 0, 0),
        )
    }

    /// Return the latest state root for this connector, if present.
    ///
    /// # Errors
    /// Returns an error if a matching root object is malformed, its history
    /// fails authentication or sequence/fencing validation, or committed
    /// singleton roots describe incomparable histories.
    pub async fn read_root(&self) -> Result<Option<(ObjectId, ConnectorStateRoot)>> {
        let started = Instant::now();
        let result = self.read_root_inner().await;
        let telemetry_result = match &result {
            Ok(Some(_)) => "hit",
            Ok(None) => "miss",
            Err(_) => "error",
        };
        self.record_read_cache_telemetry("read", telemetry_result);
        self.record_operation_telemetry(
            CONNECTOR_STATE_READ_EVENT,
            "read",
            telemetry_result,
            started,
        );
        result
    }

    /// Discover one complete, authenticated singleton root with bounded work.
    ///
    /// Unlike [`Self::read_root`], this always inspects a fresh bounded catalog
    /// and never trusts or updates the canonical-root cache. Every object in the
    /// donor zone, including older roots and unrelated objects, counts against
    /// `limits`; discovery can therefore require a larger budget than export of
    /// its selected root. The backing store must support bounded enumeration.
    /// All matching roots must belong to the selected signed lineage, and its
    /// complete payload closure must validate before any root ID is returned.
    ///
    /// The returned immutable root is an observation of this catalog, not a
    /// claim that no later root can be published. No state is written, adopted,
    /// activated, or authorized for execution. Authority is rechecked around
    /// each store await and each validation step; callers must separately bound
    /// stalled reads as described by [`Self::export_replica_checked`].
    ///
    /// # Errors
    /// Rejects unsupported or oversized catalogs, malformed or unauthenticated
    /// state, incomplete payloads, competing histories and lost authority.
    pub async fn read_current_root_checked<F>(
        &self,
        limits: ConnectorStateReplicaLimits,
        authorize: F,
    ) -> Result<Option<ObjectId>>
    where
        F: Fn() -> Result<()> + Send + Sync,
    {
        Ok(self
            .read_current_head_checked(limits, None, authorize)
            .await?
            .map(|head| head.root_object_id))
    }

    /// Inspect the signed tip under the same bounds as [`Self::read_current_root_checked`].
    ///
    /// If supplied, `previous_tip` must be the selected tip or one of its signed
    /// predecessors. This lets a caller distinguish a genuine advance from a
    /// higher sequence on a replacement history, without a second store read.
    /// A catalog with no matching root still returns `None`.
    ///
    /// # Errors
    /// Rejects invalid, incomplete or over-budget catalogs, authority loss, and
    /// a selected history that does not contain the supplied state object.
    pub async fn read_current_head_checked<F>(
        &self,
        limits: ConnectorStateReplicaLimits,
        previous_tip: Option<ObjectId>,
        authorize: F,
    ) -> Result<Option<ConnectorStateReplicaHead>>
    where
        F: Fn() -> Result<()> + Send + Sync,
    {
        authorize()?;
        let mut budget = ReplicaBudget::new(limits);
        budget.check_next_object()?;
        if limits.max_bytes == 0 {
            return Err(ConnectorStateStoreError::ReplicaByteLimitExceeded { limit: 0 });
        }
        let listed = self
            .object_store
            .list_zone_bounded(&self.zone_id, limits.max_objects)
            .await;
        authorize()?;
        let object_ids = listed?;
        if object_ids.len() > limits.max_objects {
            return Err(ConnectorStateStoreError::ReplicaObjectLimitExceeded {
                limit: limits.max_objects,
            });
        }
        let mut objects = HashMap::with_capacity(object_ids.len());
        for object_id in object_ids {
            authorize()?;
            budget.check_next_object()?;
            let loaded = self.object_store.get(&object_id).await;
            authorize()?;
            let stored = loaded?;
            budget.charge(&stored)?;
            if stored.object_id != object_id
                || stored.header.zone_id != self.zone_id
                || objects.insert(object_id, stored).is_some()
            {
                return Err(ConnectorStateStoreError::InvalidReplica {
                    reason: "bounded zone catalog contains a duplicate or mismatched object"
                        .to_owned(),
                });
            }
            authorize()?;
        }
        let selected = self.current_root_from_catalog_checked(&objects, previous_tip, &authorize);
        authorize()?;
        selected
    }

    fn current_root_from_catalog_checked<F>(
        &self,
        objects: &HashMap<ObjectId, StoredObject>,
        previous_tip: Option<ObjectId>,
        authorize: &F,
    ) -> Result<Option<ConnectorStateReplicaHead>>
    where
        F: Fn() -> Result<()> + Send + Sync,
    {
        let mut roots = Vec::new();
        let mut best: Option<(ObjectId, ConnectorStateRoot, Option<u64>)> = None;
        for (&object_id, stored) in objects {
            authorize()?;
            if stored.header.schema != Self::root_schema_id() {
                continue;
            }
            let root: ConnectorStateRoot =
                self.decode_stored(stored, &Self::root_schema_id(), "connector state root")?;
            if !self.root_belongs_to_store(&root) {
                continue;
            }
            self.validate_replica_scope(stored)?;
            self.validate_stored_root(object_id, stored, &root)?;
            self.validate_replica_model(&root)?;
            Self::validate_replica_root_refs(&root)?;
            let head_seq = if let Some(head_id) = root.head {
                let head = objects
                    .get(&head_id)
                    .ok_or(ConnectorStateStoreError::MissingHead(head_id))?;
                self.validate_replica_scope(head)?;
                let state: ConnectorStateObject = self.decode_stored(
                    head,
                    &Self::state_object_schema_id(),
                    "connector state object",
                )?;
                self.validate_stored_state_object(head_id, head, &state)?;
                Some(state.seq)
            } else {
                None
            };
            authorize()?;
            roots.push((object_id, root.head));
            let replace = best.as_ref().is_none_or(|(best_id, best_root, best_seq)| {
                head_seq
                    .cmp(best_seq)
                    .then(root.header.created_at.cmp(&best_root.header.created_at))
                    .then(object_id.cmp(best_id))
                    .is_gt()
            });
            if replace {
                best = Some((object_id, root, head_seq));
            }
        }
        let Some((root_id, root, head_seq)) = best else {
            return Ok(None);
        };
        let lineage = self.validate_catalog_history_checked(&root, objects, authorize)?;
        if let Some(head_a) = root.head
            && let Some((root_b, head_b)) = roots
                .into_iter()
                .filter_map(|(id, head)| {
                    head.filter(|head| !lineage.contains(head))
                        .map(|head| (id, head))
                })
                .min_by_key(|(id, _)| *id)
        {
            return Err(ConnectorStateStoreError::ForkDetected {
                root_a: root_id,
                root_b,
                head_a: Box::new(head_a),
                head_b: Box::new(head_b),
            });
        }
        if previous_tip.is_some_and(|id| !lineage.contains(&id)) {
            return Err(ConnectorStateStoreError::InvalidReplica {
                reason: "selected history does not contain the previously observed tip".to_owned(),
            });
        }
        Ok(Some(ConnectorStateReplicaHead {
            root_object_id: root_id,
            tip: root.head.zip(head_seq),
        }))
    }

    fn validate_catalog_history_checked<F>(
        &self,
        root: &ConnectorStateRoot,
        objects: &HashMap<ObjectId, StoredObject>,
        authorize: &F,
    ) -> Result<HashSet<ObjectId>>
    where
        F: Fn() -> Result<()> + Send + Sync,
    {
        let mut lineage = HashSet::new();
        let mut payload_roots = Vec::new();
        let mut leases = HashSet::new();
        let mut next = root.head;
        let mut newer: Option<ConnectorStateObject> = None;
        while let Some(object_id) = next {
            authorize()?;
            if !lineage.insert(object_id) {
                return Err(ConnectorStateStoreError::ChainCycle(object_id));
            }
            let stored = objects
                .get(&object_id)
                .ok_or(ConnectorStateStoreError::MissingHead(object_id))?;
            self.validate_replica_scope(stored)?;
            let state: ConnectorStateObject = self.decode_stored(
                stored,
                &Self::state_object_schema_id(),
                "connector state object",
            )?;
            self.validate_stored_state_object(object_id, stored, &state)?;
            if let Some(newer) = &newer {
                Self::validate_replay_transition(&root.model, &state, newer)?;
            }
            if state.prev.is_none() && state.seq != 0 {
                return Err(ConnectorStateStoreError::SequenceMismatch {
                    expected: 0,
                    got: state.seq,
                });
            }
            Self::collect_replica_payload_refs(&state, &mut payload_roots, &mut leases);
            next = state.prev;
            newer = Some(state);
            authorize()?;
        }
        let mut payloads = ReplicaPayloadWalk::new(payload_roots, lineage, leases);
        loop {
            authorize()?;
            let Some(object_id) = payloads.next()? else {
                break;
            };
            let stored = objects.get(&object_id).ok_or_else(|| {
                ConnectorStateStoreError::InvalidReplica {
                    reason: "current root has a missing referenced payload".to_owned(),
                }
            })?;
            self.validate_replica_payload(object_id, stored)?;
            payloads.descend(object_id, stored.header.refs.clone());
            authorize()?;
        }
        Ok(payloads.ancestry)
    }

    /// Observe a root object announcement from an external propagation layer.
    ///
    /// `FcpStoreConnectorStateStore` intentionally has no direct dependency on
    /// `fcp-mesh`, but mesh or host adapters can call this after a replicated
    /// `ConnectorStateRoot` object arrives locally. The root is loaded from the
    /// object store and validated. The emitted change identifies the current
    /// canonical root, including when an older announcement arrives late.
    ///
    /// # Errors
    /// Returns an error if the root object is missing, malformed, foreign to
    /// this connector+zone store, or references a missing head object.
    pub async fn observe_replicated_root(
        &self,
        root_object_id: ObjectId,
    ) -> Result<ConnectorStateChange> {
        let _append_guard = self.change_bus.append_guard.lock().await;
        // A rejected announcement must not leave the previously cached branch
        // usable. Invalidate before any fallible object or history validation.
        self.change_bus.mark_root_updated();
        let stored = self.object_store.get(&root_object_id).await?;
        let root: ConnectorStateRoot =
            self.decode_stored(&stored, &Self::root_schema_id(), "connector state root")?;
        self.validate_stored_root(root_object_id, &stored, &root)?;
        let announced_seq = self.root_head_seq(&root).await?;
        let (canonical_id, canonical_root) = self
            .read_root()
            .await?
            .ok_or(ObjectStoreError::NotFound(root_object_id))?;
        let seq = if canonical_id == root_object_id {
            announced_seq
        } else {
            self.root_head_seq(&canonical_root).await?
        };

        Ok(self.publish_change(
            ConnectorStateChangeKind::RootUpdated,
            Some(canonical_id),
            seq,
        ))
    }

    /// Export one exact singleton root, its ancestry, and authenticated payload closure.
    ///
    /// The caller selects a root from a trusted checkpoint or canonical status.
    /// This method does not discover the latest root or establish its freshness.
    /// It walks only that immutable history and checks the count before each
    /// object fetch. A compacted prefix is an error: snapshot-based recovery is
    /// a separate API and cannot silently weaken full canonical-root validation.
    /// Network callers should use [`Self::export_replica_checked`] to recheck
    /// their transfer authority while a sequence of ready reads is executing.
    ///
    /// # Errors
    /// Returns an error for a missing or invalid object, unsupported state model,
    /// invalid signature or writer pin, discontinuous or stale-fenced history,
    /// or a complete replica that exceeds either caller-supplied budget.
    pub async fn export_replica(
        &self,
        root_object_id: ObjectId,
        limits: ConnectorStateReplicaLimits,
    ) -> Result<ConnectorStateReplicaBundle> {
        self.export_replica_checked(root_object_id, limits, || Ok(()))
            .await
    }

    /// Export one exact root while rechecking the caller's transfer authority.
    ///
    /// Authority is checked before reading, after every read (including errors),
    /// after each object's validation, and before returning the complete bundle.
    /// Rejection drops the partial in-memory export without publishing objects,
    /// changing retention, scanning for a newer root, or invalidating caches.
    /// All ordinary export identity, signature, ancestry and budget checks apply.
    ///
    /// The callback can enforce cancellation, a deadline, or an expiring grant.
    /// It cannot preempt an individual read or synchronous validation step.
    /// Callers must still bound pending reads with the original request deadline;
    /// an outer future guard alone cannot fence each object in an all-ready walk.
    ///
    /// # Errors
    /// Returns an export validation/storage error or the callback's rejection.
    pub async fn export_replica_checked<F>(
        &self,
        root_object_id: ObjectId,
        limits: ConnectorStateReplicaLimits,
        authorize: F,
    ) -> Result<ConnectorStateReplicaBundle>
    where
        F: Fn() -> Result<()> + Send + Sync,
    {
        let mut objects = Vec::new();
        self.walk_replica_checked(root_object_id, limits, &authorize, |object| {
            objects.push(object);
        })
        .await?;
        // The walker visits root, head, predecessors, then their payloads.
        // Reversing yields payloads first, genesis through head, and root last.
        objects.reverse();
        authorize()?;
        Ok(ConnectorStateReplicaBundle {
            root_object_id,
            objects,
        })
    }

    /// Verify one exact root without retaining or returning its complete export.
    ///
    /// This uses the same validator and byte accounting as checked export, but
    /// releases each stored object after validation. Working memory contains the
    /// current object, the previous decoded state used to validate a transition,
    /// and traversal IDs/reference lists bounded by the object and byte budgets;
    /// it does not contain all payload bodies or a serialized transfer response.
    ///
    /// A result describes only the requested immutable history. It establishes
    /// neither the current root, replica count, live lease validity, nor write
    /// authority. No storage mutation or canonical-root cache update occurs.
    /// The callback and pending-read limitations of checked export also apply.
    ///
    /// # Errors
    /// Returns an ordinary export validation/storage error or authority rejection.
    /// A missing root or predecessor is an error, never an empty successful report.
    pub async fn inspect_replica_checked<F>(
        &self,
        root_object_id: ObjectId,
        limits: ConnectorStateReplicaLimits,
        authorize: F,
    ) -> Result<ConnectorStateReplicaInspection>
    where
        F: Fn() -> Result<()> + Send + Sync,
    {
        self.walk_replica_checked(root_object_id, limits, &authorize, drop)
            .await
    }

    // Only the two read-only adapters above supply visitors. No partially
    // validated history escapes to a network or a publishing callback.
    async fn walk_replica_checked<F, V>(
        &self,
        root_object_id: ObjectId,
        limits: ConnectorStateReplicaLimits,
        authorize: &F,
        mut visit: V,
    ) -> Result<ConnectorStateReplicaInspection>
    where
        F: Fn() -> Result<()> + Send + Sync,
        V: FnMut(StoredObject) + Send,
    {
        authorize()?;
        let mut budget = ReplicaBudget::new(limits);
        budget.check_next_object()?;
        let loaded_root = self.object_store.get(&root_object_id).await;
        // Do not propagate a storage error or disclose absence under authority
        // that expired during the read. The same rule applies to every ancestor.
        authorize()?;
        let root_object = loaded_root?;
        let validated_root = (|| -> Result<_> {
            budget.charge(&root_object)?;
            self.validate_replica_scope(&root_object)?;
            let root: ConnectorStateRoot = self.decode_stored(
                &root_object,
                &Self::root_schema_id(),
                "connector state root",
            )?;
            self.validate_stored_root(root_object_id, &root_object, &root)?;
            self.validate_replica_model(&root)?;
            Self::validate_replica_root_refs(&root)?;
            Ok((root.model, root.head))
        })();
        authorize()?;
        let (model, mut next) = validated_root?;
        visit(root_object);

        let mut visited = HashSet::new();
        let mut payload_roots = Vec::new();
        let mut leases = HashSet::new();
        let mut newer: Option<ConnectorStateObject> = None;
        while let Some(object_id) = next {
            authorize()?;
            if !visited.insert(object_id) {
                return Err(ConnectorStateStoreError::ChainCycle(object_id));
            }
            budget.check_next_object()?;
            let loaded = self.object_store.get(&object_id).await;
            authorize()?;
            let stored = loaded?;
            let validated = (|| -> Result<_> {
                budget.charge(&stored)?;
                self.validate_replica_scope(&stored)?;
                let state: ConnectorStateObject = self.decode_stored(
                    &stored,
                    &Self::state_object_schema_id(),
                    "connector state object",
                )?;
                self.validate_stored_state_object(object_id, &stored, &state)?;
                if let Some(newer) = &newer {
                    Self::validate_replay_transition(&model, &state, newer)?;
                }
                if state.prev.is_none() && state.seq != 0 {
                    return Err(ConnectorStateStoreError::SequenceMismatch {
                        expected: 0,
                        got: state.seq,
                    });
                }
                Ok(state)
            })();
            authorize()?;
            let state = validated?;
            Self::collect_replica_payload_refs(&state, &mut payload_roots, &mut leases);
            next = state.prev;
            newer = Some(state);
            visit(stored);
        }

        let mut payloads = ReplicaPayloadWalk::new(payload_roots, visited, leases);
        loop {
            authorize()?;
            let Some(object_id) = payloads.next()? else {
                break;
            };
            budget.check_next_object()?;
            let loaded = self.object_store.get(&object_id).await;
            authorize()?;
            let stored = loaded?;
            let validated = (|| -> Result<()> {
                budget.charge(&stored)?;
                self.validate_replica_payload(object_id, &stored)
            })();
            authorize()?;
            validated?;
            payloads.descend(object_id, stored.header.refs.clone());
            visit(stored);
        }
        authorize()?;
        Ok(ConnectorStateReplicaInspection {
            root_object_id,
            object_count: budget.objects,
            canonical_bytes: budget.bytes,
        })
    }

    /// Validate and durably adopt a complete singleton-writer replica.
    ///
    /// Every incoming byte and the full lineage are validated before storage is
    /// changed. An uncached canonical read under the shared append gate rejects
    /// incomparable histories, including roots written without an announcement.
    /// Duplicate or older comparable roots return `None` without writes or change
    /// events, but refresh shared caches in case an announcement was missed.
    /// This is an advance-only operation: `None` does not establish that the
    /// requested root envelope is stored. Exact-root transfer callers should use
    /// [`Self::retain_replica_checked`] when a retained historical root is needed.
    /// A newer comparable root returns its published change only after payloads,
    /// state objects, and the root have been persisted, in that order.
    ///
    /// Incoming retention metadata is replaced by this adapter's local policy.
    /// A storage failure may leave verified payloads or states without a new root;
    /// cancellation or an uncertain root write invalidates existing root caches.
    /// The backing store must provide immutable objects and read-after-write
    /// ordering, including when a put's response future is dropped.
    ///
    /// Limits bound the supplied bundle after deserialization; network callers
    /// must also bound message bytes. The existing local canonical history must
    /// validate and its fresh scan is not charged to the incoming bundle budget.
    /// This method does not repair a missing or corrupt local canonical prefix.
    ///
    /// This preserves the canonical read path's signature and optional writer
    /// pins. It grants no append authority or live lease validity; network callers
    /// must authorize state transfer and authenticate the chosen root separately.
    ///
    /// # Errors
    /// Returns an error for an over-budget or malformed bundle, an invalid signed
    /// history, a local fork or object conflict, or a storage failure. Validation
    /// before publication issues no puts, retention changes, or shared cache
    /// invalidations. A conflicting raw put during publication is a storage race.
    pub async fn import_replica(
        &self,
        bundle: ConnectorStateReplicaBundle,
        limits: ConnectorStateReplicaLimits,
    ) -> Result<Option<ConnectorStateChange>> {
        self.import_replica_checked(bundle, limits, || Ok(())).await
    }

    /// Adopt a replica while rechecking the caller's current transfer authority.
    ///
    /// The synchronous callback runs before validation, after waiting for the
    /// append gate, before dependency publication, and immediately before root
    /// publication or a no-op cache refresh. Callers can bind it to an expiring
    /// transfer grant and current peer authorization. Rejection never publishes
    /// a new root, though earlier verified dependency writes may remain.
    ///
    /// Authorization is checked at root-put admission. Once the backing store
    /// has admitted that write, later expiry or caller cancellation does not
    /// interrupt its durable transaction. All validation, ancestry, and storage
    /// semantics of [`Self::import_replica`] otherwise apply.
    ///
    /// # Errors
    /// Returns a replica validation/storage error or the callback's rejection.
    pub async fn import_replica_checked<F>(
        &self,
        bundle: ConnectorStateReplicaBundle,
        limits: ConnectorStateReplicaLimits,
        authorize: F,
    ) -> Result<Option<ConnectorStateChange>>
    where
        F: Fn() -> Result<()> + Send + Sync,
    {
        self.import_replica_with_retention_checked(bundle, limits, false, authorize)
            .await
    }

    /// Retain an exact authenticated replica, even when its root is historical.
    ///
    /// Unlike [`Self::import_replica_checked`], a comparable non-advancing root
    /// is stored with all of its dependencies under this adapter's retention
    /// policy. Success therefore means the requested immutable root can be
    /// inspected or exported, not merely that newer local state already exists.
    /// This does not select an older head, activate connector state, establish
    /// current lease validity, or authorize execution.
    ///
    /// `Some(change)` means the root advanced canonical state. `None` means the
    /// exact root was retained without advancing it; no historical RootUpdated
    /// event is emitted. An existing complete replica may still need retention
    /// metadata updates. Writer pins, keyed IDs, complete ancestry, local fork
    /// detection, resource limits and object-conflict checks remain mandatory.
    ///
    /// The same append gate covers comparison and retention. Dependencies are
    /// persisted before the root; authority is rechecked before each write.
    /// Missing local state objects can be repaired from the validated bundle.
    /// Before any write, the complete local history must validate using existing
    /// bytes and a read-only fallback for absent objects. Corrupt/conflicting
    /// objects, uncovered gaps and competing committed roots remain errors;
    /// no stored object is overwritten and no older head becomes canonical.
    /// Cancellation or an error can leave admitted durable writes behind and
    /// must not be interpreted as rollback or permission for an automatic retry.
    /// The backing store must honor the immutable, read-after-write contract of
    /// ordinary import, including when the waiting future is dropped.
    ///
    /// # Errors
    /// Returns a replica validation/storage error or the callback's rejection.
    /// Older incomparable histories are rejected, never kept as accepted forks.
    pub async fn retain_replica_checked<F>(
        &self,
        bundle: ConnectorStateReplicaBundle,
        limits: ConnectorStateReplicaLimits,
        authorize: F,
    ) -> Result<Option<ConnectorStateChange>>
    where
        F: Fn() -> Result<()> + Send + Sync,
    {
        self.import_replica_with_retention_checked(bundle, limits, true, authorize)
            .await
    }

    async fn import_replica_with_retention_checked<F>(
        &self,
        bundle: ConnectorStateReplicaBundle,
        limits: ConnectorStateReplicaLimits,
        retain_exact_root: bool,
        authorize: F,
    ) -> Result<Option<ConnectorStateChange>>
    where
        F: Fn() -> Result<()> + Send + Sync,
    {
        authorize()?;
        let replica = self.validate_replica(bundle, limits)?;
        let _append_guard = self.change_bus.append_guard.lock().await;
        authorize()?;

        // Do not invalidate other readers merely because an untrusted bundle
        // arrived. A private cache still forces a fresh scan at the commit gate.
        let mut canonical = self.clone();
        canonical.root_cache = Arc::new(RwLock::new(None));
        // Only exact retention repairs lost ancestry. Advance-only import keeps
        // its strict validation and mutation-free historical no-op semantics.
        // The overlay contains already validated states, never extra roots that
        // could change canonical selection before publication. Stored bytes take
        // precedence, so neither corruption nor a fork can be hidden by a donor.
        let repair_states = retain_exact_root.then(|| {
            replica
                .states
                .iter()
                .map(|object| (object.object_id, object))
                .collect::<HashMap<_, _>>()
        });
        let mut advances_root = true;
        if let Some((current_id, current)) = canonical
            .read_root_with_repair(repair_states.as_ref())
            .await?
        {
            self.validate_replica_model(&current)?;
            let current_seq = canonical
                .root_head_seq_with_repair(&current, repair_states.as_ref())
                .await?;
            if replica.root.head == current.head {
                advances_root = replica
                    .head_seq
                    .cmp(&current_seq)
                    .then(
                        replica
                            .root
                            .header
                            .created_at
                            .cmp(&current.header.created_at),
                    )
                    .then(replica.root_object.object_id.cmp(&current_id))
                    .is_gt();
            } else if let Some(current_head) = current.head {
                if let Some(incoming_head) = replica.root.head {
                    if !replica
                        .states
                        .iter()
                        .any(|object| object.object_id == current_head)
                    {
                        // Sequence/time ranking alone cannot authorize a
                        // historical root. Prove that its head is an ancestor
                        // of the currently authenticated canonical history.
                        let mut is_ancestor = false;
                        if replica.head_seq < current_seq {
                            let mut next = Some(current_head);
                            while let Some(object_id) = next {
                                authorize()?;
                                if object_id == incoming_head {
                                    is_ancestor = true;
                                    break;
                                }
                                let (_, state) = canonical
                                    .load_state_object_with_repair(
                                        &object_id,
                                        repair_states.as_ref(),
                                    )
                                    .await?;
                                if Some(state.seq) <= replica.head_seq {
                                    break;
                                }
                                next = state.prev;
                            }
                        }
                        if !is_ancestor {
                            return Err(ConnectorStateStoreError::ForkDetected {
                                root_a: current_id,
                                root_b: replica.root_object.object_id,
                                head_a: Box::new(current_head),
                                head_b: Box::new(incoming_head),
                            });
                        }
                        advances_root = false;
                    }
                } else {
                    advances_root = false;
                }
            }
        }

        if !advances_root && !retain_exact_root {
            // Preserve ordinary import's advance-only, mutation-free no-op.
            authorize()?;
            self.change_bus.mark_root_updated();
            return Ok(None);
        }

        // An AlreadyExists response is not proof that the stored bytes match.
        // Check every pre-existing dependency before the first mutation, then
        // recheck collisions during publication to cover a concurrent raw put.
        for object in replica
            .payloads
            .iter()
            .chain(&replica.states)
            .chain(std::iter::once(&replica.root_object))
        {
            authorize()?;
            match self.object_store.get(&object.object_id).await {
                Ok(existing) => Self::validate_replica_existing(object, &existing)?,
                Err(ObjectStoreError::NotFound(_)) => {}
                Err(error) => return Err(error.into()),
            }
        }
        for object in replica.payloads.iter().chain(&replica.states) {
            authorize()?;
            self.put_replica_object(object).await?;
        }

        authorize()?;
        let mut root_write = PendingRootWrite::new(&self.change_bus);
        self.put_replica_object(&replica.root_object).await?;
        let change = if advances_root {
            Some(self.publish_change(
                ConnectorStateChangeKind::RootUpdated,
                Some(replica.root_object.object_id),
                replica.head_seq,
            ))
        } else {
            // Readers may have missed a prior announcement. Refresh caches,
            // but never advertise this older head as a canonical transition.
            self.change_bus.mark_root_updated();
            None
        };
        root_write.committed = true;
        Ok(change)
    }

    fn validate_replica_model(&self, root: &ConnectorStateRoot) -> Result<()> {
        if root.model != self.state_model {
            return Err(ConnectorStateStoreError::IdentityMismatch {
                field: "model",
                expected: self.state_model.to_string(),
                got: root.model.to_string(),
            });
        }
        if !root.model.is_singleton_writer() {
            return Err(ConnectorStateStoreError::InvalidReplica {
                reason: "replication requires singleton-writer state".to_string(),
            });
        }
        Ok(())
    }

    fn validate_replica_scope(&self, object: &StoredObject) -> Result<()> {
        self.expect_zone("replica.header.zone_id", &object.header.zone_id)?;
        if !object.header.foreign_refs.is_empty() {
            return Err(ConnectorStateStoreError::InvalidReplica {
                reason: "foreign references require separate zone authority".to_string(),
            });
        }
        Ok(())
    }

    fn validate_replica_root_refs(root: &ConnectorStateRoot) -> Result<()> {
        if root.header.refs.iter().any(|id| Some(*id) != root.head) {
            return Err(ConnectorStateStoreError::InvalidReplica {
                reason: "unsigned root references objects outside its authenticated head"
                    .to_string(),
            });
        }
        Ok(())
    }

    fn collect_replica_payload_refs(
        state: &ConnectorStateObject,
        payload_roots: &mut Vec<ObjectId>,
        leases: &mut HashSet<ObjectId>,
    ) {
        leases.insert(state.lease_object_id);
        payload_roots.extend(state.header.refs.iter().copied().filter(|reference| {
            *reference != state.lease_object_id && Some(*reference) != state.prev
        }));
    }

    fn validate_replica_payload(&self, object_id: ObjectId, stored: &StoredObject) -> Result<()> {
        self.validate_replica_scope(stored)?;
        if stored.object_id != object_id {
            return Err(ConnectorStateStoreError::InvalidReplica {
                reason: "payload read returned a different object ID".to_string(),
            });
        }
        if [
            Self::root_schema_id(),
            Self::state_object_schema_id(),
            Self::snapshot_schema_id(),
        ]
        .contains(&stored.header.schema)
        {
            return Err(ConnectorStateStoreError::InvalidReplica {
                reason: "payload reference reaches another canonical state object".to_string(),
            });
        }
        let computed = StoredObject::derive_id(&stored.header, &stored.body, &self.object_id_key)?;
        if computed != object_id {
            return Err(ConnectorStateStoreError::ContentIdMismatch {
                claimed: object_id,
                computed,
            });
        }
        // References are authenticated by the signed state's keyed object IDs.
        // Payload bytes need no plaintext CBOR parser or decryption authority.
        Ok(())
    }

    fn validate_replica(
        &self,
        bundle: ConnectorStateReplicaBundle,
        limits: ConnectorStateReplicaLimits,
    ) -> Result<ValidatedReplica> {
        if bundle.objects.len() > limits.max_objects {
            return Err(ConnectorStateStoreError::ReplicaObjectLimitExceeded {
                limit: limits.max_objects,
            });
        }
        let mut budget = ReplicaBudget::new(limits);
        let mut objects = HashMap::new();
        for object in bundle.objects {
            budget.charge(&object)?;
            let object_id = object.object_id;
            if objects.insert(object_id, object).is_some() {
                return Err(ConnectorStateStoreError::InvalidReplica {
                    reason: format!("duplicate object {object_id}"),
                });
            }
        }
        let root_object = objects.remove(&bundle.root_object_id).ok_or_else(|| {
            ConnectorStateStoreError::InvalidReplica {
                reason: "declared root is missing".to_string(),
            }
        })?;
        self.validate_replica_scope(&root_object)?;
        let root: ConnectorStateRoot = self.decode_stored(
            &root_object,
            &Self::root_schema_id(),
            "connector state root",
        )?;
        self.validate_stored_root(bundle.root_object_id, &root_object, &root)?;
        self.validate_replica_model(&root)?;
        Self::validate_replica_root_refs(&root)?;

        let mut states = Vec::new();
        let mut visited = HashSet::new();
        let mut payload_roots = Vec::new();
        let mut leases = HashSet::new();
        let mut next = root.head;
        let mut newer: Option<ConnectorStateObject> = None;
        let mut head_seq = None;
        while let Some(object_id) = next {
            if !visited.insert(object_id) {
                return Err(ConnectorStateStoreError::ChainCycle(object_id));
            }
            let stored = objects
                .remove(&object_id)
                .ok_or(ConnectorStateStoreError::MissingHead(object_id))?;
            self.validate_replica_scope(&stored)?;
            let state: ConnectorStateObject = self.decode_stored(
                &stored,
                &Self::state_object_schema_id(),
                "connector state object",
            )?;
            self.validate_stored_state_object(object_id, &stored, &state)?;
            if let Some(newer) = &newer {
                Self::validate_replay_transition(&root.model, &state, newer)?;
            } else {
                head_seq = Some(state.seq);
            }
            if state.prev.is_none() && state.seq != 0 {
                return Err(ConnectorStateStoreError::SequenceMismatch {
                    expected: 0,
                    got: state.seq,
                });
            }
            Self::collect_replica_payload_refs(&state, &mut payload_roots, &mut leases);
            next = state.prev;
            newer = Some(state);
            states.push(stored);
        }

        let mut payload_walk = ReplicaPayloadWalk::new(payload_roots, visited, leases);
        let mut payloads = Vec::new();
        while let Some(object_id) = payload_walk.next()? {
            let stored = objects.remove(&object_id).ok_or_else(|| {
                ConnectorStateStoreError::InvalidReplica {
                    reason: format!("missing referenced payload {object_id}"),
                }
            })?;
            self.validate_replica_payload(object_id, &stored)?;
            payload_walk.descend(object_id, stored.header.refs.clone());
            payloads.push(stored);
        }
        if !objects.is_empty() {
            return Err(ConnectorStateStoreError::InvalidReplica {
                reason: "objects outside the declared root's ancestry and payload closure"
                    .to_string(),
            });
        }
        states.reverse();
        Ok(ValidatedReplica {
            root,
            root_object,
            payloads,
            states,
            head_seq,
        })
    }

    fn validate_replica_existing(expected: &StoredObject, existing: &StoredObject) -> Result<()> {
        if existing.object_id != expected.object_id
            || existing.body != expected.body
            || !headers_match(&existing.header, &expected.header)?
        {
            return Err(ConnectorStateStoreError::ReplicaObjectConflict {
                object_id: expected.object_id,
            });
        }
        Ok(())
    }

    async fn put_replica_object(&self, expected: &StoredObject) -> Result<()> {
        let mut object = expected.clone();
        object.storage.retention = self.retention;
        match self.object_store.put(object).await {
            Ok(()) => Ok(()),
            Err(ObjectStoreError::AlreadyExists(_)) => {
                let existing = self.object_store.get(&expected.object_id).await?;
                Self::validate_replica_existing(expected, &existing)?;
                if !retention_covers(existing.storage.retention, self.retention) {
                    self.object_store
                        .ensure_retention(&expected.object_id, self.retention)
                        .await?;
                }
                Ok(())
            }
            Err(error) => Err(error.into()),
        }
    }

    async fn read_root_inner(&self) -> Result<Option<(ObjectId, ConnectorStateRoot)>> {
        self.read_root_with_repair(None).await
    }

    /// Authenticate and join every locally committed CRDT branch.
    ///
    /// This works even when ordinary canonical reads refuse an unresolved fork.
    /// Every source state must have a valid signature, identity, keyed content
    /// ID, complete ancestry, and monotone payload under the declared CRDT type.
    /// The proposal never writes or caches a synthetic root. Use its payload and
    /// references in a newly signed object submitted through the ordinary append
    /// authorization boundary. Admission rechecks the join after concurrent work.
    ///
    /// # Errors
    /// Returns an error for a non-CRDT adapter, malformed or incomplete history,
    /// conflicting equal-clock values, or the configured recovery limits.
    pub async fn read_crdt_merge(&self) -> Result<Option<ConnectorStateCrdtMerge>> {
        let started = Instant::now();
        let _append_guard = self.change_bus.append_guard.lock().await;
        let result = async {
            let roots = self.load_crdt_roots().await?;
            Ok(self.recover_crdt_roots(&roots).await?.merge)
        }
        .await;
        self.record_operation_telemetry(
            CONNECTOR_STATE_READ_EVENT,
            "read_crdt_merge",
            if result.is_ok() { "ok" } else { "error" },
            started,
        );
        result
    }

    async fn load_crdt_roots(&self) -> Result<Vec<(ObjectId, ConnectorStateRoot)>> {
        if !self.state_model.is_crdt() {
            return Err(ConnectorStateStoreError::InvalidCrdtState {
                reason: "CRDT recovery requires a CRDT state model".to_string(),
            });
        }
        let mut roots = Vec::new();
        let mut root_budget = ReplicaBudget::new(self.crdt_recovery_limits);
        for object_id in self.object_store.list_zone(&self.zone_id).await {
            if self.object_store.get_header(&object_id).await?.schema != Self::root_schema_id() {
                continue;
            }
            let stored = self.object_store.get(&object_id).await?;
            let root: ConnectorStateRoot =
                self.decode_stored(&stored, &Self::root_schema_id(), "connector state root")?;
            if !self.root_belongs_to_store(&root) {
                continue;
            }
            root_budget.charge(&stored)?;
            self.validate_stored_root(object_id, &stored, &root)?;
            if root.model != self.state_model {
                return Err(ConnectorStateStoreError::IdentityMismatch {
                    field: "model",
                    expected: self.state_model.to_string(),
                    got: root.model.to_string(),
                });
            }
            if roots.len() >= self.crdt_recovery_limits.max_objects {
                return Err(ConnectorStateStoreError::ReplicaObjectLimitExceeded {
                    limit: self.crdt_recovery_limits.max_objects,
                });
            }
            roots.push((object_id, root));
        }
        roots.sort_by_key(|(object_id, _)| *object_id);
        Ok(roots)
    }

    fn merge_crdt_payloads(
        crdt_type: fcp_core::CrdtType,
        left: &[u8],
        right: &[u8],
    ) -> Result<Vec<u8>> {
        let invalid = || ConnectorStateStoreError::InvalidCrdtState {
            reason: format!("payload does not satisfy the {crdt_type} state schema"),
        };
        let merged = fcp_core::merge_crdt_states(crdt_type, left, right).map_err(|_| invalid())?;
        let reversed =
            fcp_core::merge_crdt_states(crdt_type, right, left).map_err(|_| invalid())?;
        if merged != reversed {
            // In particular, an LWW actor must not sign two different values at
            // the same clock. Choosing the first encountered value would make
            // replicas diverge according to object enumeration order.
            return Err(ConnectorStateStoreError::InvalidCrdtState {
                reason: "CRDT merge is ambiguous for conflicting actor clocks".to_string(),
            });
        }
        Self::validate_state_cbor(&merged)?;
        Ok(merged)
    }

    fn validate_crdt_payload(crdt_type: fcp_core::CrdtType, state: &[u8]) -> Result<()> {
        if Self::merge_crdt_payloads(crdt_type, state, state)? != state {
            return Err(ConnectorStateStoreError::InvalidCrdtState {
                reason: "CRDT payload is not a canonical state of the declared type".to_string(),
            });
        }
        Ok(())
    }

    fn validate_crdt_extension(
        crdt_type: fcp_core::CrdtType,
        previous: &[u8],
        next: &[u8],
    ) -> Result<()> {
        if Self::merge_crdt_payloads(crdt_type, previous, next)? != next {
            return Err(ConnectorStateStoreError::InvalidCrdtState {
                reason: "CRDT update would discard authenticated state".to_string(),
            });
        }
        Ok(())
    }

    async fn recover_crdt_roots(
        &self,
        roots: &[(ObjectId, ConnectorStateRoot)],
    ) -> Result<CrdtRecovery> {
        self.recover_crdt_roots_with_candidate(roots, None).await
    }

    async fn recover_crdt_roots_with_candidate(
        &self,
        roots: &[(ObjectId, ConnectorStateRoot)],
        candidate: Option<&StoredObject>,
    ) -> Result<CrdtRecovery> {
        let mut recovery = CrdtRecovery {
            states: HashMap::new(),
            heads: Vec::new(),
            merge: None,
        };
        if roots.is_empty() && candidate.is_none() {
            return Ok(recovery);
        }
        let first_root = roots.first().map(|(_, root)| root);
        let model = first_root.map_or(&self.state_model, |root| &root.model);
        let state_schema_version = first_root.map_or(1, |root| root.state_schema_version);
        if candidate.is_some() && state_schema_version != 1 {
            return Err(ConnectorStateStoreError::InvalidCrdtState {
                reason: "append cannot downgrade the CRDT state schema".to_string(),
            });
        }
        let Some(crdt_type) = model.crdt_type() else {
            return Err(ConnectorStateStoreError::InvalidCrdtState {
                reason: "CRDT recovery received a different state model".to_string(),
            });
        };
        let mut budget = ReplicaBudget::new(self.crdt_recovery_limits);
        for (object_id, root) in roots {
            if &root.model != model || root.state_schema_version != state_schema_version {
                return Err(ConnectorStateStoreError::InvalidCrdtState {
                    reason: "CRDT roots disagree on the state model or schema version".to_string(),
                });
            }
            budget.check_next_object()?;
            let stored = self.stored_object(&root.header, root, self.retention)?;
            self.validate_stored_root(*object_id, &stored, root)?;
            budget.charge(&stored)?;
            recovery.heads.extend(root.head);
        }
        if let Some(candidate) = candidate {
            let state = self.load_state_from_stored(candidate.object_id, candidate)?;
            let root = self.root_for_head(&state, candidate.object_id);
            let root_object = self.stored_object(&root.header, &root, self.retention)?;
            if !roots.iter().any(|(id, _)| *id == root_object.object_id) {
                budget.charge(&root_object)?;
            }
        }
        recovery.heads.sort_unstable();
        recovery.heads.dedup();

        // Merge edges are signed state-header references, not a dependency on
        // retaining every old root. Authenticate before schema classification so
        // corrupt metadata cannot disguise an untrusted merge source as payload.
        let mut non_states: HashSet<_> = roots.iter().map(|(id, _)| *id).collect();
        let mut pending: Vec<_> = recovery.heads.iter().map(|head| (*head, true)).collect();
        pending.extend(candidate.map(|state| (state.object_id, true)));
        while let Some((object_id, require_state)) = pending.pop() {
            if recovery.states.contains_key(&object_id) {
                continue;
            }
            if non_states.contains(&object_id) {
                if require_state {
                    return Err(ConnectorStateStoreError::InvalidCrdtState {
                        reason: "CRDT predecessor references a non-state object".to_string(),
                    });
                }
                continue;
            }
            budget.check_next_object()?;
            let stored =
                if let Some(candidate) = candidate.filter(|state| state.object_id == object_id) {
                    candidate.clone()
                } else {
                    self.object_store.get(&object_id).await.map_err(|error| {
                        if matches!(error, ObjectStoreError::NotFound(_)) {
                            ConnectorStateStoreError::MissingHead(object_id)
                        } else {
                            ConnectorStateStoreError::ObjectStore(error)
                        }
                    })?
                };
            budget.charge(&stored)?;
            if stored.header.schema != Self::state_object_schema_id() {
                if require_state {
                    return Err(ConnectorStateStoreError::InvalidCrdtState {
                        reason: "CRDT predecessor references a non-state object".to_string(),
                    });
                }
                self.expect_zone("CRDT reference zone", &stored.header.zone_id)?;
                let computed =
                    StoredObject::derive_id(&stored.header, &stored.body, &self.object_id_key)?;
                if computed != object_id || stored.object_id != object_id {
                    return Err(ConnectorStateStoreError::ContentIdMismatch {
                        claimed: object_id,
                        computed,
                    });
                }
                non_states.insert(object_id);
                continue;
            }
            let state = self.load_state_from_stored(object_id, &stored)?;
            Self::validate_crdt_payload(crdt_type, &state.state_cbor)?;
            if let Some(previous) = state.prev {
                pending.push((previous, true));
            }
            pending.extend(state.header.refs.iter().copied().filter_map(|reference| {
                (reference != state.lease_object_id && Some(reference) != state.prev)
                    .then_some((reference, false))
            }));
            recovery.states.insert(object_id, state);
        }

        for state in recovery.states.values() {
            if let Some(previous_id) = state.prev {
                let previous = &recovery.states[&previous_id];
                Self::validate_replay_transition(model, previous, state)?;
            } else if state.seq != 0 {
                return Err(ConnectorStateStoreError::SequenceMismatch {
                    expected: 0,
                    got: state.seq,
                });
            }
            for reference in &state.header.refs {
                if *reference == state.lease_object_id || Some(*reference) == state.prev {
                    continue;
                }
                let Some(source) = recovery.states.get(reference) else {
                    continue;
                };
                if source.seq >= state.seq {
                    return Err(ConnectorStateStoreError::InvalidCrdtState {
                        reason: "CRDT merge references must precede the merge sequence".to_string(),
                    });
                }
                Self::validate_crdt_extension(crdt_type, &source.state_cbor, &state.state_cbor)?;
            }
        }

        let Some(parent) = recovery
            .heads
            .iter()
            .copied()
            .max_by_key(|head| (recovery.states[head].seq, *head))
        else {
            return Ok(recovery);
        };
        let mut state_cbor = recovery.states[&recovery.heads[0]].state_cbor.clone();
        for head in recovery.heads.iter().skip(1) {
            state_cbor = Self::merge_crdt_payloads(
                crdt_type,
                &state_cbor,
                &recovery.states[head].state_cbor,
            )?;
        }
        let mut reachable = recovery.reachable_from(parent);
        let mut remaining = recovery.heads.clone();
        remaining.sort_by_key(|head| std::cmp::Reverse((recovery.states[head].seq, *head)));
        let mut required_refs = Vec::new();
        for head in remaining {
            if !reachable.contains(&head) {
                required_refs.push(head);
                reachable.extend(recovery.reachable_from(head));
            }
        }
        required_refs.sort_unstable();
        recovery.merge = Some(ConnectorStateCrdtMerge {
            crdt_type,
            state_schema_version,
            parent,
            parent_seq: recovery.states[&parent].seq,
            required_refs,
            state_cbor,
        });
        Ok(recovery)
    }

    fn canonical_crdt_root(
        roots: &[(ObjectId, ConnectorStateRoot)],
        recovery: &CrdtRecovery,
    ) -> Result<(ObjectId, ConnectorStateRoot)> {
        let Some(merge) = &recovery.merge else {
            return Ok(roots
                .iter()
                .max_by_key(|(id, root)| (root.header.created_at, *id))
                .expect("recovery has at least one root")
                .clone());
        };
        // Every authenticated parent and merge edge strictly decreases sequence.
        // Only a highest-sequence head can cover all roots; repeatedly walking
        // every historical root makes unchanged-payload forks quadratic.
        let (root_a, branch_a) = roots
            .iter()
            .filter(|(_, root)| root.head.is_some())
            .max_by_key(|(object_id, root)| {
                let head = root.head.expect("candidate has a head");
                (
                    recovery.states[&head].seq,
                    root.header.created_at,
                    *object_id,
                )
            })
            .expect("nonempty CRDT heads");
        let head_a = branch_a.head.expect("candidate has a head");
        let reachable = recovery.reachable_from(head_a);
        if recovery.states[&head_a].state_cbor == merge.state_cbor
            && recovery.heads.iter().all(|head| reachable.contains(head))
        {
            return Ok((*root_a, branch_a.clone()));
        }
        let (root_b, branch_b) = roots
            .iter()
            .filter(|(_, root)| root.head.is_some_and(|head| !reachable.contains(&head)))
            .min_by_key(|(object_id, _)| *object_id)
            .ok_or_else(|| ConnectorStateStoreError::InvalidCrdtState {
                reason: "CRDT history does not contain its authenticated join".to_string(),
            })?;
        Err(ConnectorStateStoreError::ForkDetected {
            root_a: *root_a,
            root_b: *root_b,
            head_a: Box::new(head_a),
            head_b: Box::new(branch_b.head.expect("candidate has a head")),
        })
    }

    /// Validate the committed local roots without publishing any donor bytes.
    /// A successful overlay read is not durable state and must never enter the
    /// shared root cache. Only an explicitly authorized retention supplies it.
    async fn read_root_with_repair(
        &self,
        repair_states: Option<&HashMap<ObjectId, &StoredObject>>,
    ) -> Result<Option<(ObjectId, ConnectorStateRoot)>> {
        if repair_states.is_none()
            && let Some((object_id, root)) = self.cached_root()
        {
            return Ok(Some((object_id, root)));
        }

        // Sample the change generation *before* scanning. A concurrent writer
        // bumps the generation only after the new root object is durably
        // stored (append_object_inner: store_root_with_retry then
        // publish_change(RootUpdated)). Caching under this pre-scan value means
        // any root update that races our scan advances the generation past it,
        // so the next read misses the cache and rescans rather than serving
        // this now-stale result as fresh.
        let generation = self.change_bus.generation();

        let mut best: Option<(ObjectId, ConnectorStateRoot, Option<u64>)> = None;
        let mut roots: Vec<(ObjectId, ConnectorStateRoot)> = Vec::new();
        let mut crdt_root_budget = ReplicaBudget::new(self.crdt_recovery_limits);

        for object_id in self.object_store.list_zone(&self.zone_id).await {
            if self.object_store.get_header(&object_id).await?.schema != Self::root_schema_id() {
                continue;
            }
            let stored = self.object_store.get(&object_id).await?;

            let root: ConnectorStateRoot =
                self.decode_stored(&stored, &Self::root_schema_id(), "connector state root")?;
            if !self.root_belongs_to_store(&root) {
                continue;
            }
            if root.model.is_crdt() {
                crdt_root_budget.charge(&stored)?;
            }
            self.validate_stored_root(object_id, &stored, &root)?;
            if let Some((_known_id, known_root)) = roots.first()
                && root.model != known_root.model
            {
                return Err(ConnectorStateStoreError::IdentityMismatch {
                    field: "model",
                    expected: format!("{:?}", known_root.model),
                    got: format!("{:?}", root.model),
                });
            }
            if root.model.is_crdt() && roots.len() >= self.crdt_recovery_limits.max_objects {
                return Err(ConnectorStateStoreError::ReplicaObjectLimitExceeded {
                    limit: self.crdt_recovery_limits.max_objects,
                });
            }
            let head_seq = self.root_head_seq_with_repair(&root, repair_states).await?;
            roots.push((object_id, root.clone()));

            let replace = best
                .as_ref()
                .is_none_or(|(best_id, best_root, best_head_seq)| {
                    head_seq
                        .cmp(best_head_seq)
                        .then(root.header.created_at.cmp(&best_root.header.created_at))
                        .then(object_id.cmp(best_id))
                        .is_gt()
                });
            if replace {
                best = Some((object_id, root, head_seq));
            }
        }

        let mut root = best.map(|(object_id, root, _head_seq)| (object_id, root));
        if root.as_ref().is_some_and(|(_, root)| root.model.is_crdt()) {
            let recovery = self.recover_crdt_roots(&roots).await?;
            root = Some(Self::canonical_crdt_root(&roots, &recovery)?);
        }
        if let Some((object_id, root)) = &root {
            self.validate_singleton_root_history(*object_id, root, &roots, repair_states)
                .await?;
            if repair_states.is_none() {
                self.cache_root(generation, *object_id, root.clone());
            }
        }
        Ok(root)
    }

    async fn validate_singleton_root_history(
        &self,
        root_object_id: ObjectId,
        root: &ConnectorStateRoot,
        roots: &[(ObjectId, ConnectorStateRoot)],
        repair_states: Option<&HashMap<ObjectId, &StoredObject>>,
    ) -> Result<()> {
        if !root.model.is_singleton_writer() {
            return Ok(());
        }
        let Some(head_object_id) = root.head else {
            return Ok(());
        };

        // Sequence/time ordering only selects a candidate to inspect. It does
        // not resolve a fork: every committed root must lie on this one fully
        // authenticated lineage before the candidate can enter the cache.
        let mut lineage = HashSet::new();
        let mut next = Some(head_object_id);
        let mut newer: Option<ConnectorStateObject> = None;
        while let Some(object_id) = next {
            if !lineage.insert(object_id) {
                return Err(ConnectorStateStoreError::ChainCycle(object_id));
            }
            let (_, state) = self
                .load_state_object_with_repair(&object_id, repair_states)
                .await?;
            if let Some(newer) = &newer {
                Self::validate_replay_transition(&root.model, &state, newer)?;
            }
            if state.prev.is_none() && state.seq != 0 {
                return Err(ConnectorStateStoreError::SequenceMismatch {
                    expected: 0,
                    got: state.seq,
                });
            }
            next = state.prev;
            newer = Some(state);
        }

        // Choose a deterministic conflicting root only for the error evidence.
        // No conflicting branch is accepted based on timestamp, length or ID.
        let conflicting = roots
            .iter()
            .filter_map(|(other_id, other)| {
                other
                    .head
                    .and_then(|head| (!lineage.contains(&head)).then_some((*other_id, head)))
            })
            .min_by_key(|(other_id, _)| *other_id);
        if let Some((root_b, head_b)) = conflicting {
            tracing::error!(
                target: CONNECTOR_STATE_TRACING_TARGET,
                event_type = "fcp.connector_state.fork",
                connector_id = %self.connector_id,
                zone_id = %self.zone_id,
                root_a = %root_object_id,
                root_b = %root_b,
                head_a = %head_object_id,
                head_b = %head_b,
                "refusing canonical singleton state with competing committed histories"
            );
            return Err(ConnectorStateStoreError::ForkDetected {
                root_a: root_object_id,
                root_b,
                head_a: Box::new(head_object_id),
                head_b: Box::new(head_b),
            });
        }
        Ok(())
    }

    fn cached_root(&self) -> Option<(ObjectId, ConnectorStateRoot)> {
        let generation = self.change_bus.generation();
        self.root_cache
            .read()
            .as_ref()
            .filter(|cached| cached.generation == generation)
            .map(|cached| (cached.object_id, cached.root.clone()))
    }

    fn cache_root(&self, generation: u64, object_id: ObjectId, root: ConnectorStateRoot) {
        *self.root_cache.write() = Some(CachedConnectorStateRoot {
            generation,
            object_id,
            root,
        });
    }

    async fn root_head_seq(&self, root: &ConnectorStateRoot) -> Result<Option<u64>> {
        self.root_head_seq_with_repair(root, None).await
    }

    async fn root_head_seq_with_repair(
        &self,
        root: &ConnectorStateRoot,
        repair_states: Option<&HashMap<ObjectId, &StoredObject>>,
    ) -> Result<Option<u64>> {
        match root.head {
            Some(head_id) => self
                .load_state_object_with_repair(&head_id, repair_states)
                .await
                .map(|(_object_id, state)| Some(state.seq)),
            None => Ok(None),
        }
    }

    /// Store a state root and return its content-addressed object id.
    ///
    /// This is intentionally not part of the public store API. Canonical
    /// connector-state mutation must enter through [`ConnectorStateStore`],
    /// which requires a [`ConnectorStateWriteAuthorization`] witness.
    ///
    /// # Errors
    /// Returns an error when the root identity or schema does not match this store.
    #[cfg(test)]
    async fn store_root(&self, root: ConnectorStateRoot) -> Result<ObjectId> {
        self.validate_root(&root)?;
        let stored = self.stored_object(&root.header, &root, self.retention)?;
        let object_id = stored.object_id;
        self.put_idempotent(stored, &|| Ok(())).await?;
        Ok(object_id)
    }

    async fn put_append_with_retry(
        &self,
        stored: StoredObject,
        policy: &BackoffPolicy,
        operation: &'static str,
        authorize: &(impl Fn() -> Result<()> + Sync),
    ) -> Result<ObjectId> {
        let object_id = stored.object_id;
        for (retry_index, delay) in (0_u32..).zip(policy.retry_delays()) {
            match self.put_idempotent(stored.clone(), authorize).await {
                Ok(()) => return Ok(object_id),
                Err(err) if Self::is_retryable_write_error(&err) => {
                    self.record_write_retry(operation, retry_index, delay, &err);
                    if !delay.is_zero() {
                        fcp_async_core::time::sleep(delay).await;
                    }
                }
                Err(err) => return Err(err),
            }
        }
        self.put_idempotent(stored, authorize).await?;
        Ok(object_id)
    }

    /// Append a state object if its prev pointer matches the canonical head.
    ///
    /// This is the internal append primitive used after the public trait
    /// boundary verifies [`ConnectorStateWriteAuthorization`].
    ///
    /// # Errors
    /// Returns an error when the incoming object is malformed or storage fails.
    #[cfg(test)]
    async fn append_object(
        &self,
        state_obj: ConnectorStateObject,
    ) -> Result<ConnectorStateAppendOutcome> {
        self.append_object_checked(state_obj, &|| Ok(())).await
    }

    async fn append_object_checked(
        &self,
        state_obj: ConnectorStateObject,
        authorize: &(impl Fn() -> Result<()> + Sync),
    ) -> Result<ConnectorStateAppendOutcome> {
        let started = Instant::now();
        let result = self.append_object_inner(state_obj, authorize).await;
        let telemetry_result = match &result {
            Ok(ConnectorStateAppendOutcome::Committed { .. }) => "committed",
            Ok(ConnectorStateAppendOutcome::Conflict { .. }) => "conflict",
            Err(_) => "error",
        };
        fcp_telemetry::metrics::increment_counter(
            CONNECTOR_STATE_WRITES_TOTAL_METRIC,
            &[("result", telemetry_result)],
        );
        self.record_operation_telemetry(
            CONNECTOR_STATE_WRITE_EVENT,
            "write",
            telemetry_result,
            started,
        );
        result
    }

    async fn append_object_inner(
        &self,
        state_obj: ConnectorStateObject,
        authorize: &(impl Fn() -> Result<()> + Sync),
    ) -> Result<ConnectorStateAppendOutcome> {
        self.validate_incoming_state_object(&state_obj)?;

        // Independently constructed adapters over the same object store must
        // share the compare-and-commit gate, not just cloned adapters. This is
        // local serialization; replicated stores still need distributed lease
        // validation and fork detection at their admission boundary.
        let _append_guard = self.change_bus.append_guard.lock().await;
        authorize()?;
        // Recheck storage at the mutation boundary even when an external
        // writer's root announcement has not reached this adapter yet.
        self.change_bus.mark_root_updated();
        let current = if let Some(crdt_type) = self.state_model.crdt_type() {
            let roots = self.load_crdt_roots().await?;
            let candidate = self.stored_object(&state_obj.header, &state_obj, self.retention)?;
            let recovery = self
                .recover_crdt_roots_with_candidate(&roots, Some(&candidate))
                .await?;
            Self::validate_crdt_payload(crdt_type, &state_obj.state_cbor)?;
            if let Some(merge) = &recovery.merge {
                if merge.state_schema_version != 1 {
                    return Err(ConnectorStateStoreError::InvalidCrdtState {
                        reason: "append cannot downgrade the CRDT state schema".to_string(),
                    });
                }
                Self::validate_crdt_extension(crdt_type, &merge.state_cbor, &state_obj.state_cbor)?;
                if merge.required_refs.iter().any(|head| {
                    *head == state_obj.lease_object_id || !state_obj.header.refs.contains(head)
                }) {
                    return Err(ConnectorStateStoreError::InvalidCrdtState {
                        reason: "signed CRDT merge omits a concurrent branch reference".to_string(),
                    });
                }
                if !merge.required_refs.is_empty() && state_obj.prev != Some(merge.parent) {
                    return Err(ConnectorStateStoreError::InvalidCrdtState {
                        reason: "CRDT merge proposal no longer matches the selected parent"
                            .to_string(),
                    });
                }
            }
            // Extra signed references to known state must also be valid merge
            // edges. Refuse before persistence instead of publishing a root that
            // the recovery verifier would subsequently reject.
            for reference in &state_obj.header.refs {
                if *reference == state_obj.lease_object_id || Some(*reference) == state_obj.prev {
                    continue;
                }
                if let Some(source) = recovery.states.get(reference) {
                    if source.seq >= state_obj.seq {
                        return Err(ConnectorStateStoreError::InvalidCrdtState {
                            reason: "CRDT merge references must precede the merge sequence"
                                .to_string(),
                        });
                    }
                    Self::validate_crdt_extension(
                        crdt_type,
                        &source.state_cbor,
                        &state_obj.state_cbor,
                    )?;
                }
            }
            recovery
                .merge
                .as_ref()
                .map(|merge| (merge.parent, recovery.states[&merge.parent].clone()))
        } else {
            let root = self.read_root().await?;
            if let Some((_root_id, root)) = &root
                && root.model != self.state_model
            {
                return Err(ConnectorStateStoreError::IdentityMismatch {
                    field: "model",
                    expected: format!("{:?}", root.model),
                    got: format!("{:?}", self.state_model),
                });
            }
            match root.and_then(|(_root_id, root)| root.head) {
                Some(head_id) => Some(self.load_state_object(&head_id).await?),
                None => None,
            }
        };
        if let Some((_head_id, head)) = &current {
            Self::validate_writer_fencing(&self.state_model, head, &state_obj)?;
        }
        let expected_prev = current.as_ref().map(|(object_id, _state)| *object_id);
        if state_obj.prev != expected_prev {
            return Ok(ConnectorStateAppendOutcome::Conflict {
                canonical_head: expected_prev,
                canonical_seq: current.as_ref().map(|(_object_id, state)| state.seq),
            });
        }

        let expected_seq = match current {
            Some((_object_id, state)) => state
                .seq
                .checked_add(1)
                .ok_or(ConnectorStateStoreError::SequenceOverflow(state.seq))?,
            None => 0,
        };
        if state_obj.seq != expected_seq {
            return Err(ConnectorStateStoreError::SequenceMismatch {
                expected: expected_seq,
                got: state_obj.seq,
            });
        }

        // A cancelled put can have become durable even if its result was not
        // observed. Invalidate every adapter's cache before releasing the gate
        // on such an exit, so the next append re-reads canonical storage. The
        // backing store must order reads after admitted writes, including when
        // a caller drops its response future.
        let mut root_write = PendingRootWrite::new(&self.change_bus);
        let stored_state = self.stored_object(&state_obj.header, &state_obj, self.retention)?;
        let object_id = self
            .put_append_with_retry(
                stored_state,
                &self.state_object_write_retry_policy,
                "write_state_object",
                authorize,
            )
            .await?;
        let root = self.root_for_head(&state_obj, object_id);
        self.validate_root(&root)?;
        let stored_root = self.stored_object(&root.header, &root, self.retention)?;
        let root_object_id = self
            .put_append_with_retry(
                stored_root,
                &self.root_write_retry_policy,
                "write_root",
                authorize,
            )
            .await?;
        self.publish_change(
            ConnectorStateChangeKind::ObjectAppended,
            Some(object_id),
            Some(state_obj.seq),
        );
        self.publish_change(
            ConnectorStateChangeKind::RootUpdated,
            Some(root_object_id),
            Some(state_obj.seq),
        );
        root_write.committed = true;

        // Snapshot failure or cancellation must not hide a committed root
        // from readers and change subscribers.
        let snapshot_object_id = self
            .maybe_emit_snapshot_after_root_commit(object_id, &state_obj)
            .await;
        if let Some(snapshot_object_id) = snapshot_object_id {
            self.publish_change(
                ConnectorStateChangeKind::SnapshotEmitted,
                Some(snapshot_object_id),
                Some(state_obj.seq),
            );
        }

        Ok(ConnectorStateAppendOutcome::Committed {
            object_id,
            root_object_id,
            seq: state_obj.seq,
            snapshot_object_id,
        })
    }

    /// Read state objects in ascending sequence order.
    ///
    /// # Errors
    /// Returns an error if a state object for this connector is malformed.
    pub async fn read_chain(
        &self,
        after_seq: Option<u64>,
        limit: usize,
    ) -> Result<Vec<(ObjectId, ConnectorStateObject)>> {
        let started = Instant::now();
        let result = self.read_chain_inner(after_seq, limit).await;
        let telemetry_result = match &result {
            Ok(states) if states.is_empty() => "miss",
            Ok(_) => "hit",
            Err(_) => "error",
        };
        self.record_read_cache_telemetry("read", telemetry_result);
        self.record_operation_telemetry(
            CONNECTOR_STATE_READ_EVENT,
            "read",
            telemetry_result,
            started,
        );
        result
    }

    async fn read_chain_inner(
        &self,
        after_seq: Option<u64>,
        limit: usize,
    ) -> Result<Vec<(ObjectId, ConnectorStateObject)>> {
        if limit == 0 {
            return Ok(Vec::new());
        }

        let Some((_root_id, root)) = self.read_root().await? else {
            return Ok(Vec::new());
        };

        // Valid histories start at zero and advance by one. Select the page by
        // sequence while walking backward so off-page payloads can be dropped.
        // The wider type also represents the exclusive boundary after u64::MAX.
        let start = after_seq.map_or(0, |seq| u128::from(seq) + 1);
        let page = start..start.saturating_add(limit as u128);
        let mut states = Vec::new();
        self.walk_verified_chain(&root, |id, state| {
            if page.contains(&u128::from(state.seq)) {
                states.push((id, state));
            }
        })
        .await?;
        states.reverse();
        Ok(states)
    }

    /// Verify adjacent signed transitions while visiting entries newest first.
    /// The caller stages its selection until the full lineage is validated.
    async fn walk_verified_chain(
        &self,
        root: &ConnectorStateRoot,
        mut visit: impl FnMut(ObjectId, ConnectorStateObject) + Send,
    ) -> Result<()> {
        let Some(head) = root.head else {
            return Ok(());
        };
        let mut visited = HashSet::from([head]);
        let mut current = self.load_state_object(&head).await?;
        loop {
            let previous = if let Some(prev) = current.1.prev {
                if !visited.insert(prev) {
                    return Err(ConnectorStateStoreError::ChainCycle(prev));
                }
                let older = self.load_state_object(&prev).await?;
                Self::validate_replay_transition(&root.model, &older.1, &current.1)?;
                Some(older)
            } else {
                if current.1.seq != 0 {
                    return Err(ConnectorStateStoreError::SequenceMismatch {
                        expected: 0,
                        got: current.1.seq,
                    });
                }
                None
            };
            visit(current.0, current.1);
            let Some(older) = previous else { break };
            current = older;
        }
        Ok(())
    }

    /// Recover one exact root from an authenticated snapshot and its state tail.
    ///
    /// Both IDs must come from a checkpoint or other context the caller already
    /// trusts. This method does not discover the latest root, establish anchor
    /// freshness, update the canonical-root cache, or authorize a write. It
    /// verifies keyed content IDs, envelopes, identities, signatures, configured
    /// writer pins, sequence continuity, and singleton lease monotonicity.
    ///
    /// The covered state must remain available to authenticate the snapshot.
    /// Its predecessor is never loaded, so a collected prefix is permitted.
    /// At most `max_tail_entries` later states are loaded; exceeding that budget
    /// returns an error instead of a partial replay. Zero permits a root exactly
    /// at the snapshot boundary. Snapshot and boundary validation add fixed work.
    ///
    /// # Errors
    /// Returns an error if either anchor is missing or malformed, the snapshot
    /// is not an ancestor of the requested root, a retained transition fails
    /// validation, or the complete tail exceeds the caller's budget.
    pub async fn replay_from_snapshot(
        &self,
        root_object_id: ObjectId,
        snapshot_object_id: ObjectId,
        max_tail_entries: usize,
    ) -> Result<ConnectorStateReplay> {
        let started = Instant::now();
        let result = self
            .replay_from_snapshot_inner(root_object_id, snapshot_object_id, max_tail_entries)
            .await;
        self.record_operation_telemetry(
            CONNECTOR_STATE_READ_EVENT,
            "replay_from_snapshot",
            if result.is_ok() { "hit" } else { "error" },
            started,
        );
        result
    }

    async fn replay_from_snapshot_inner(
        &self,
        root_object_id: ObjectId,
        snapshot_object_id: ObjectId,
        max_tail_entries: usize,
    ) -> Result<ConnectorStateReplay> {
        let stored = self.object_store.get(&root_object_id).await?;
        let root: ConnectorStateRoot =
            self.decode_stored(&stored, &Self::root_schema_id(), "connector state root")?;
        self.validate_stored_root(root_object_id, &stored, &root)?;
        if root.model != self.state_model {
            return Err(ConnectorStateStoreError::IdentityMismatch {
                field: "state_model",
                expected: self.state_model.to_string(),
                got: root.model.to_string(),
            });
        }

        let boundary_error = || ConnectorStateStoreError::SnapshotNotAncestor {
            root_object_id,
            snapshot_object_id,
        };
        let mut next = root.head.ok_or_else(boundary_error)?;
        let snapshot = self.load_snapshot(&snapshot_object_id).await?;
        let (_covered_id, covered_state) = self.load_state_object(&snapshot.covers_head).await?;
        if let Some(crdt_type) = root.model.crdt_type() {
            Self::validate_crdt_payload(crdt_type, &covered_state.state_cbor)?;
        }
        let mut tail = Vec::new();
        let mut visited = HashSet::new();

        loop {
            if next == snapshot.covers_head {
                if let Some((_newer_id, newer)) = tail.last() {
                    Self::validate_replay_transition(&root.model, &covered_state, newer)?;
                }
                break;
            }
            if tail.len() == max_tail_entries {
                return Err(ConnectorStateStoreError::ReplayLimitExceeded {
                    limit: max_tail_entries,
                });
            }
            if !visited.insert(next) {
                return Err(ConnectorStateStoreError::ChainCycle(next));
            }
            let (object_id, state) = self.load_state_object(&next).await?;
            if state.seq <= snapshot.covers_seq {
                return Err(boundary_error());
            }
            if let Some((_newer_id, newer)) = tail.last() {
                Self::validate_replay_transition(&root.model, &state, newer)?;
            }
            next = state.prev.ok_or_else(boundary_error)?;
            tail.push((object_id, state));
        }

        tail.reverse();
        Ok(ConnectorStateReplay {
            root_object_id,
            root,
            snapshot_object_id,
            snapshot,
            covered_state,
            tail,
        })
    }

    fn validate_replay_transition(
        model: &ConnectorStateModel,
        older: &ConnectorStateObject,
        newer: &ConnectorStateObject,
    ) -> Result<()> {
        let expected = older
            .seq
            .checked_add(1)
            .ok_or(ConnectorStateStoreError::SequenceOverflow(older.seq))?;
        if newer.seq != expected {
            return Err(ConnectorStateStoreError::SequenceMismatch {
                expected,
                got: newer.seq,
            });
        }
        if let Some(crdt_type) = model.crdt_type() {
            Self::validate_crdt_payload(crdt_type, &older.state_cbor)?;
            Self::validate_crdt_payload(crdt_type, &newer.state_cbor)?;
            Self::validate_crdt_extension(crdt_type, &older.state_cbor, &newer.state_cbor)?;
        }
        Self::validate_writer_fencing(model, older, newer)
    }

    /// Historical writer trust permits reading an old signature; it does not
    /// let either writer reuse the other's singleton lease. Apply this rule at
    /// both append admission and every recovered/replicated chain transition.
    fn validate_writer_fencing(
        model: &ConnectorStateModel,
        older: &ConnectorStateObject,
        newer: &ConnectorStateObject,
    ) -> Result<()> {
        if !model.is_singleton_writer() {
            return Ok(());
        }
        if newer.lease_seq < older.lease_seq {
            return Err(ConnectorStateStoreError::StaleLease {
                held_seq: newer.lease_seq,
                current_seq: older.lease_seq,
            });
        }
        if newer.lease_seq == older.lease_seq && newer.writer_public_key != older.writer_public_key
        {
            return Err(ConnectorStateStoreError::WriterLeaseReuse {
                lease_seq: newer.lease_seq,
            });
        }
        Ok(())
    }

    /// Return canonical root/head/sequence status for operator explain routes.
    ///
    /// When a symbol store is supplied, `mesh_replica_count` is derived from
    /// the root object's symbol distribution. Without that distribution, the
    /// field remains `None` rather than inventing a replica count from a
    /// placement policy target.
    ///
    /// # Errors
    /// Returns an error if the canonical root or head cannot be decoded.
    pub async fn canonical_status(
        &self,
        symbol_store: Option<&dyn SymbolStore>,
    ) -> Result<ConnectorStateCanonicalStatus> {
        let Some((root_id, root)) = self.read_root().await? else {
            return Ok(ConnectorStateCanonicalStatus::missing(
                self.connector_id.clone(),
            ));
        };

        let last_canonical_seq = match root.head {
            Some(head_id) => Some(self.load_state_object(&head_id).await?.1.seq),
            None => None,
        };
        let mesh_replica_count = match symbol_store {
            Some(symbol_store) => symbol_store
                .get_distribution(&root_id)
                .await
                .map(|distribution| distribution.distinct_nodes()),
            None => None,
        };

        Ok(ConnectorStateCanonicalStatus::from_root(
            Some(root_id),
            &root,
            last_canonical_seq,
            mesh_replica_count,
        ))
    }

    /// Verify the canonical connector-state root and head before yielding a
    /// singleton-writer lease.
    ///
    /// The store does not buffer connector-local writes, so callers must append
    /// any in-flight state object before invoking this barrier. This method is
    /// the fail-closed durability check used by host/supervisor adapters: it
    /// reloads the canonical root, verifies the referenced head object, returns
    /// the head sequence and fencing evidence, and emits lease flush telemetry.
    ///
    /// # Errors
    /// Returns an error if the canonical root or referenced head is malformed,
    /// missing, or fails content-id verification.
    pub async fn flush_before_lease_yield(&self) -> Result<ConnectorStateLeaseYieldFlush> {
        let result = self.flush_before_lease_yield_inner().await;
        let outcome = match &result {
            Ok(flush) if flush.root_object_id.is_some() => "success",
            Ok(_) => "no_state",
            Err(_) => "error",
        };
        fcp_telemetry::metrics::record_lease_flushed_on_yield("singleton_writer", outcome);
        result
    }

    async fn flush_before_lease_yield_inner(&self) -> Result<ConnectorStateLeaseYieldFlush> {
        let _append_guard = self.change_bus.append_guard.lock().await;
        self.change_bus.mark_root_updated();
        let Some((root_object_id, root)) = self.read_root().await? else {
            return Ok(ConnectorStateLeaseYieldFlush::missing(self));
        };

        let Some(head_object_id) = root.head else {
            return Ok(ConnectorStateLeaseYieldFlush {
                connector_id: root.connector_id,
                instance_id: root.instance_id,
                zone_id: root.zone_id,
                root_object_id: Some(root_object_id),
                head_object_id: None,
                last_canonical_seq: None,
                lease_seq: None,
                lease_object_id: None,
            });
        };
        let (_loaded_id, head) = self.load_state_object(&head_object_id).await?;

        Ok(ConnectorStateLeaseYieldFlush {
            connector_id: root.connector_id,
            instance_id: root.instance_id,
            zone_id: root.zone_id,
            root_object_id: Some(root_object_id),
            head_object_id: Some(head_object_id),
            last_canonical_seq: Some(head.seq),
            lease_seq: Some(head.lease_seq),
            lease_object_id: Some(head.lease_object_id),
        })
    }

    /// Emit a snapshot for the current head, if any.
    ///
    /// # Errors
    /// Returns an error if the head cannot be authenticated, no matching
    /// snapshot signing key is configured, or storage fails.
    pub async fn snapshot_head(&self) -> Result<Option<ObjectId>> {
        let _append_guard = self.change_bus.append_guard.lock().await;
        self.change_bus.mark_root_updated();
        let Some((head_id, head)) = self.current_head().await? else {
            return Ok(None);
        };
        let snapshot_id = self.emit_snapshot(head_id).await?;
        self.publish_change(
            ConnectorStateChangeKind::SnapshotEmitted,
            Some(snapshot_id),
            Some(head.seq),
        );
        Ok(Some(snapshot_id))
    }

    /// Return the latest snapshot for this connector, if any.
    ///
    /// # Errors
    /// Returns an error if a matching snapshot is malformed, its own signature
    /// is invalid, or its covered state cannot be authenticated. Legacy objects
    /// that copied a state signature are rejected.
    pub async fn latest_snapshot(&self) -> Result<Option<(ObjectId, ConnectorStateSnapshot)>> {
        let mut best: Option<(ObjectId, ConnectorStateSnapshot)> = None;

        for object_id in self.object_store.list_zone(&self.zone_id).await {
            if self.object_store.get_header(&object_id).await?.schema != Self::snapshot_schema_id() {
                continue;
            }
            let stored = self.object_store.get(&object_id).await?;

            let snapshot: ConnectorStateSnapshot = self.decode_stored(
                &stored,
                &Self::snapshot_schema_id(),
                "connector state snapshot",
            )?;
            if !self.snapshot_belongs_to_store(&snapshot) {
                continue;
            }
            self.validate_stored_snapshot(object_id, &stored, &snapshot)
                .await?;

            let replace = best.as_ref().is_none_or(|(best_id, best_snapshot)| {
                snapshot
                    .covers_seq
                    .cmp(&best_snapshot.covers_seq)
                    .then(snapshot.snapshotted_at.cmp(&best_snapshot.snapshotted_at))
                    .then(object_id.cmp(best_id))
                    .is_gt()
            });
            if replace {
                best = Some((object_id, snapshot));
            }
        }

        Ok(best)
    }

    async fn load_snapshot(&self, object_id: &ObjectId) -> Result<ConnectorStateSnapshot> {
        let stored = self.object_store.get(object_id).await?;
        let snapshot = self.decode_stored(
            &stored,
            &Self::snapshot_schema_id(),
            "connector state snapshot",
        )?;
        self.validate_stored_snapshot(*object_id, &stored, &snapshot)
            .await?;
        Ok(snapshot)
    }

    /// Mark state objects older than `before_seq` as ephemeral for later GC.
    ///
    /// This method intentionally does not delete objects; it only relaxes
    /// retention on non-head chain entries so the GC layer can make the final
    /// reachability decision under its own policy. Retention is not relaxed for
    /// a retained snapshot's covered head, which authenticates that snapshot.
    ///
    /// # Errors
    /// Returns an error if state/snapshot validation or retention updates fail.
    pub async fn compact(&self, before_seq: u64) -> Result<usize> {
        let started = Instant::now();
        let result = self.compact_inner(before_seq).await;
        let telemetry_result = if result.is_ok() { "ok" } else { "error" };
        self.record_operation_telemetry(
            CONNECTOR_STATE_COMPACT_EVENT,
            "compact",
            telemetry_result,
            started,
        );
        if matches!(result, Ok(updated) if updated > 0) {
            self.publish_change(ConnectorStateChangeKind::Compacted, None, Some(before_seq));
        }
        result
    }

    async fn compact_inner(&self, before_seq: u64) -> Result<usize> {
        let _append_guard = self.change_bus.append_guard.lock().await;
        self.change_bus.mark_root_updated();
        // The current head is still referenced by the root, so relaxing its
        // retention would let a retention-only GC strand the live chain
        // (`read_root`/`current_head` would then fail with `MissingHead`).
        // Honor the documented "non-head chain entries" contract and never
        // touch the head, even when `before_seq` exceeds the head sequence.
        let Some((_, root)) = self.read_root().await? else {
            return Ok(0);
        };
        let mut candidates = Vec::new();
        self.walk_verified_chain(&root, |id, state| {
            if Some(id) != root.head && state.seq < before_seq {
                candidates.push(id);
            }
        })
        .await?;
        let mut snapshot_heads = HashSet::new();
        for object_id in self.object_store.list_zone(&self.zone_id).await {
            if self.object_store.get_header(&object_id).await?.schema != Self::snapshot_schema_id() {
                continue;
            }
            let stored = self.object_store.get(&object_id).await?;
            let snapshot: ConnectorStateSnapshot = self.decode_stored(
                &stored,
                &Self::snapshot_schema_id(),
                "connector state snapshot",
            )?;
            if !self.snapshot_belongs_to_store(&snapshot) {
                continue;
            }
            self.validate_stored_snapshot(object_id, &stored, &snapshot)
                .await?;
            snapshot_heads.insert(snapshot.covers_head);
        }

        let mut updated = 0;
        // Preserve oldest-first mutation order after the backward verification
        // pass. No retention is changed until every snapshot has been checked.
        for id in candidates.into_iter().rev() {
            if !snapshot_heads.contains(&id)
                && self.object_store.get_storage_meta(&id).await?.retention != RetentionClass::Ephemeral
            {
                self.object_store
                    .set_retention(&id, RetentionClass::Ephemeral)
                    .await?;
                updated += 1;
            }
        }
        Ok(updated)
    }

    async fn current_head(&self) -> Result<Option<(ObjectId, ConnectorStateObject)>> {
        let Some((_root_id, root)) = self.read_root().await? else {
            return Ok(None);
        };
        let Some(head_id) = root.head else {
            return Ok(None);
        };
        self.load_state_object(&head_id).await.map(Some)
    }

    async fn load_state_object(
        &self,
        object_id: &ObjectId,
    ) -> Result<(ObjectId, ConnectorStateObject)> {
        self.load_state_object_with_repair(object_id, None).await
    }

    async fn load_state_object_with_repair(
        &self,
        object_id: &ObjectId,
        repair_states: Option<&HashMap<ObjectId, &StoredObject>>,
    ) -> Result<(ObjectId, ConnectorStateObject)> {
        let stored = match self.object_store.get(object_id).await {
            Ok(stored) => stored,
            Err(ObjectStoreError::NotFound(_)) => repair_states
                .and_then(|states| states.get(object_id).copied())
                .cloned()
                .ok_or(ConnectorStateStoreError::MissingHead(*object_id))?,
            Err(error) => return Err(error.into()),
        };
        let state = self.load_state_from_stored(*object_id, &stored)?;
        if !self.state_belongs_to_store(&state) {
            return Err(ConnectorStateStoreError::IdentityMismatch {
                field: "connector_id",
                expected: self.connector_id.to_string(),
                got: state.connector_id.to_string(),
            });
        }
        Ok((*object_id, state))
    }

    fn load_state_from_stored(
        &self,
        object_id: ObjectId,
        stored: &StoredObject,
    ) -> Result<ConnectorStateObject> {
        let state: ConnectorStateObject = self.decode_stored(
            stored,
            &Self::state_object_schema_id(),
            "connector state object",
        )?;
        self.validate_stored_state_object(object_id, stored, &state)?;
        Ok(state)
    }

    #[cfg(test)]
    async fn store_state_object(&self, state_obj: ConnectorStateObject) -> Result<ObjectId> {
        let stored = self.stored_object(&state_obj.header, &state_obj, self.retention)?;
        let object_id = stored.object_id;
        self.put_idempotent(stored, &|| Ok(())).await?;
        Ok(object_id)
    }

    async fn maybe_emit_snapshot(
        &self,
        object_id: ObjectId,
        state_obj: &ConnectorStateObject,
    ) -> Result<Option<ObjectId>> {
        let entries_due = self.snapshot_every_entries != 0
            && state_obj
                .seq
                .checked_add(1)
                .is_some_and(|entries| entries % self.snapshot_every_entries == 0);
        if !entries_due && !self.elapsed_snapshot_due(state_obj).await? {
            return Ok(None);
        }
        self.emit_snapshot(object_id).await.map(Some)
    }

    async fn maybe_emit_snapshot_after_root_commit(
        &self,
        object_id: ObjectId,
        state_obj: &ConnectorStateObject,
    ) -> Option<ObjectId> {
        match self.maybe_emit_snapshot(object_id, state_obj).await {
            Ok(snapshot_object_id) => snapshot_object_id,
            Err(err) => {
                tracing::warn!(
                    target: CONNECTOR_STATE_TRACING_TARGET,
                    event_type = CONNECTOR_STATE_SNAPSHOT_EVENT,
                    connector_id = %self.connector_id,
                    zone_id = %self.zone_id,
                    operation = "snapshot_after_root_commit",
                    result = "skipped_after_error",
                    seq = state_obj.seq,
                    error = %err,
                    "connector-state append already committed root; skipping failed snapshot emission"
                );
                None
            }
        }
    }

    async fn elapsed_snapshot_due(&self, state_obj: &ConnectorStateObject) -> Result<bool> {
        if self.snapshot_every_secs == 0 {
            return Ok(false);
        }
        let Some((_snapshot_id, latest)) = self.latest_snapshot().await? else {
            return Ok(false);
        };
        Ok(state_obj.seq > latest.covers_seq
            && state_obj.updated_at.saturating_sub(latest.snapshotted_at)
                >= self.snapshot_every_secs)
    }

    async fn emit_snapshot(&self, covers_head: ObjectId) -> Result<ObjectId> {
        let started = Instant::now();
        let result = self.emit_snapshot_inner(covers_head).await;
        let telemetry_result = if result.is_ok() { "emitted" } else { "error" };
        self.record_operation_telemetry(
            CONNECTOR_STATE_SNAPSHOT_EVENT,
            "snapshot",
            telemetry_result,
            started,
        );
        result
    }

    async fn emit_snapshot_inner(&self, covers_head: ObjectId) -> Result<ObjectId> {
        let signing_key = self.snapshot_signing_key.as_ref().ok_or_else(|| {
            ConnectorStateStoreError::SnapshotSigningUnavailable {
                reason: "configure with_snapshot_signing_key with the covered writer's key"
                    .to_string(),
            }
        })?;
        let (_head_id, state_obj) = self.load_state_object(&covers_head).await?;
        if signing_key.verifying_key().to_bytes() != state_obj.writer_public_key {
            return Err(ConnectorStateStoreError::SnapshotSigningUnavailable {
                reason: "configured snapshot key does not match the authenticated covered writer"
                    .to_string(),
            });
        }

        let mut header = self.derived_header(
            Self::snapshot_schema_id(),
            state_obj.header.created_at,
            state_obj.header.provenance.clone(),
        );
        header.refs.push(covers_head);
        header.placement.clone_from(&state_obj.header.placement);

        let mut snapshot = ConnectorStateSnapshot {
            header,
            connector_id: self.connector_id.clone(),
            instance_id: self.instance_id.clone(),
            zone_id: self.zone_id.clone(),
            covers_head,
            covers_seq: state_obj.seq,
            state_cbor: state_obj.state_cbor.clone(),
            snapshotted_at: state_obj.updated_at,
            signature: fcp_prelude::Signature::zero(),
        };

        self.validate_snapshot(&snapshot)?;
        snapshot.sign_with(signing_key)?;
        let stored = self.stored_object(&snapshot.header, &snapshot, self.retention)?;
        let object_id = stored.object_id;
        self.put_idempotent(stored, &|| Ok(())).await?;
        Ok(object_id)
    }

    async fn put_idempotent(
        &self,
        stored: StoredObject,
        authorize: &(impl Fn() -> Result<()> + Sync),
    ) -> Result<()> {
        let object_id = stored.object_id;
        let minimum = stored.storage.retention;
        // Recheck immediately before submitting each durable mutation. Once
        // submitted, the backing store owns completion even on cancellation.
        authorize()?;
        match self.object_store.put(stored).await {
            Ok(()) => Ok(()),
            Err(ObjectStoreError::AlreadyExists(_)) => {
                // Keyless stores can attest occupancy, but only this adapter can
                // verify the existing bytes against the ID it just derived.
                let existing = self.object_store.get(&object_id).await?;
                let computed = StoredObject::derive_id(
                    &existing.header,
                    &existing.body,
                    &self.object_id_key,
                )?;
                if computed != object_id {
                    return Err(ConnectorStateStoreError::ContentIdMismatch {
                        claimed: object_id,
                        computed,
                    });
                }
                if existing.object_id != computed {
                    return Err(ConnectorStateStoreError::ContentIdMismatch {
                        claimed: existing.object_id,
                        computed,
                    });
                }
                if !retention_covers(existing.storage.retention, minimum) {
                    authorize()?;
                    self.object_store.ensure_retention(&object_id, minimum).await?;
                }
                Ok(())
            }
            Err(err) => Err(err.into()),
        }
    }

    fn stored_object<T: Serialize>(
        &self,
        header: &ObjectHeader,
        value: &T,
        retention: RetentionClass,
    ) -> Result<StoredObject> {
        let body = CanonicalSerializer::serialize(value, &header.schema)?;
        let object_id = StoredObject::derive_id(header, &body, &self.object_id_key)?;
        Ok(StoredObject {
            object_id,
            header: header.clone(),
            body,
            storage: StorageMeta { retention },
        })
    }

    fn decode_stored<T: DeserializeOwned + Serialize>(
        &self,
        stored: &StoredObject,
        expected_schema: &SchemaId,
        kind: &'static str,
    ) -> Result<T> {
        if stored.header.schema != *expected_schema {
            return Err(ConnectorStateStoreError::UnexpectedSchema {
                kind,
                expected: format!("{expected_schema:?}"),
                got: format!("{:?}", stored.header.schema),
            });
        }

        let computed = StoredObject::derive_id(&stored.header, &stored.body, &self.object_id_key)?;
        if computed != stored.object_id {
            return Err(ConnectorStateStoreError::ContentIdMismatch {
                claimed: stored.object_id,
                computed,
            });
        }

        Ok(CanonicalSerializer::deserialize(
            &stored.body,
            expected_schema,
        )?)
    }

    fn validate_stored_root(
        &self,
        object_id: ObjectId,
        stored: &StoredObject,
        root: &ConnectorStateRoot,
    ) -> Result<()> {
        self.validate_root(root)?;
        if !headers_match(&stored.header, &root.header)? {
            return Err(ConnectorStateStoreError::HeaderBodyMismatch);
        }
        let computed = StoredObject::derive_id(&stored.header, &stored.body, &self.object_id_key)?;
        if computed != object_id {
            return Err(ConnectorStateStoreError::ContentIdMismatch {
                claimed: object_id,
                computed,
            });
        }
        Ok(())
    }

    fn validate_root(&self, root: &ConnectorStateRoot) -> Result<()> {
        Self::expect_schema(
            "connector state root",
            &root.header.schema,
            &Self::root_schema_id(),
        )?;
        self.expect_connector(&root.connector_id)?;
        self.expect_zone("root.zone_id", &root.zone_id)?;
        self.expect_zone("root.header.zone_id", &root.header.zone_id)?;
        self.expect_instance(root.instance_id.as_ref())?;
        if let Some(head) = root.head
            && !root.header.refs.contains(&head)
        {
            return Err(ConnectorStateStoreError::MissingHead(head));
        }
        Ok(())
    }

    fn validate_snapshot(&self, snapshot: &ConnectorStateSnapshot) -> Result<()> {
        Self::expect_schema(
            "connector state snapshot",
            &snapshot.header.schema,
            &Self::snapshot_schema_id(),
        )?;
        self.expect_connector(&snapshot.connector_id)?;
        self.expect_zone("snapshot.zone_id", &snapshot.zone_id)?;
        self.expect_zone("snapshot.header.zone_id", &snapshot.header.zone_id)?;
        self.expect_instance(snapshot.instance_id.as_ref())?;
        if !snapshot.header.refs.contains(&snapshot.covers_head) {
            return Err(ConnectorStateStoreError::MissingHead(snapshot.covers_head));
        }
        Ok(())
    }

    async fn validate_stored_snapshot(
        &self,
        object_id: ObjectId,
        stored: &StoredObject,
        snapshot: &ConnectorStateSnapshot,
    ) -> Result<()> {
        self.validate_snapshot(snapshot)?;
        if !headers_match(&stored.header, &snapshot.header)? {
            return Err(ConnectorStateStoreError::HeaderBodyMismatch);
        }
        let computed = StoredObject::derive_id(&stored.header, &stored.body, &self.object_id_key)?;
        if computed != object_id {
            return Err(ConnectorStateStoreError::ContentIdMismatch {
                claimed: object_id,
                computed,
            });
        }

        // The covered state supplies the authenticated writer key and passes
        // the same identity, canonical encoding, signature, and pin checks as
        // every other canonical state read.
        let (_head_id, covered) = self.load_state_object(&snapshot.covers_head).await?;
        if snapshot.covers_seq != covered.seq {
            return Err(ConnectorStateStoreError::SnapshotStateMismatch {
                covers_head: snapshot.covers_head,
                field: "covers_seq",
            });
        }
        if snapshot.state_cbor != covered.state_cbor {
            return Err(ConnectorStateStoreError::SnapshotStateMismatch {
                covers_head: snapshot.covers_head,
                field: "state_cbor",
            });
        }
        let verifying_key = Ed25519VerifyingKey::from_bytes(&covered.writer_public_key)
            .map_err(|err| ConnectorStateStoreError::InvalidSnapshotSignature(err.to_string()))?;
        snapshot
            .verify_signature_with(&verifying_key)
            .map_err(|err| ConnectorStateStoreError::InvalidSnapshotSignature(err.to_string()))
    }

    fn validate_incoming_state_object(&self, state: &ConnectorStateObject) -> Result<()> {
        Self::expect_schema(
            "connector state object",
            &state.header.schema,
            &Self::state_object_schema_id(),
        )?;
        self.expect_connector(&state.connector_id)?;
        self.expect_zone("state.zone_id", &state.zone_id)?;
        self.expect_zone("state.header.zone_id", &state.header.zone_id)?;
        self.expect_instance(state.instance_id.as_ref())?;
        if state.state_cbor.is_empty() {
            return Err(ConnectorStateStoreError::EmptyStateCbor);
        }
        Self::validate_state_cbor(&state.state_cbor)?;
        if !state.header.refs.contains(&state.lease_object_id) {
            return Err(ConnectorStateStoreError::MissingLeaseReference(
                state.lease_object_id,
            ));
        }
        Ok(())
    }

    fn verify_authorized_state_signature(
        state: &ConnectorStateObject,
        authorization: &ConnectorStateWriteAuthorization,
    ) -> Result<()> {
        if state.writer_public_key != authorization.writer_public_key() {
            return Err(ConnectorStateStoreError::InvalidStateSignature(
                "state writer key does not match append authorization".to_string(),
            ));
        }
        Self::verify_state_signature(state)
    }

    fn verify_state_signature(state: &ConnectorStateObject) -> Result<()> {
        let verifying_key =
            Ed25519VerifyingKey::from_bytes(&state.writer_public_key).map_err(|err| {
                ConnectorStateStoreError::InvalidStateSignature(format!(
                    "state writer key rejected: {err}"
                ))
            })?;
        state
            .verify_signature_with(&verifying_key)
            .map_err(|err| ConnectorStateStoreError::InvalidStateSignature(err.to_string()))
    }

    fn validate_state_cbor(state_cbor: &[u8]) -> Result<()> {
        if state_cbor.len() > MAX_CONNECTOR_STATE_CBOR_BYTES {
            return Err(ConnectorStateStoreError::InvalidStateCbor(
                SerializationError::PayloadTooLarge {
                    len: state_cbor.len(),
                    max: MAX_CONNECTOR_STATE_CBOR_BYTES,
                },
            ));
        }

        let mut reader = state_cbor;
        let value = from_reader_with_recursion_limit::<CborValue, _>(
            &mut reader,
            MAX_DESERIALIZATION_RECURSION_LIMIT,
        )
        .map_err(Self::invalid_state_cbor_decode)?;
        if !reader.is_empty() {
            return Err(ConnectorStateStoreError::InvalidStateCbor(
                SerializationError::TrailingBytes,
            ));
        }

        let canonical = fcp_cbor::to_canonical_cbor(&value)
            .map_err(ConnectorStateStoreError::InvalidStateCbor)?;
        if canonical != state_cbor {
            return Err(ConnectorStateStoreError::InvalidStateCbor(
                SerializationError::NonCanonicalEncoding,
            ));
        }

        Ok(())
    }

    fn invalid_state_cbor_decode(
        err: ciborium::de::Error<std::io::Error>,
    ) -> ConnectorStateStoreError {
        let err = match err {
            ciborium::de::Error::RecursionLimitExceeded => SerializationError::DepthExceeded {
                depth: MAX_DESERIALIZATION_RECURSION_LIMIT + 1,
                max: MAX_CANONICALIZATION_DEPTH,
            },
            other => SerializationError::CborDeserialize(other),
        };
        ConnectorStateStoreError::InvalidStateCbor(err)
    }

    fn validate_stored_state_object(
        &self,
        object_id: ObjectId,
        stored: &StoredObject,
        state: &ConnectorStateObject,
    ) -> Result<()> {
        self.validate_incoming_state_object(state)?;
        if !headers_match(&stored.header, &state.header)? {
            return Err(ConnectorStateStoreError::HeaderBodyMismatch);
        }
        let computed = StoredObject::derive_id(&stored.header, &stored.body, &self.object_id_key)?;
        if computed != object_id {
            return Err(ConnectorStateStoreError::ContentIdMismatch {
                claimed: object_id,
                computed,
            });
        }
        self.ensure_trusted_writer(state)?;
        Self::verify_state_signature(state)?;
        Ok(())
    }

    /// Enforce the read-path writer pin, when one is configured.
    ///
    /// Without a pin this is a no-op: the object is then only bound to its own
    /// embedded writer key by [`Self::verify_state_signature`], which keyed
    /// content-ids protect from non-members but not from zone insiders.
    fn ensure_trusted_writer(&self, state: &ConnectorStateObject) -> Result<()> {
        if let Some(trusted) = &self.trusted_writer_keys
            && !trusted.contains(&state.writer_public_key)
        {
            return Err(ConnectorStateStoreError::UntrustedWriterKey {
                writer_public_key: writer_key_hex(&state.writer_public_key),
            });
        }
        Ok(())
    }

    fn root_belongs_to_store(&self, root: &ConnectorStateRoot) -> bool {
        root.connector_id == self.connector_id
            && root.zone_id == self.zone_id
            && root.instance_id == self.instance_id
    }

    fn state_belongs_to_store(&self, state: &ConnectorStateObject) -> bool {
        state.connector_id == self.connector_id
            && state.zone_id == self.zone_id
            && state.instance_id == self.instance_id
    }

    fn snapshot_belongs_to_store(&self, snapshot: &ConnectorStateSnapshot) -> bool {
        snapshot.connector_id == self.connector_id
            && snapshot.zone_id == self.zone_id
            && snapshot.instance_id == self.instance_id
    }

    fn root_for_head(
        &self,
        state_obj: &ConnectorStateObject,
        head: ObjectId,
    ) -> ConnectorStateRoot {
        let mut header = self.derived_header(
            Self::root_schema_id(),
            state_obj.header.created_at,
            state_obj.header.provenance.clone(),
        );
        header.refs.push(head);
        header.placement.clone_from(&state_obj.header.placement);

        ConnectorStateRoot {
            header,
            connector_id: self.connector_id.clone(),
            instance_id: self.instance_id.clone(),
            zone_id: self.zone_id.clone(),
            model: self.state_model.clone(),
            head: Some(head),
            state_schema_version: 1,
        }
    }

    fn derived_header(
        &self,
        schema: SchemaId,
        created_at: u64,
        provenance: fcp_prelude::Provenance,
    ) -> ObjectHeader {
        ObjectHeader {
            encryption_kind: fcp_core::ObjectEncryptionKind::default(),
            schema,
            zone_id: self.zone_id.clone(),
            created_at,
            provenance,
            refs: Vec::new(),
            foreign_refs: Vec::new(),
            ttl_secs: None,
            placement: None,
        }
    }

    fn expect_schema(kind: &'static str, got: &SchemaId, expected: &SchemaId) -> Result<()> {
        if got == expected {
            return Ok(());
        }
        Err(ConnectorStateStoreError::UnexpectedSchema {
            kind,
            expected: format!("{expected:?}"),
            got: format!("{got:?}"),
        })
    }

    fn expect_connector(&self, got: &ConnectorId) -> Result<()> {
        if got == &self.connector_id {
            return Ok(());
        }
        Err(ConnectorStateStoreError::IdentityMismatch {
            field: "connector_id",
            expected: self.connector_id.to_string(),
            got: got.to_string(),
        })
    }

    fn expect_zone(&self, field: &'static str, got: &ZoneId) -> Result<()> {
        if got == &self.zone_id {
            return Ok(());
        }
        Err(ConnectorStateStoreError::IdentityMismatch {
            field,
            expected: self.zone_id.to_string(),
            got: got.to_string(),
        })
    }

    fn expect_instance(&self, got: Option<&InstanceId>) -> Result<()> {
        if got == self.instance_id.as_ref() {
            return Ok(());
        }
        Err(ConnectorStateStoreError::IdentityMismatch {
            field: "instance_id",
            expected: self
                .instance_id
                .as_ref()
                .map_or_else(|| "<none>".to_string(), ToString::to_string),
            got: got.map_or_else(|| "<none>".to_string(), ToString::to_string),
        })
    }

    fn ensure_requested_connector(
        &self,
        connector_id: &ConnectorId,
    ) -> std::result::Result<(), ConnectorStateError> {
        if connector_id == &self.connector_id {
            return Ok(());
        }
        Err(ConnectorStateError::MalformedState {
            connector_id: connector_id.clone(),
            reason: format!(
                "requested connector_id does not match store connector_id {}",
                self.connector_id
            ),
        })
    }

    fn ensure_write_authorized(
        &self,
        connector_id: &ConnectorId,
        authorization: &ConnectorStateWriteAuthorization,
    ) -> std::result::Result<(), ConnectorStateError> {
        self.ensure_requested_connector(connector_id)?;
        if authorization.connector_id() != connector_id {
            return Err(ConnectorStateError::AuthorizationDenied {
                connector_id: connector_id.clone(),
                reason: format!(
                    "authorization connector {} does not match append connector {}",
                    authorization.connector_id(),
                    connector_id
                ),
            });
        }
        if authorization.zone_id() != &self.zone_id {
            return Err(ConnectorStateError::AuthorizationDenied {
                connector_id: connector_id.clone(),
                reason: format!(
                    "authorization zone {} does not match store zone {}",
                    authorization.zone_id(),
                    self.zone_id
                ),
            });
        }
        if let Some(instance) = &self.instance_id
            && authorization.instance_id() != instance
        {
            return Err(ConnectorStateError::AuthorizationDenied {
                connector_id: connector_id.clone(),
                reason: "append authorization targets a different connector instance".to_string(),
            });
        }
        if let Some(trusted) = &self.trusted_writer_keys
            && !trusted.contains(&authorization.writer_public_key())
        {
            return Err(ConnectorStateError::AuthorizationDenied {
                connector_id: connector_id.clone(),
                reason: format!(
                    "authorization writer key {} is not in the store's trusted writer set",
                    writer_key_hex(&authorization.writer_public_key())
                ),
            });
        }
        Ok(())
    }

    fn record_operation_telemetry(
        &self,
        event_type: &'static str,
        operation: &'static str,
        result: &'static str,
        started: Instant,
    ) {
        let latency_seconds = started.elapsed().as_secs_f64();
        fcp_telemetry::metrics::record_histogram(
            CONNECTOR_STATE_LATENCY_SECONDS_METRIC,
            latency_seconds,
            &[("operation", operation), ("result", result)],
        );
        tracing::info!(
            target: CONNECTOR_STATE_TRACING_TARGET,
            event_type,
            connector_id = %self.connector_id,
            zone_id = %self.zone_id,
            operation,
            result,
            latency_seconds,
            metric_name = CONNECTOR_STATE_LATENCY_SECONDS_METRIC,
        );
    }

    fn record_read_cache_telemetry(&self, operation: &'static str, result: &'static str) {
        let Some(metric_name) = Self::read_cache_metric_for_result(result) else {
            return;
        };
        fcp_telemetry::metrics::increment_counter(
            metric_name,
            &[("operation", operation), ("result", result)],
        );
        if metric_name == CONNECTOR_STATE_FALL_THROUGH_TOTAL_METRIC {
            tracing::info!(
                target: CONNECTOR_STATE_TRACING_TARGET,
                event_type = CONNECTOR_STATE_FALL_THROUGH_EVENT,
                connector_id = %self.connector_id,
                zone_id = %self.zone_id,
                operation,
                cache_result = result,
                canonical_storage = "mesh",
                result = "fcp-store-read",
                metric_name,
                "connector-state cache miss fell through to canonical fcp-store"
            );
        }
    }

    const fn read_cache_metric_for_result(result: &str) -> Option<&'static str> {
        match result.as_bytes() {
            b"hit" => Some(CONNECTOR_STATE_CACHE_HITS_TOTAL_METRIC),
            b"miss" => Some(CONNECTOR_STATE_FALL_THROUGH_TOTAL_METRIC),
            _ => None,
        }
    }

    fn record_write_retry(
        &self,
        operation: &'static str,
        retry_index: u32,
        delay: Duration,
        err: &ConnectorStateStoreError,
    ) {
        tracing::warn!(
            target: CONNECTOR_STATE_TRACING_TARGET,
            event_type = CONNECTOR_STATE_WRITE_RETRY_EVENT,
            connector_id = %self.connector_id,
            zone_id = %self.zone_id,
            operation,
            result = "retry",
            retry_index,
            retry_delay_ms = delay.as_millis(),
            reason = %err,
        );
    }

    const fn is_retryable_write_error(err: &ConnectorStateStoreError) -> bool {
        matches!(
            err,
            ConnectorStateStoreError::ObjectStore(ObjectStoreError::Io(_))
        )
    }

    fn publish_change(
        &self,
        kind: ConnectorStateChangeKind,
        object_id: Option<ObjectId>,
        seq: Option<u64>,
    ) -> ConnectorStateChange {
        if matches!(kind, ConnectorStateChangeKind::RootUpdated) {
            self.change_bus.mark_root_updated();
        }
        let change = ConnectorStateChange {
            connector_id: self.connector_id.clone(),
            instance_id: self.instance_id.clone(),
            zone_id: self.zone_id.clone(),
            kind,
            object_id,
            seq,
            observed_at: Self::now_unix_seconds(),
        };
        let _ = self.change_bus.sender.send(change.clone());
        change
    }

    fn now_unix_seconds() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |duration| duration.as_secs())
    }

    fn to_connector_state_error(&self, err: ConnectorStateStoreError) -> ConnectorStateError {
        match err {
            ConnectorStateStoreError::AppendAuthorization(error) => error,
            ConnectorStateStoreError::ObjectStore(err) => ConnectorStateError::StorageUnavailable {
                connector_id: self.connector_id.clone(),
                reason: err.to_string(),
            },
            ConnectorStateStoreError::ForkDetected {
                root_a,
                root_b,
                head_a,
                head_b,
            } => ConnectorStateError::ForkDetected {
                connector_id: self.connector_id.clone(),
                root_a,
                root_b,
                head_a,
                head_b,
            },
            ConnectorStateStoreError::MissingHead(head) => {
                ConnectorStateError::SnapshotUnavailable {
                    connector_id: self.connector_id.clone(),
                    reason: format!("root references missing state object {head}"),
                }
            }
            ConnectorStateStoreError::SnapshotSigningUnavailable { reason } => {
                ConnectorStateError::SnapshotUnavailable {
                    connector_id: self.connector_id.clone(),
                    reason,
                }
            }
            ConnectorStateStoreError::ReplayLimitExceeded { limit }
            | ConnectorStateStoreError::ReplicaObjectLimitExceeded { limit }
            | ConnectorStateStoreError::ReplicaByteLimitExceeded { limit } => {
                ConnectorStateError::InvalidLimit { limit }
            }
            ConnectorStateStoreError::StaleLease {
                held_seq,
                current_seq,
            } => ConnectorStateError::StaleLease {
                connector_id: self.connector_id.clone(),
                held_seq,
                current_seq,
            },
            ConnectorStateStoreError::WriterLeaseReuse { lease_seq } => {
                ConnectorStateError::AuthorizationDenied {
                    connector_id: self.connector_id.clone(),
                    reason: format!(
                        "singleton writer change requires a strictly newer lease than {lease_seq}"
                    ),
                }
            }
            ConnectorStateStoreError::UnexpectedSchema { .. }
            | ConnectorStateStoreError::IdentityMismatch { .. }
            | ConnectorStateStoreError::HeaderBodyMismatch
            | ConnectorStateStoreError::ContentIdMismatch { .. }
            | ConnectorStateStoreError::MissingLeaseReference(_)
            | ConnectorStateStoreError::EmptyStateCbor
            | ConnectorStateStoreError::InvalidStateCbor(_)
            | ConnectorStateStoreError::InvalidStateSignature(_)
            | ConnectorStateStoreError::InvalidSnapshotSignature(_)
            | ConnectorStateStoreError::SnapshotStateMismatch { .. }
            | ConnectorStateStoreError::SnapshotNotAncestor { .. }
            | ConnectorStateStoreError::SequenceMismatch { .. }
            | ConnectorStateStoreError::SequenceOverflow(_)
            | ConnectorStateStoreError::ChainCycle(_)
            | ConnectorStateStoreError::UntrustedWriterKey { .. }
            | ConnectorStateStoreError::InvalidReplica { .. }
            | ConnectorStateStoreError::ReplicaObjectConflict { .. }
            | ConnectorStateStoreError::InvalidCrdtState { .. }
            | ConnectorStateStoreError::Serialization(_) => ConnectorStateError::MalformedState {
                connector_id: self.connector_id.clone(),
                reason: err.to_string(),
            },
        }
    }
}

#[async_trait::async_trait]
impl ConnectorStateStore for FcpStoreConnectorStateStore {
    async fn read_root(
        &self,
        connector_id: &ConnectorId,
    ) -> std::result::Result<Option<ConnectorStateRoot>, ConnectorStateError> {
        self.ensure_requested_connector(connector_id)?;
        Self::read_root(self)
            .await
            .map(|root| root.map(|(_object_id, root)| root))
            .map_err(|err| self.to_connector_state_error(err))
    }

    async fn append_object(
        &self,
        connector_id: &ConnectorId,
        authorization: &ConnectorStateWriteAuthorization,
        object: ConnectorStateObject,
    ) -> std::result::Result<ConnectorStateAppendOutcome, ConnectorStateError> {
        self.ensure_write_authorized(connector_id, authorization)?;
        authorization.validate_time_at(fcp_prelude::Utc::now())?;
        self.validate_incoming_state_object(&object)
            .map_err(|err| self.to_connector_state_error(err))?;
        Self::verify_authorized_state_signature(&object, authorization)
            .map_err(|err| self.to_connector_state_error(err))?;
        self.append_object_checked(object, &|| {
            authorization
                .validate_time_at(fcp_prelude::Utc::now())
                .map_err(ConnectorStateStoreError::AppendAuthorization)
        })
        .await
        .map_err(|err| self.to_connector_state_error(err))
    }

    async fn read_chain(
        &self,
        connector_id: &ConnectorId,
        after_seq: Option<u64>,
        limit: usize,
    ) -> std::result::Result<Vec<ConnectorStateObject>, ConnectorStateError> {
        self.ensure_requested_connector(connector_id)?;
        Self::read_chain(self, after_seq, limit)
            .await
            .map(|states| {
                states
                    .into_iter()
                    .map(|(_object_id, state)| state)
                    .collect()
            })
            .map_err(|err| self.to_connector_state_error(err))
    }

    async fn canonical_status(
        &self,
        connector_id: &ConnectorId,
    ) -> std::result::Result<ConnectorStateCanonicalStatus, ConnectorStateError> {
        self.ensure_requested_connector(connector_id)?;
        Self::canonical_status(self, None)
            .await
            .map_err(|err| self.to_connector_state_error(err))
    }

    async fn snapshot(
        &self,
        connector_id: &ConnectorId,
    ) -> std::result::Result<ConnectorStateSnapshot, ConnectorStateError> {
        self.ensure_requested_connector(connector_id)?;
        let snapshot_id = Self::snapshot_head(self)
            .await
            .map_err(|err| self.to_connector_state_error(err))?
            .ok_or_else(|| ConnectorStateError::SnapshotUnavailable {
                connector_id: connector_id.clone(),
                reason: "no connector state head exists".to_string(),
            })?;
        self.load_snapshot(&snapshot_id)
            .await
            .map_err(|err| self.to_connector_state_error(err))
    }

    async fn compact(
        &self,
        connector_id: &ConnectorId,
        before_seq: u64,
    ) -> std::result::Result<usize, ConnectorStateError> {
        self.ensure_requested_connector(connector_id)?;
        Self::compact(self, before_seq)
            .await
            .map_err(|err| self.to_connector_state_error(err))
    }

    async fn subscribe_changes(
        &self,
        connector_id: &ConnectorId,
    ) -> std::result::Result<ConnectorStateChangeStream, ConnectorStateError> {
        self.ensure_requested_connector(connector_id)?;
        let receiver = self.change_bus.sender.subscribe();
        let connector_id = self.connector_id.clone();
        Ok(Box::pin(stream::unfold(receiver, move |mut receiver| {
            let connector_id = connector_id.clone();
            async move {
                match receiver.recv().await {
                    Ok(change) => Some((Ok(change), receiver)),
                    Err(broadcast::error::RecvError::Lagged(skipped)) => Some((
                        Err(ConnectorStateError::SubscribeUnavailable {
                            connector_id,
                            reason: format!(
                                "connector-state change stream lagged by {skipped} messages"
                            ),
                        }),
                        receiver,
                    )),
                    Err(broadcast::error::RecvError::Closed) => None,
                }
            }
        })))
    }
}

#[derive(Debug)]
struct ConnectorStateChangeBus {
    sender: broadcast::Sender<ConnectorStateChange>,
    root_generation: AtomicU64,
    append_guard: AsyncMutex<()>,
}

impl ConnectorStateChangeBus {
    fn new() -> Self {
        let (sender, _receiver) = broadcast::channel(CONNECTOR_STATE_CHANGE_BUFFER_CAPACITY);
        Self {
            sender,
            root_generation: AtomicU64::new(0),
            append_guard: AsyncMutex::new(()),
        }
    }

    fn generation(&self) -> u64 {
        self.root_generation.load(Ordering::Acquire)
    }

    fn mark_root_updated(&self) {
        self.root_generation.fetch_add(1, Ordering::AcqRel);
    }
}

/// Invalidate a possibly committed root before an interrupted append releases
/// its serialization gate. This does not claim that a failed put committed;
/// it makes the next reader resolve that uncertainty from storage.
struct PendingRootWrite<'a> {
    change_bus: &'a ConnectorStateChangeBus,
    committed: bool,
}

impl<'a> PendingRootWrite<'a> {
    const fn new(change_bus: &'a ConnectorStateChangeBus) -> Self {
        Self {
            change_bus,
            committed: false,
        }
    }
}

impl Drop for PendingRootWrite<'_> {
    fn drop(&mut self) {
        if !self.committed {
            self.change_bus.mark_root_updated();
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ConnectorStateChangeBusKey {
    object_store_addr: usize,
    connector_id: String,
    zone_id: String,
    instance_id: Option<InstanceId>,
}

type ConnectorStateChangeBusRegistry =
    parking_lot::Mutex<HashMap<ConnectorStateChangeBusKey, Weak<ConnectorStateChangeBus>>>;

fn change_bus_registry() -> &'static ConnectorStateChangeBusRegistry {
    static REGISTRY: OnceLock<ConnectorStateChangeBusRegistry> = OnceLock::new();
    REGISTRY.get_or_init(|| parking_lot::Mutex::new(HashMap::new()))
}

fn shared_change_bus(
    object_store: &Arc<dyn ObjectStore>,
    connector_id: &ConnectorId,
    zone_id: &ZoneId,
    instance_id: Option<&InstanceId>,
) -> Arc<ConnectorStateChangeBus> {
    let key = ConnectorStateChangeBusKey {
        object_store_addr: Arc::as_ptr(object_store).cast::<()>() as usize,
        connector_id: connector_id.to_string(),
        zone_id: zone_id.as_str().to_owned(),
        instance_id: instance_id.cloned(),
    };
    let mut registry = change_bus_registry().lock();
    if let Some(existing) = registry.get(&key).and_then(Weak::upgrade) {
        return existing;
    }

    let change_bus = Arc::new(ConnectorStateChangeBus::new());
    registry.insert(key, Arc::downgrade(&change_bus));
    registry.retain(|_, candidate| candidate.strong_count() > 0);
    change_bus
}

fn headers_match(left: &ObjectHeader, right: &ObjectHeader) -> Result<bool> {
    Ok(fcp_cbor::to_canonical_cbor(left)? == fcp_cbor::to_canonical_cbor(right)?)
}

fn writer_key_hex(key: &[u8; 32]) -> String {
    use std::fmt::Write as _;
    key.iter().fold(String::with_capacity(64), |mut out, byte| {
        write!(out, "{byte:02x}").expect("writing to a String cannot fail");
        out
    })
}

#[cfg(test)]
mod tests {
    use std::panic::{self, AssertUnwindSafe};
    use std::sync::atomic::{AtomicUsize, Ordering};

    use bytes::Bytes;
    use chrono::Duration;
    use fcp_crypto::{cose::CapabilityTokenBuilder, ed25519::Ed25519SigningKey};
    use fcp_prelude::{
        CONNECTOR_STATE_APPEND_OPERATION_ID, CONNECTOR_STATE_WRITE_CAPABILITY_ID,
        CapabilityConstraints, CapabilityToken, CapabilityVerifier, Provenance, Signature,
        connector_state_resource_uri,
    };
    use futures_util::StreamExt;

    use super::*;
    use crate::{
        DurableObjectStore, DurableObjectStoreConfig, MemoryObjectStore, MemoryObjectStoreConfig,
        MemorySymbolStore, MemorySymbolStoreConfig, ObjectSymbolMeta, ObjectTransmissionInfo,
        StoredSymbol, SymbolMeta,
    };

    fn run_async<F, T>(future: F) -> T
    where
        F: std::future::Future<Output = T>,
    {
        fcp_async_core::runtime::block_on_sync(future).expect("runtime")
    }

    fn store() -> Arc<MemoryObjectStore> {
        Arc::new(MemoryObjectStore::new(MemoryObjectStoreConfig::default()))
    }

    fn symbol_store() -> MemorySymbolStore {
        MemorySymbolStore::new(MemorySymbolStoreConfig::default())
    }

    fn object_id_key() -> ObjectIdKey {
        ObjectIdKey::from_bytes([42; 32])
    }

    fn connector_id() -> ConnectorId {
        ConnectorId::from_static("slack:chat:v1")
    }

    fn other_connector_id() -> ConnectorId {
        ConnectorId::from_static("github:request_response:v1")
    }

    fn zone_id() -> ZoneId {
        ZoneId::work()
    }

    fn other_zone_id() -> ZoneId {
        ZoneId::private()
    }

    fn lease_id(seed: u8) -> ObjectId {
        ObjectId::from_bytes([seed; 32])
    }

    fn test_store(object_store: Arc<dyn ObjectStore>) -> FcpStoreConnectorStateStore {
        FcpStoreConnectorStateStore::new(object_store, object_id_key(), connector_id(), zone_id())
            .with_snapshot_signing_key(Arc::new(test_state_signing_key()))
    }

    fn store_snapshot_for_test(
        state_store: &FcpStoreConnectorStateStore,
        snapshot: &ConnectorStateSnapshot,
    ) -> ObjectId {
        let stored = state_store
            .stored_object(&snapshot.header, snapshot, RetentionClass::Pinned)
            .unwrap();
        let object_id = stored.object_id;
        run_async(state_store.object_store.put(stored)).unwrap();
        object_id
    }

    struct FailNthPutObjectStore {
        inner: Arc<dyn ObjectStore>,
        fail_on_put: usize,
        puts: AtomicUsize,
    }

    impl FailNthPutObjectStore {
        fn new(inner: Arc<dyn ObjectStore>, fail_on_put: usize) -> Self {
            Self {
                inner,
                fail_on_put,
                puts: AtomicUsize::new(0),
            }
        }
    }

    #[async_trait::async_trait]
    impl ObjectStore for FailNthPutObjectStore {
        async fn put(&self, object: StoredObject) -> std::result::Result<(), ObjectStoreError> {
            let put_number = self.puts.fetch_add(1, Ordering::SeqCst) + 1;
            if put_number == self.fail_on_put {
                return Err(ObjectStoreError::Io(
                    "simulated connector state put outage".to_string(),
                ));
            }
            self.inner.put(object).await
        }

        async fn get(&self, id: &ObjectId) -> std::result::Result<StoredObject, ObjectStoreError> {
            self.inner.get(id).await
        }

        async fn exists(&self, id: &ObjectId) -> bool {
            self.inner.exists(id).await
        }

        async fn delete(&self, id: &ObjectId) -> std::result::Result<(), ObjectStoreError> {
            self.inner.delete(id).await
        }

        async fn get_header(
            &self,
            id: &ObjectId,
        ) -> std::result::Result<ObjectHeader, ObjectStoreError> {
            self.inner.get_header(id).await
        }

        async fn get_storage_meta(
            &self,
            id: &ObjectId,
        ) -> std::result::Result<StorageMeta, ObjectStoreError> {
            self.inner.get_storage_meta(id).await
        }

        async fn set_retention(
            &self,
            id: &ObjectId,
            retention: RetentionClass,
        ) -> std::result::Result<(), ObjectStoreError> {
            self.inner.set_retention(id, retention).await
        }

        async fn list_zone(&self, zone_id: &ZoneId) -> Vec<ObjectId> {
            self.inner.list_zone(zone_id).await
        }

        async fn storage_used(&self) -> u64 {
            self.inner.storage_used().await
        }

        async fn storage_quota(&self) -> u64 {
            self.inner.storage_quota().await
        }
    }

    /// Hold one real memory-store put at a selected persistence boundary.
    /// Tests poll the competing operations explicitly, without sleep-based
    /// scheduling or an executor-specific task cancellation API.
    struct PausedPutObjectStore {
        inner: Arc<dyn ObjectStore>,
        pause_on_put: usize,
        pause_after_write: bool,
        pause_on_snapshot_get: bool,
        puts: AtomicUsize,
        snapshot_gets: AtomicUsize,
        release: parking_lot::Mutex<(bool, Option<std::task::Waker>)>,
    }

    impl PausedPutObjectStore {
        fn new(pause_on_put: usize, pause_after_write: bool) -> Self {
            Self {
                inner: store(),
                pause_on_put,
                pause_after_write,
                pause_on_snapshot_get: false,
                puts: AtomicUsize::new(0),
                snapshot_gets: AtomicUsize::new(0),
                release: parking_lot::Mutex::new((false, None)),
            }
        }

        fn pause_first_snapshot_get(mut self) -> Self {
            self.pause_on_snapshot_get = true;
            self
        }

        async fn pause(&self) {
            std::future::poll_fn(|cx| {
                let mut release = self.release.lock();
                if release.0 {
                    std::task::Poll::Ready(())
                } else {
                    release.1 = Some(cx.waker().clone());
                    std::task::Poll::Pending
                }
            })
            .await;
        }

        fn release(&self) {
            let waker = {
                let mut release = self.release.lock();
                release.0 = true;
                release.1.take()
            };
            if let Some(waker) = waker {
                waker.wake();
            }
        }
    }

    #[async_trait::async_trait]
    impl ObjectStore for PausedPutObjectStore {
        async fn put(&self, object: StoredObject) -> std::result::Result<(), ObjectStoreError> {
            let put_number = self.puts.fetch_add(1, Ordering::SeqCst) + 1;
            if put_number == self.pause_on_put && !self.pause_after_write {
                self.pause().await;
            }
            self.inner.put(object).await?;
            if put_number == self.pause_on_put && self.pause_after_write {
                self.pause().await;
            }
            Ok(())
        }

        async fn get(&self, id: &ObjectId) -> std::result::Result<StoredObject, ObjectStoreError> {
            let stored = self.inner.get(id).await?;
            if self.pause_on_snapshot_get
                && stored.header.schema == FcpStoreConnectorStateStore::snapshot_schema_id()
                && self.snapshot_gets.fetch_add(1, Ordering::SeqCst) == 0
            {
                self.pause().await;
            }
            Ok(stored)
        }

        async fn exists(&self, id: &ObjectId) -> bool {
            self.inner.exists(id).await
        }

        async fn delete(&self, id: &ObjectId) -> std::result::Result<(), ObjectStoreError> {
            self.inner.delete(id).await
        }

        async fn get_header(
            &self,
            id: &ObjectId,
        ) -> std::result::Result<ObjectHeader, ObjectStoreError> {
            self.inner.get_header(id).await
        }

        async fn get_storage_meta(
            &self,
            id: &ObjectId,
        ) -> std::result::Result<StorageMeta, ObjectStoreError> {
            self.inner.get_storage_meta(id).await
        }

        async fn set_retention(
            &self,
            id: &ObjectId,
            retention: RetentionClass,
        ) -> std::result::Result<(), ObjectStoreError> {
            self.inner.set_retention(id, retention).await
        }

        async fn list_zone(&self, zone_id: &ZoneId) -> Vec<ObjectId> {
            self.inner.list_zone(zone_id).await
        }

        async fn storage_used(&self) -> u64 {
            self.inner.storage_used().await
        }

        async fn storage_quota(&self) -> u64 {
            self.inner.storage_quota().await
        }
    }

    fn capability_constraints_cbor(resource_allow: Vec<String>) -> Vec<u8> {
        let constraints = CapabilityConstraints {
            resource_allow,
            ..Default::default()
        };
        let mut cbor = Vec::new();
        ciborium::into_writer(&constraints, &mut cbor).unwrap();
        cbor
    }

    fn write_authorization_with_key() -> (ConnectorStateWriteAuthorization, Ed25519SigningKey) {
        let connector_id = connector_id();
        let zone_id = zone_id();
        let instance_id = InstanceId::new();
        let signing_key = Ed25519SigningKey::generate();
        let now = fcp_prelude::Utc::now();
        let token = CapabilityToken::from_raw(
            CapabilityTokenBuilder::new()
                .capability_id(CONNECTOR_STATE_WRITE_CAPABILITY_ID)
                .zone_id(zone_id.as_str())
                .target_instance(instance_id.as_str())
                .principal("principal:test")
                .operations(&[CONNECTOR_STATE_APPEND_OPERATION_ID])
                .issuer("node:test")
                .validity(now, now + Duration::hours(1))
                .try_constraints_cbor(&capability_constraints_cbor(vec![
                    connector_state_resource_uri(&connector_id),
                ]))
                .unwrap()
                .sign(&signing_key)
                .unwrap(),
        );
        let verifier = CapabilityVerifier::new(
            signing_key.verifying_key().to_bytes(),
            zone_id.clone(),
            instance_id,
        );
        let authorization = ConnectorStateWriteAuthorization::verify_append_token(
            &verifier,
            token,
            &connector_id,
            &zone_id,
        )
        .unwrap();
        (authorization, signing_key)
    }

    fn write_authorization() -> ConnectorStateWriteAuthorization {
        write_authorization_with_key().0
    }

    fn header(schema: SchemaId, created_at: u64, lease: Option<ObjectId>) -> ObjectHeader {
        ObjectHeader {
            encryption_kind: fcp_core::ObjectEncryptionKind::default(),
            schema,
            zone_id: zone_id(),
            created_at,
            provenance: Provenance::new(zone_id()),
            refs: lease.into_iter().collect(),
            foreign_refs: Vec::new(),
            ttl_secs: None,
            placement: None,
        }
    }

    fn test_state_signing_key() -> Ed25519SigningKey {
        Ed25519SigningKey::from_bytes(&[0x5a; 32]).expect("fixed test signing key should parse")
    }

    fn state(seq: u64, prev: Option<ObjectId>, lease: ObjectId) -> ConnectorStateObject {
        let mut state = ConnectorStateObject {
            header: header(
                FcpStoreConnectorStateStore::state_object_schema_id(),
                1_700_000_000 + seq,
                Some(lease),
            ),
            connector_id: connector_id(),
            instance_id: None,
            zone_id: zone_id(),
            prev,
            seq,
            state_cbor: vec![0xa1, 0x61, b'n', seq as u8],
            updated_at: 1_700_000_000 + seq,
            lease_seq: seq + 10,
            lease_object_id: lease,
            writer_public_key: [0u8; 32],
            signature: Signature::zero(),
        };
        state
            .sign_with(&test_state_signing_key())
            .expect("test connector state should sign");
        state
    }

    fn signed_state(
        seq: u64,
        prev: Option<ObjectId>,
        lease: ObjectId,
        signing_key: &Ed25519SigningKey,
    ) -> ConnectorStateObject {
        let mut state = state(seq, prev, lease);
        state
            .sign_with(signing_key)
            .expect("test connector state should sign");
        state
    }

    fn crdt_state(seq: u64, prev: Option<ObjectId>, lease: ObjectId) -> ConnectorStateObject {
        let mut map = fcp_core::LwwMap::<String, serde_json::Value>::default();
        map.insert(
            "n".to_string(),
            serde_json::json!(seq),
            seq,
            fcp_core::CrdtActorId::new("test"),
        );
        let mut state = state(seq, prev, lease);
        state.state_cbor = fcp_cbor::to_canonical_cbor(&map).unwrap();
        state.sign_with(&test_state_signing_key()).unwrap();
        state
    }

    fn typed_crdt_state(
        seq: u64,
        prev: Option<ObjectId>,
        lease: ObjectId,
        state_cbor: Vec<u8>,
        signing_key: &Ed25519SigningKey,
    ) -> ConnectorStateObject {
        let mut state = state(seq, prev, lease);
        state.state_cbor = state_cbor;
        state.sign_with(signing_key).unwrap();
        state
    }

    fn counter_cbor(counts: &[(&str, u64)]) -> Vec<u8> {
        let mut counter = fcp_core::GCounter::default();
        for (actor, count) in counts {
            counter.increment(fcp_core::CrdtActorId::new(*actor), *count);
        }
        fcp_cbor::to_canonical_cbor(&counter).unwrap()
    }

    fn root_with_head(head: Option<ObjectId>, created_at: u64) -> ConnectorStateRoot {
        let mut root_header = header(
            FcpStoreConnectorStateStore::root_schema_id(),
            created_at,
            None,
        );
        if let Some(head) = head {
            root_header.refs.push(head);
        }
        ConnectorStateRoot {
            header: root_header,
            connector_id: connector_id(),
            instance_id: None,
            zone_id: zone_id(),
            model: ConnectorStateModel::SingletonWriter,
            head,
            state_schema_version: 1,
        }
    }

    fn append_ok(
        state_store: &FcpStoreConnectorStateStore,
        state_obj: ConnectorStateObject,
    ) -> (ObjectId, Option<ObjectId>) {
        let outcome = run_async(state_store.append_object(state_obj)).unwrap();
        match outcome {
            ConnectorStateAppendOutcome::Committed {
                object_id,
                snapshot_object_id,
                ..
            } => (object_id, snapshot_object_id),
            ConnectorStateAppendOutcome::Conflict { .. } => {
                panic!("unexpected conflict");
            }
        }
    }

    fn store_replicated_state_and_root(
        state_store: &FcpStoreConnectorStateStore,
        state_obj: ConnectorStateObject,
    ) -> (ObjectId, ObjectId) {
        // Reproduce object replication: immutable objects can arrive without
        // passing through this adapter's local append or change bus.
        let head = run_async(state_store.store_state_object(state_obj.clone())).unwrap();
        let root = state_store.root_for_head(&state_obj, head);
        let root_id = run_async(state_store.store_root(root)).unwrap();
        (head, root_id)
    }

    fn store_root_symbols(symbol_store: &MemorySymbolStore, root_id: ObjectId) {
        let meta = ObjectSymbolMeta {
            object_id: root_id,
            zone_id: zone_id(),
            oti: ObjectTransmissionInfo {
                transfer_length: 8,
                symbol_size: 4,
                source_blocks: 1,
                sub_blocks: 1,
                alignment: 8,
                payload_hash: None,
            },
            source_symbols: 2,
            first_symbol_at: 1_700_000_000,
        };
        run_async(symbol_store.put_object_meta(meta)).unwrap();

        for (esi, source_node) in [(0, 10), (1, 20)] {
            run_async(symbol_store.put_symbol(StoredSymbol {
                meta: SymbolMeta {
                    object_id: root_id,
                    esi,
                    zone_id: zone_id(),
                    source_node: Some(source_node),
                    stored_at: 1_700_000_001 + u64::from(esi),
                },
                data: Bytes::from_static(b"root"),
            }))
            .unwrap();
        }
    }

    fn catches_unwind<F: FnOnce() + panic::UnwindSafe>(f: F) {
        let result = panic::catch_unwind(AssertUnwindSafe(f));
        assert!(result.is_err());
    }

    #[test]
    fn schema_ids_are_stable() {
        assert_eq!(
            FcpStoreConnectorStateStore::root_schema_id(),
            SchemaId::new("fcp.connector_state", "state_root", Version::new(1, 0, 0))
        );
        assert_eq!(
            FcpStoreConnectorStateStore::state_object_schema_id(),
            SchemaId::new("fcp.connector_state", "state_object", Version::new(1, 0, 0))
        );
        assert_eq!(
            FcpStoreConnectorStateStore::snapshot_schema_id(),
            SchemaId::new(
                "fcp.connector_state",
                "state_snapshot",
                Version::new(1, 0, 0)
            )
        );
    }

    #[test]
    fn cache_marker_name_is_canonical() {
        assert_eq!(CONNECTOR_STATE_CACHE_MARKER, ".fcp-cache-only");
    }

    #[test]
    fn telemetry_contract_names_match_connector_state_acceptance() {
        assert_eq!(CONNECTOR_STATE_READ_EVENT, "fcp.connector_state.read");
        assert_eq!(CONNECTOR_STATE_WRITE_EVENT, "fcp.connector_state.write");
        assert_eq!(
            CONNECTOR_STATE_SNAPSHOT_EVENT,
            "fcp.connector_state.snapshot"
        );
        assert_eq!(CONNECTOR_STATE_COMPACT_EVENT, "fcp.connector_state.compact");
        assert_eq!(
            CONNECTOR_STATE_FALL_THROUGH_EVENT,
            "fcp.connector_state.fall_through"
        );
        assert_eq!(
            CONNECTOR_STATE_WRITES_TOTAL_METRIC,
            "fcp_connector_state_writes_total"
        );
        assert_eq!(
            CONNECTOR_STATE_CACHE_HITS_TOTAL_METRIC,
            "fcp_connector_state_cache_hits_total"
        );
        assert_eq!(
            CONNECTOR_STATE_FALL_THROUGH_TOTAL_METRIC,
            "fcp_connector_state_fall_through_total"
        );
        assert_eq!(
            CONNECTOR_STATE_LATENCY_SECONDS_METRIC,
            "fcp_connector_state_latency_seconds"
        );
    }

    #[test]
    fn read_cache_metric_selection_matches_hit_miss_contract() {
        assert_eq!(
            FcpStoreConnectorStateStore::read_cache_metric_for_result("hit"),
            Some(CONNECTOR_STATE_CACHE_HITS_TOTAL_METRIC)
        );
        assert_eq!(
            FcpStoreConnectorStateStore::read_cache_metric_for_result("miss"),
            Some(CONNECTOR_STATE_FALL_THROUGH_TOTAL_METRIC)
        );
        assert_eq!(
            FcpStoreConnectorStateStore::read_cache_metric_for_result("error"),
            None
        );
    }

    #[test]
    fn read_cache_telemetry_records_hit_and_fall_through_without_panic() {
        let state_store = test_store(store());
        state_store.record_read_cache_telemetry("read", "hit");
        state_store.record_read_cache_telemetry("read", "miss");
        state_store.record_read_cache_telemetry("read", "error");
    }

    #[test]
    fn read_root_empty_store_returns_none() {
        let state_store = test_store(store());
        assert!(run_async(state_store.read_root()).unwrap().is_none());
    }

    #[test]
    fn canonical_status_empty_store_reports_missing_root() {
        let state_store = test_store(store());
        let status = run_async(state_store.canonical_status(None)).unwrap();

        assert_eq!(status.connector_id, connector_id());
        assert!(!status.root_present);
        assert!(status.root_object_id.is_none());
        assert!(status.head_object_id.is_none());
        assert!(status.last_canonical_seq.is_none());
        assert!(status.mesh_replica_count.is_none());
    }

    #[test]
    fn store_root_roundtrips() {
        let state_store = test_store(store());
        let root = root_with_head(None, 11);
        let root_id = run_async(state_store.store_root(root)).unwrap();
        let loaded = run_async(state_store.read_root()).unwrap().unwrap();
        assert_eq!(loaded.0, root_id);
        assert_eq!(loaded.1.head, None);
    }

    #[test]
    fn storing_same_root_is_idempotent() {
        let state_store = test_store(store());
        let root = root_with_head(None, 11);
        let first = run_async(state_store.store_root(root.clone())).unwrap();
        let second = run_async(state_store.store_root(root)).unwrap();
        assert_eq!(first, second);
    }

    #[test]
    fn append_genesis_commits_state_and_root() {
        let object_store = store();
        let state_store = test_store(object_store);
        let outcome = run_async(state_store.append_object(state(0, None, lease_id(1)))).unwrap();
        match outcome {
            ConnectorStateAppendOutcome::Committed { seq, .. } => assert_eq!(seq, 0),
            ConnectorStateAppendOutcome::Conflict { .. } => catches_unwind(|| {}),
        }
        let root = run_async(state_store.read_root()).unwrap().unwrap().1;
        assert!(root.head.is_some());
    }

    #[test]
    fn append_verifies_existing_state_before_publishing_a_durable_root() {
        let directory = tempfile::TempDir::new().unwrap();
        for checkpoint_after_ops in [0, 1] {
            let mut config = DurableObjectStoreConfig::new(
                directory.path().join(checkpoint_after_ops.to_string()),
            );
            config.checkpoint_after_ops = checkpoint_after_ops;
            config.mac_key = Some([0x41; 32]);
            let candidate = state(0, None, lease_id(1));
            let expected = {
                let objects = Arc::new(DurableObjectStore::open(config.clone()).unwrap());
                let adapter = test_store(objects.clone());
                let expected = adapter
                    .stored_object(&candidate.header, &candidate, RetentionClass::Pinned)
                    .unwrap();
                let mut damaged = expected.clone();
                damaged.body.push(0);
                run_async(objects.put(damaged)).unwrap();
                expected
            };
            {
                let objects = Arc::new(DurableObjectStore::open(config.clone()).unwrap());
                let adapter = test_store(objects.clone());
                let error = run_async(adapter.append_object(candidate.clone())).unwrap_err();
                assert!(matches!(
                    error,
                    ConnectorStateStoreError::ContentIdMismatch { claimed, .. }
                        if claimed == expected.object_id
                ));
                assert!(run_async(adapter.read_root()).unwrap().is_none());
                assert_eq!(
                    run_async(objects.list_zone(&zone_id())),
                    [expected.object_id]
                );

                // An exact orphan is an ordinary retry after an interrupted root write.
                run_async(objects.delete(&expected.object_id)).unwrap();
                run_async(objects.put(expected.clone())).unwrap();
                assert_eq!(append_ok(&adapter, candidate.clone()).0, expected.object_id);
            }
            let reopened = test_store(Arc::new(DurableObjectStore::open(config).unwrap()));
            assert_eq!(
                run_async(reopened.read_chain(None, 1)).unwrap()[0].0,
                expected.object_id
            );
        }
    }

    #[test]
    fn read_chain_returns_genesis() {
        let state_store = test_store(store());
        let (head, _) = append_ok(&state_store, state(0, None, lease_id(1)));
        let chain = run_async(state_store.read_chain(None, 10)).unwrap();
        assert_eq!(chain.len(), 1);
        assert_eq!(chain[0].0, head);
        assert_eq!(chain[0].1.seq, 0);
    }

    #[test]
    fn read_chain_follows_committed_root_and_hides_unrooted_state() {
        let object_store = store();
        let state_store = test_store(object_store.clone());
        let orphan = state(7, None, lease_id(7));
        let stored = state_store
            .stored_object(&orphan.header, &orphan, RetentionClass::Pinned)
            .unwrap();
        run_async(object_store.put(stored)).unwrap();

        assert!(run_async(state_store.read_root()).unwrap().is_none());
        assert!(
            run_async(state_store.read_chain(None, 10))
                .unwrap()
                .is_empty()
        );

        let (head, _) = append_ok(&state_store, state(0, None, lease_id(1)));
        let chain = run_async(state_store.read_chain(None, 10)).unwrap();
        assert_eq!(chain.len(), 1);
        assert_eq!(chain[0].0, head);
        assert_eq!(chain[0].1.seq, 0);
        assert_ne!(chain[0].1.lease_object_id, lease_id(7));
    }

    #[test]
    fn read_root_rejects_stored_state_with_invalid_signature() {
        let object_store = store();
        let state_store = test_store(object_store.clone());
        let mut bad_state = state(0, None, lease_id(1));
        bad_state.signature = Signature::zero();
        let stored = state_store
            .stored_object(&bad_state.header, &bad_state, RetentionClass::Pinned)
            .unwrap();
        let bad_head = stored.object_id;
        run_async(object_store.put(stored)).unwrap();
        run_async(state_store.store_root(root_with_head(Some(bad_head), 1_700_000_100))).unwrap();

        let err = run_async(state_store.read_root()).unwrap_err();
        assert!(matches!(
            err,
            ConnectorStateStoreError::InvalidStateSignature(_)
        ));
    }

    #[test]
    fn pinned_read_accepts_trusted_writer_chain() {
        let object_store = store();
        let state_store = test_store(object_store)
            .with_trusted_writer_keys([test_state_signing_key().verifying_key().to_bytes()]);

        let (head0, _) = append_ok(&state_store, state(0, None, lease_id(1)));
        let (head1, _) = append_ok(&state_store, state(1, Some(head0), lease_id(2)));

        let root = run_async(state_store.read_root()).unwrap().unwrap().1;
        assert_eq!(root.head, Some(head1));
        let chain = run_async(state_store.read_chain(None, 10)).unwrap();
        assert_eq!(chain.len(), 2);
    }

    #[test]
    fn pinned_read_rejects_state_from_untrusted_writer() {
        let object_store = store();
        let unpinned = test_store(object_store.clone());
        let (legit_head, _) = append_ok(&unpinned, state(0, None, lease_id(1)));

        // A zone insider holding the shared object-id key plants an otherwise
        // valid continuation: matching sequence and parent, valid content-id
        // and self-signature, but a foreign writer key.
        let insider_key = Ed25519SigningKey::from_bytes(&[0x77; 32]).unwrap();
        let forged = signed_state(1, Some(legit_head), lease_id(9), &insider_key);
        let stored = unpinned
            .stored_object(&forged.header, &forged, RetentionClass::Pinned)
            .unwrap();
        let forged_head = stored.object_id;
        run_async(object_store.put(stored)).unwrap();
        run_async(unpinned.store_root(root_with_head(Some(forged_head), 1_700_000_500))).unwrap();

        // Lineage validation cannot establish writer authority. Without a pin
        // this foreign writer's continuation is accepted; the pin closes that gap.
        let unpinned_root = run_async(unpinned.read_root()).unwrap().unwrap().1;
        assert_eq!(unpinned_root.head, Some(forged_head));
        assert_ne!(unpinned_root.head, Some(legit_head));

        // With the pin, reads fail closed on the untrusted writer key.
        let pinned = test_store(object_store)
            .with_trusted_writer_keys([test_state_signing_key().verifying_key().to_bytes()]);
        let err = run_async(pinned.read_root()).unwrap_err();
        assert!(matches!(
            err,
            ConnectorStateStoreError::UntrustedWriterKey { .. }
        ));
        let err = run_async(pinned.read_chain(None, 10)).unwrap_err();
        assert!(matches!(
            err,
            ConnectorStateStoreError::UntrustedWriterKey { .. }
        ));
    }

    #[test]
    fn trait_append_rejects_authorization_writer_outside_pin() {
        let object_store = store();
        let (authorization, signing_key) = write_authorization_with_key();

        // Pin includes the authorization writer: append commits.
        let matching = test_store(object_store.clone())
            .with_trusted_writer_keys([signing_key.verifying_key().to_bytes()]);
        let outcome = run_async(
            <FcpStoreConnectorStateStore as ConnectorStateStore>::append_object(
                &matching,
                &connector_id(),
                &authorization,
                signed_state(0, None, lease_id(1), &signing_key),
            ),
        )
        .unwrap();
        assert!(matches!(
            outcome,
            ConnectorStateAppendOutcome::Committed { .. }
        ));

        // Pin excludes the authorization writer: append is refused before any
        // object is validated or stored.
        let excluding = test_store(object_store).with_trusted_writer_keys([[0xEE_u8; 32]]);
        let err = run_async(
            <FcpStoreConnectorStateStore as ConnectorStateStore>::append_object(
                &excluding,
                &connector_id(),
                &authorization,
                signed_state(1, None, lease_id(2), &signing_key),
            ),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ConnectorStateError::AuthorizationDenied { .. }
        ));
    }

    #[test]
    fn append_second_object_links_to_previous_head() {
        let state_store = test_store(store());
        let (head0, _) = append_ok(&state_store, state(0, None, lease_id(1)));
        let (head1, _) = append_ok(&state_store, state(1, Some(head0), lease_id(2)));
        let root = run_async(state_store.read_root()).unwrap().unwrap().1;
        assert_eq!(root.head, Some(head1));
    }

    #[test]
    fn append_serializes_shared_store_writers_and_lease_yield() {
        run_async(async {
            let object_store = Arc::new(PausedPutObjectStore::new(3, false));
            let first_store = test_store(object_store.clone());
            // Construct an independent adapter: sharing only a clone's lock
            // would not protect real SDK callers that create fresh adapters.
            let second_store = test_store(object_store.clone());
            let (authorization, signing_key) = write_authorization_with_key();
            let connector = connector_id();
            let base = ConnectorStateStore::append_object(
                &first_store,
                &connector,
                &authorization,
                signed_state(0, None, lease_id(1), &signing_key),
            )
            .await
            .unwrap();
            let ConnectorStateAppendOutcome::Committed {
                object_id: head0, ..
            } = base
            else {
                panic!("initial append must commit");
            };
            assert_eq!(
                second_store.read_root().await.unwrap().unwrap().1.head,
                Some(head0)
            );

            let mut first = Box::pin(ConnectorStateStore::append_object(
                &first_store,
                &connector,
                &authorization,
                signed_state(1, Some(head0), lease_id(2), &signing_key),
            ));
            assert!(futures_util::poll!(first.as_mut()).is_pending());
            assert_eq!(object_store.puts.load(Ordering::SeqCst), 3);

            let mut second = Box::pin(ConnectorStateStore::append_object(
                &second_store,
                &connector,
                &authorization,
                signed_state(1, Some(head0), lease_id(3), &signing_key),
            ));
            assert!(futures_util::poll!(second.as_mut()).is_pending());
            let mut flush = Box::pin(second_store.flush_before_lease_yield());
            assert!(futures_util::poll!(flush.as_mut()).is_pending());
            let mut compact = Box::pin(second_store.compact(u64::MAX));
            assert!(futures_util::poll!(compact.as_mut()).is_pending());
            assert_eq!(object_store.puts.load(Ordering::SeqCst), 3);

            object_store.release();
            let ConnectorStateAppendOutcome::Committed {
                object_id: head1, ..
            } = first.await.unwrap()
            else {
                panic!("first writer must commit");
            };
            assert_eq!(
                second.await.unwrap(),
                ConnectorStateAppendOutcome::Conflict {
                    canonical_head: Some(head1),
                    canonical_seq: Some(1),
                }
            );
            let flush = flush.await.unwrap();
            assert_eq!(flush.head_object_id, Some(head1));
            assert_eq!(flush.last_canonical_seq, Some(1));
            assert_eq!(compact.await.unwrap(), 1);
            assert_eq!(object_store.puts.load(Ordering::SeqCst), 4);
            assert_eq!(object_store.list_zone(&zone_id()).await.len(), 4);
            assert_eq!(
                object_store
                    .get_storage_meta(&head1)
                    .await
                    .unwrap()
                    .retention,
                RetentionClass::Pinned
            );
        });
    }

    #[test]
    fn cancelled_append_after_root_persistence_invalidates_shared_caches() {
        run_async(async {
            let object_store = Arc::new(PausedPutObjectStore::new(4, true));
            let first_store = test_store(object_store.clone());
            let second_store = test_store(object_store.clone());
            let initial = first_store
                .append_object(state(0, None, lease_id(1)))
                .await
                .unwrap();
            let ConnectorStateAppendOutcome::Committed {
                object_id: head0, ..
            } = initial
            else {
                panic!("initial append must commit");
            };
            // Both adapters cache the old root before the response to the
            // following durable root write is deliberately lost.
            assert_eq!(
                first_store.read_root().await.unwrap().unwrap().1.head,
                Some(head0)
            );
            assert_eq!(
                second_store.read_root().await.unwrap().unwrap().1.head,
                Some(head0)
            );
            let next = state(1, Some(head0), lease_id(2));
            let head1 = first_store
                .stored_object(&next.header, &next, RetentionClass::Pinned)
                .unwrap()
                .object_id;
            let mut interrupted = Box::pin(first_store.append_object(next));
            assert!(futures_util::poll!(interrupted.as_mut()).is_pending());
            assert_eq!(object_store.puts.load(Ordering::SeqCst), 4);
            drop(interrupted);

            let conflict = second_store
                .append_object(state(1, Some(head0), lease_id(3)))
                .await
                .unwrap();
            assert_eq!(
                conflict,
                ConnectorStateAppendOutcome::Conflict {
                    canonical_head: Some(head1),
                    canonical_seq: Some(1),
                }
            );
            assert_eq!(object_store.puts.load(Ordering::SeqCst), 4);
            assert_eq!(
                first_store.read_root().await.unwrap().unwrap().1.head,
                Some(head1)
            );
            assert!(matches!(
                second_store
                    .append_object(state(2, Some(head1), lease_id(3)))
                    .await
                    .unwrap(),
                ConnectorStateAppendOutcome::Committed { seq: 2, .. }
            ));
            assert_eq!(second_store.read_chain(None, 10).await.unwrap().len(), 3);
        });
    }

    #[test]
    fn append_publishes_committed_root_before_optional_snapshot_finishes() {
        run_async(async {
            let object_store = Arc::new(PausedPutObjectStore::new(5, false));
            let first_store = test_store(object_store.clone()).with_snapshot_every_entries(2);
            let second_store = test_store(object_store.clone());
            let initial = first_store
                .append_object(state(0, None, lease_id(1)))
                .await
                .unwrap();
            let ConnectorStateAppendOutcome::Committed {
                object_id: head0, ..
            } = initial
            else {
                panic!("initial append must commit");
            };
            assert_eq!(
                second_store.read_root().await.unwrap().unwrap().1.head,
                Some(head0)
            );
            let mut changes =
                ConnectorStateStore::subscribe_changes(&second_store, &connector_id())
                    .await
                    .unwrap();
            let mut next = Box::pin(first_store.append_object(state(1, Some(head0), lease_id(2))));
            assert!(futures_util::poll!(next.as_mut()).is_pending());
            assert_eq!(object_store.puts.load(Ordering::SeqCst), 5);

            for expected in [
                ConnectorStateChangeKind::ObjectAppended,
                ConnectorStateChangeKind::RootUpdated,
            ] {
                let std::task::Poll::Ready(Some(Ok(change))) = futures_util::poll!(changes.next())
                else {
                    panic!("committed root changes must be available while snapshot is pending");
                };
                assert_eq!(change.kind, expected);
                assert_eq!(change.seq, Some(1));
            }
            assert_eq!(
                second_store
                    .canonical_status(None)
                    .await
                    .unwrap()
                    .last_canonical_seq,
                Some(1)
            );
            drop(next);
            assert_eq!(
                second_store
                    .canonical_status(None)
                    .await
                    .unwrap()
                    .last_canonical_seq,
                Some(1)
            );
        });
    }

    #[fcp_async_core::runtime::test]
    async fn singleton_fencing_survives_wal_and_checkpoint_reopen() {
        let temp_dir = tempfile::TempDir::new().unwrap();
        let (authorization, signing_key) = write_authorization_with_key();
        let connector = connector_id();
        for checkpoint_after_ops in [0, 2] {
            let mut config = DurableObjectStoreConfig::new(
                temp_dir.path().join(checkpoint_after_ops.to_string()),
            );
            config.checkpoint_after_ops = checkpoint_after_ops;
            config.mac_key = Some([0x72; 32]);
            let head1 = {
                let state_store =
                    test_store(Arc::new(DurableObjectStore::open(config.clone()).unwrap()));
                let initial = ConnectorStateStore::append_object(
                    &state_store,
                    &connector,
                    &authorization,
                    signed_state(0, None, lease_id(1), &signing_key),
                )
                .await
                .unwrap();
                let ConnectorStateAppendOutcome::Committed {
                    object_id: head0, ..
                } = initial
                else {
                    panic!("initial append must commit");
                };
                let mut handoff = signed_state(1, Some(head0), lease_id(2), &signing_key);
                handoff.lease_seq = 50;
                handoff.sign_with(&signing_key).unwrap();
                let committed = ConnectorStateStore::append_object(
                    &state_store,
                    &connector,
                    &authorization,
                    handoff,
                )
                .await
                .unwrap();
                let ConnectorStateAppendOutcome::Committed { object_id, .. } = committed else {
                    panic!("new lease holder must commit");
                };
                object_id
            };

            let object_store = Arc::new(DurableObjectStore::open(config).unwrap());
            let state_store = test_store(object_store.clone());
            let mut stale = signed_state(2, Some(head1), lease_id(1), &signing_key);
            stale.lease_seq = 10;
            stale.sign_with(&signing_key).unwrap();
            let error =
                ConnectorStateStore::append_object(&state_store, &connector, &authorization, stale)
                    .await
                    .unwrap_err();
            assert_eq!(
                error,
                ConnectorStateError::StaleLease {
                    connector_id: connector.clone(),
                    held_seq: 10,
                    current_seq: 50,
                }
            );
            let serialized = serde_json::to_value(&error).unwrap();
            assert_eq!(serialized["error"], "stale_lease");
            assert_eq!(
                serde_json::from_value::<ConnectorStateError>(serialized).unwrap(),
                error
            );
            assert_eq!(object_store.list_zone(&zone_id()).await.len(), 4);
            assert_eq!(state_store.current_head().await.unwrap().unwrap().0, head1);

            // Renewing a lease can retain its fencing token while changing the
            // lease object's content id; that is not a stale writer.
            let mut renewed = signed_state(2, Some(head1), lease_id(3), &signing_key);
            renewed.lease_seq = 50;
            renewed.sign_with(&signing_key).unwrap();
            assert!(matches!(
                ConnectorStateStore::append_object(
                    &state_store,
                    &connector,
                    &authorization,
                    renewed
                )
                .await
                .unwrap(),
                ConnectorStateAppendOutcome::Committed { seq: 2, .. }
            ));
        }
    }

    #[test]
    fn singleton_fencing_cannot_be_disabled_by_changing_store_model() {
        let object_store = store();
        let state_store = test_store(object_store.clone());
        let (head, _) = append_ok(&state_store, state(0, None, lease_id(1)));
        let crdt = ConnectorStateModel::Crdt {
            crdt_type: fcp_prelude::CrdtType::LwwMap,
        };
        let changed_model = test_store(object_store).with_state_model(crdt.clone());
        let mut stale = state(1, Some(head), lease_id(2));
        stale.lease_seq = 1;
        stale.sign_with(&test_state_signing_key()).unwrap();
        assert!(matches!(
            run_async(changed_model.append_object(stale)),
            Err(ConnectorStateStoreError::IdentityMismatch { field: "model", .. })
        ));

        let crdt_store = test_store(store()).with_state_model(crdt);
        let (crdt_head, _) = append_ok(&crdt_store, crdt_state(0, None, lease_id(1)));
        let mut independent_writer = crdt_state(1, Some(crdt_head), lease_id(2));
        independent_writer.lease_seq = 1;
        independent_writer
            .sign_with(&test_state_signing_key())
            .unwrap();
        assert!(matches!(
            run_async(crdt_store.append_object(independent_writer)).unwrap(),
            ConnectorStateAppendOutcome::Committed { seq: 1, .. }
        ));
    }

    #[fcp_async_core::runtime::test]
    async fn singleton_writer_handoff_requires_a_new_lease_after_durable_reopen() {
        let directory = tempfile::TempDir::new().unwrap();
        let (old_authority, old_key) = write_authorization_with_key();
        let (new_authority, new_key) = write_authorization_with_key();
        let pins = [
            old_key.verifying_key().to_bytes(),
            new_key.verifying_key().to_bytes(),
        ];
        for checkpoint_after_ops in [0, 2] {
            let mut config = DurableObjectStoreConfig::new(
                directory.path().join(checkpoint_after_ops.to_string()),
            );
            config.checkpoint_after_ops = checkpoint_after_ops;
            config.mac_key = Some([0x73; 32]);
            let head0 = {
                let state_store =
                    test_store(Arc::new(DurableObjectStore::open(config.clone()).unwrap()))
                        .with_trusted_writer_keys(pins);
                let committed = ConnectorStateStore::append_object(
                    &state_store,
                    &connector_id(),
                    &old_authority,
                    signed_state(0, None, lease_id(1), &old_key),
                )
                .await
                .unwrap();
                let ConnectorStateAppendOutcome::Committed { object_id, .. } = committed else {
                    panic!("initial writer must commit");
                };
                object_id
            };
            let objects = Arc::new(DurableObjectStore::open(config).unwrap());
            let state_store = test_store(objects.clone()).with_trusted_writer_keys(pins);
            let before = objects.storage_used().await;
            for lease_seq in [9, 10] {
                let mut takeover = signed_state(1, Some(head0), lease_id(2), &new_key);
                takeover.lease_seq = lease_seq;
                takeover.sign_with(&new_key).unwrap();
                let error = ConnectorStateStore::append_object(
                    &state_store,
                    &connector_id(),
                    &new_authority,
                    takeover,
                )
                .await
                .unwrap_err();
                if lease_seq == 10 {
                    assert!(matches!(
                        error,
                        ConnectorStateError::AuthorizationDenied { .. }
                    ));
                    assert!(error.to_string().contains("strictly newer lease than 10"));
                } else {
                    assert!(matches!(error, ConnectorStateError::StaleLease { .. }));
                }
                assert_eq!(objects.storage_used().await, before);
                assert_eq!(state_store.current_head().await.unwrap().unwrap().0, head0);
            }

            let takeover = signed_state(1, Some(head0), lease_id(2), &new_key);
            let committed = ConnectorStateStore::append_object(
                &state_store,
                &connector_id(),
                &new_authority,
                takeover,
            )
            .await
            .unwrap();
            let ConnectorStateAppendOutcome::Committed {
                object_id: head1, ..
            } = committed
            else {
                panic!("new writer with a strictly newer lease must commit");
            };

            // The historical signer remains readable, but cannot reclaim the
            // new writer's token simply by learning its canonical prev pointer.
            let before = objects.storage_used().await;
            let mut old_writer = signed_state(2, Some(head1), lease_id(3), &old_key);
            old_writer.lease_seq = 11;
            old_writer.sign_with(&old_key).unwrap();
            assert!(matches!(
                ConnectorStateStore::append_object(
                    &state_store,
                    &connector_id(),
                    &old_authority,
                    old_writer,
                )
                .await,
                Err(ConnectorStateError::AuthorizationDenied { .. })
            ));
            assert_eq!(objects.storage_used().await, before);

            // Renewal by the same signer may keep the token and replace the
            // lease object's content ID without manufacturing another handoff.
            let mut renewal = signed_state(2, Some(head1), lease_id(4), &new_key);
            renewal.lease_seq = 11;
            renewal.sign_with(&new_key).unwrap();
            assert!(matches!(
                ConnectorStateStore::append_object(
                    &state_store,
                    &connector_id(),
                    &new_authority,
                    renewal,
                )
                .await
                .unwrap(),
                ConnectorStateAppendOutcome::Committed { seq: 2, .. }
            ));
            assert_eq!(state_store.read_chain(None, 10).await.unwrap().len(), 3);
        }
    }

    #[test]
    fn crdt_writer_change_does_not_require_singleton_lease_progression() {
        let state_store = test_store(store()).with_state_model(ConnectorStateModel::Crdt {
            crdt_type: fcp_prelude::CrdtType::LwwMap,
        });
        let (head0, _) = append_ok(&state_store, crdt_state(0, None, lease_id(1)));
        let new_key = Ed25519SigningKey::from_bytes(&[0x79; 32]).unwrap();
        let mut concurrent = crdt_state(1, Some(head0), lease_id(2));
        concurrent.lease_seq = 1;
        concurrent.sign_with(&new_key).unwrap();
        append_ok(&state_store, concurrent);
        assert_eq!(
            run_async(state_store.read_chain(None, 10)).unwrap().len(),
            2
        );
    }

    #[test]
    fn crdt_signed_join_resolves_forks_and_survives_durable_reopen() {
        let directory = tempfile::TempDir::new().unwrap();
        let (authority, writer_a) = write_authorization_with_key();
        let (_, writer_b) = write_authorization_with_key();
        let pins = [
            writer_a.verifying_key().to_bytes(),
            writer_b.verifying_key().to_bytes(),
        ];
        let model = ConnectorStateModel::Crdt {
            crdt_type: fcp_core::CrdtType::GCounter,
        };
        for checkpoint_after_ops in [0, 2] {
            let mut config = DurableObjectStoreConfig::new(
                directory.path().join(checkpoint_after_ops.to_string()),
            );
            config.checkpoint_after_ops = checkpoint_after_ops;
            config.mac_key = Some([0x46; 32]);
            let merged_head = {
                let objects = Arc::new(DurableObjectStore::open(config.clone()).unwrap());
                let adapter = test_store(objects)
                    .with_state_model(model.clone())
                    .with_trusted_writer_keys(pins)
                    .with_snapshot_every_entries(0)
                    .with_snapshot_every_secs(0);
                let (genesis, _) = append_ok(
                    &adapter,
                    typed_crdt_state(0, None, lease_id(1), counter_cbor(&[("a", 1)]), &writer_a),
                );
                append_ok(
                    &adapter,
                    typed_crdt_state(
                        1,
                        Some(genesis),
                        lease_id(2),
                        counter_cbor(&[("a", 2)]),
                        &writer_a,
                    ),
                );
                let (_, branch_root) = store_replicated_state_and_root(
                    &adapter,
                    typed_crdt_state(
                        1,
                        Some(genesis),
                        lease_id(3),
                        counter_cbor(&[("a", 1), ("b", 3)]),
                        &writer_b,
                    ),
                );
                assert!(matches!(
                    run_async(adapter.observe_replicated_root(branch_root)),
                    Err(ConnectorStateStoreError::ForkDetected { .. })
                ));
                assert!(matches!(
                    run_async(ConnectorStateStore::read_root(&adapter, &connector_id())),
                    Err(ConnectorStateError::ForkDetected { .. })
                ));
                assert!(adapter.cached_root().is_none());

                let proposal = run_async(adapter.read_crdt_merge()).unwrap().unwrap();
                assert_eq!(proposal.parent_seq, 1);
                assert_eq!(proposal.required_refs.len(), 1);
                assert_eq!(proposal.state_cbor, counter_cbor(&[("a", 2), ("b", 3)]));
                let mut merged = typed_crdt_state(
                    2,
                    Some(proposal.parent),
                    lease_id(4),
                    proposal.state_cbor,
                    &writer_a,
                );
                merged.header.refs.extend(proposal.required_refs);
                merged.sign_with(&writer_a).unwrap();
                let outcome = run_async(ConnectorStateStore::append_object(
                    &adapter,
                    &connector_id(),
                    &authority,
                    merged,
                ))
                .unwrap();
                let ConnectorStateAppendOutcome::Committed {
                    object_id, seq: 2, ..
                } = outcome
                else {
                    panic!("a signed join must commit through the authorized append boundary");
                };
                assert_eq!(
                    run_async(adapter.read_root()).unwrap().unwrap().1.head,
                    Some(object_id)
                );
                object_id
            };
            let restored = test_store(Arc::new(DurableObjectStore::open(config).unwrap()))
                .with_state_model(model.clone())
                .with_trusted_writer_keys(pins);
            assert_eq!(
                run_async(restored.read_root()).unwrap().unwrap().1.head,
                Some(merged_head)
            );
            let proposal = run_async(restored.read_crdt_merge()).unwrap().unwrap();
            assert_eq!(proposal.parent, merged_head);
            assert!(proposal.required_refs.is_empty());
            assert_eq!(proposal.state_cbor, counter_cbor(&[("a", 2), ("b", 3)]));
        }
    }

    #[test]
    fn crdt_merge_admission_rechecks_concurrent_branches_and_preserves_storage_on_refusal() {
        let objects = store();
        let adapter = test_store(objects.clone()).with_state_model(ConnectorStateModel::Crdt {
            crdt_type: fcp_core::CrdtType::GCounter,
        });
        let key = test_state_signing_key();
        let (genesis, _) = append_ok(
            &adapter,
            typed_crdt_state(0, None, lease_id(1), counter_cbor(&[]), &key),
        );
        append_ok(
            &adapter,
            typed_crdt_state(
                1,
                Some(genesis),
                lease_id(2),
                counter_cbor(&[("a", 2)]),
                &key,
            ),
        );
        store_replicated_state_and_root(
            &adapter,
            typed_crdt_state(
                1,
                Some(genesis),
                lease_id(3),
                counter_cbor(&[("b", 3)]),
                &key,
            ),
        );
        let old = run_async(adapter.read_crdt_merge()).unwrap().unwrap();
        store_replicated_state_and_root(
            &adapter,
            typed_crdt_state(
                1,
                Some(genesis),
                lease_id(4),
                counter_cbor(&[("c", 4)]),
                &key,
            ),
        );
        let objects_before = run_async(objects.list_zone(&zone_id())).len();
        let mut stale = typed_crdt_state(2, Some(old.parent), lease_id(5), old.state_cbor, &key);
        stale.header.refs.extend(old.required_refs);
        stale.sign_with(&key).unwrap();
        assert!(matches!(
            run_async(adapter.append_object(stale)),
            Err(ConnectorStateStoreError::InvalidCrdtState { .. })
        ));
        assert_eq!(
            run_async(objects.list_zone(&zone_id())).len(),
            objects_before
        );

        let current = run_async(adapter.read_crdt_merge()).unwrap().unwrap();
        assert_eq!(
            current.state_cbor,
            counter_cbor(&[("a", 2), ("b", 3), ("c", 4)])
        );
        let mut missing_refs = typed_crdt_state(
            2,
            Some(current.parent),
            lease_id(5),
            current.state_cbor.clone(),
            &key,
        );
        assert!(matches!(
            run_async(adapter.append_object(missing_refs.clone())),
            Err(ConnectorStateStoreError::InvalidCrdtState { .. })
        ));
        assert_eq!(
            run_async(objects.list_zone(&zone_id())).len(),
            objects_before
        );
        missing_refs.header.refs.extend(current.required_refs);
        missing_refs.sign_with(&key).unwrap();
        let (merged, _) = append_ok(&adapter, missing_refs);

        let regressive = typed_crdt_state(
            3,
            Some(merged),
            lease_id(6),
            counter_cbor(&[("a", 1), ("b", 3), ("c", 4)]),
            &key,
        );
        assert!(matches!(
            run_async(adapter.append_object(regressive)),
            Err(ConnectorStateStoreError::InvalidCrdtState { .. })
        ));
        assert_eq!(
            run_async(adapter.read_root()).unwrap().unwrap().1.head,
            Some(merged)
        );
    }

    #[test]
    fn crdt_recovery_bounds_cover_all_roots_and_unique_states() {
        let objects = store();
        let adapter = test_store(objects.clone())
            .with_state_model(ConnectorStateModel::Crdt {
                crdt_type: fcp_core::CrdtType::GCounter,
            })
            .with_snapshot_every_entries(0)
            .with_snapshot_every_secs(0);
        let key = test_state_signing_key();
        let (genesis, _) = append_ok(
            &adapter,
            typed_crdt_state(0, None, lease_id(1), counter_cbor(&[]), &key),
        );
        append_ok(
            &adapter,
            typed_crdt_state(
                1,
                Some(genesis),
                lease_id(2),
                counter_cbor(&[("a", 2)]),
                &key,
            ),
        );
        store_replicated_state_and_root(
            &adapter,
            typed_crdt_state(
                1,
                Some(genesis),
                lease_id(3),
                counter_cbor(&[("b", 3)]),
                &key,
            ),
        );
        let ids = run_async(objects.list_zone(&zone_id()));
        let bytes = ids
            .iter()
            .map(|id| {
                let stored = run_async(objects.get(id)).unwrap();
                StoredObject::canonical_bytes(&stored.header, &stored.body)
                    .unwrap()
                    .len()
            })
            .sum::<usize>();
        let exact = adapter
            .clone()
            .with_crdt_recovery_limits(ConnectorStateReplicaLimits {
                max_objects: ids.len(),
                max_bytes: bytes,
            });
        assert!(run_async(exact.read_crdt_merge()).unwrap().is_some());
        let object_limited =
            adapter
                .clone()
                .with_crdt_recovery_limits(ConnectorStateReplicaLimits {
                    max_objects: ids.len() - 1,
                    max_bytes: bytes,
                });
        assert!(matches!(
            run_async(object_limited.read_crdt_merge()),
            Err(ConnectorStateStoreError::ReplicaObjectLimitExceeded { .. })
        ));
        let byte_limited = adapter
            .clone()
            .with_crdt_recovery_limits(ConnectorStateReplicaLimits {
                max_objects: ids.len(),
                max_bytes: bytes - 1,
            });
        assert!(matches!(
            run_async(byte_limited.read_crdt_merge()),
            Err(ConnectorStateStoreError::ReplicaByteLimitExceeded { .. })
        ));
        let tiny = adapter.with_crdt_recovery_limits(ConnectorStateReplicaLimits {
            max_objects: ids.len(),
            max_bytes: 1,
        });
        assert!(matches!(
            run_async(tiny.read_root()),
            Err(ConnectorStateStoreError::ReplicaByteLimitExceeded { .. })
        ));
        assert!(tiny.cached_root().is_none());
        assert_eq!(run_async(objects.list_zone(&zone_id())).len(), ids.len());
    }

    #[test]
    fn crdt_recovery_authenticates_losing_branches_and_refuses_ambiguous_lww_clocks() {
        let objects = store();
        let adapter = test_store(objects.clone()).with_state_model(ConnectorStateModel::Crdt {
            crdt_type: fcp_core::CrdtType::LwwMap,
        });
        let key = test_state_signing_key();
        let empty =
            fcp_cbor::to_canonical_cbor(&fcp_core::LwwMap::<String, serde_json::Value>::default())
                .unwrap();
        let (genesis, _) = append_ok(
            &adapter,
            typed_crdt_state(0, None, lease_id(1), empty, &key),
        );
        let payload = |value| {
            let mut map = fcp_core::LwwMap::<String, serde_json::Value>::default();
            map.insert(
                "same".to_string(),
                serde_json::json!(value),
                10,
                fcp_core::CrdtActorId::new("equivocating"),
            );
            fcp_cbor::to_canonical_cbor(&map).unwrap()
        };
        append_ok(
            &adapter,
            typed_crdt_state(1, Some(genesis), lease_id(2), payload(1), &key),
        );
        let (_, root) = store_replicated_state_and_root(
            &adapter,
            typed_crdt_state(1, Some(genesis), lease_id(3), payload(2), &key),
        );
        assert!(matches!(
            run_async(adapter.observe_replicated_root(root)),
            Err(ConnectorStateStoreError::InvalidCrdtState { .. })
        ));
        assert!(matches!(
            run_async(adapter.read_crdt_merge()),
            Err(ConnectorStateStoreError::InvalidCrdtState { .. })
        ));
        assert!(adapter.cached_root().is_none());

        let objects = store();
        let adapter = test_store(objects)
            .with_state_model(ConnectorStateModel::Crdt {
                crdt_type: fcp_core::CrdtType::GCounter,
            })
            .with_trusted_writer_keys([key.verifying_key().to_bytes()]);
        let (genesis, _) = append_ok(
            &adapter,
            typed_crdt_state(0, None, lease_id(1), counter_cbor(&[]), &key),
        );
        let (head1, _) = append_ok(
            &adapter,
            typed_crdt_state(
                1,
                Some(genesis),
                lease_id(2),
                counter_cbor(&[("a", 1)]),
                &key,
            ),
        );
        append_ok(
            &adapter,
            typed_crdt_state(2, Some(head1), lease_id(3), counter_cbor(&[("a", 2)]), &key),
        );
        let untrusted = Ed25519SigningKey::from_bytes(&[0x61; 32]).unwrap();
        let (_, root) = store_replicated_state_and_root(
            &adapter,
            typed_crdt_state(
                1,
                Some(genesis),
                lease_id(4),
                counter_cbor(&[("b", 3)]),
                &untrusted,
            ),
        );
        assert!(matches!(
            run_async(adapter.observe_replicated_root(root)),
            Err(ConnectorStateStoreError::UntrustedWriterKey { .. })
        ));
        assert!(matches!(
            run_async(adapter.read_crdt_merge()),
            Err(ConnectorStateStoreError::UntrustedWriterKey { .. })
        ));
    }

    #[test]
    fn crdt_observed_remove_join_preserves_tombstones_and_schema() {
        let key = test_state_signing_key();
        let adapter = test_store(store()).with_state_model(ConnectorStateModel::Crdt {
            crdt_type: fcp_core::CrdtType::OrSet,
        });
        let mut original = fcp_core::OrSet::<String>::default();
        original.add(
            "removed".to_string(),
            fcp_core::OrSetTag::new(fcp_core::CrdtActorId::new("a"), 1),
        );
        let (genesis, _) = append_ok(
            &adapter,
            typed_crdt_state(
                0,
                None,
                lease_id(1),
                fcp_cbor::to_canonical_cbor(&original).unwrap(),
                &key,
            ),
        );
        let mut removed = original.clone();
        removed.remove_observed(&"removed".to_string());
        append_ok(
            &adapter,
            typed_crdt_state(
                1,
                Some(genesis),
                lease_id(2),
                fcp_cbor::to_canonical_cbor(&removed).unwrap(),
                &key,
            ),
        );
        let mut concurrent = original;
        concurrent.add(
            "retained".to_string(),
            fcp_core::OrSetTag::new(fcp_core::CrdtActorId::new("b"), 1),
        );
        store_replicated_state_and_root(
            &adapter,
            typed_crdt_state(
                1,
                Some(genesis),
                lease_id(3),
                fcp_cbor::to_canonical_cbor(&concurrent).unwrap(),
                &key,
            ),
        );
        let merge = run_async(adapter.read_crdt_merge()).unwrap().unwrap();
        let joined: fcp_core::OrSet<String> =
            ciborium::from_reader(merge.state_cbor.as_slice()).unwrap();
        assert!(!joined.contains(&"removed".to_string()));
        assert!(joined.contains(&"retained".to_string()));
        let mut update =
            typed_crdt_state(2, Some(merge.parent), lease_id(4), merge.state_cbor, &key);
        update.header.refs.extend(merge.required_refs);
        update.sign_with(&key).unwrap();
        let (head, _) = append_ok(&adapter, update);
        assert_eq!(
            run_async(adapter.read_root()).unwrap().unwrap().1.head,
            Some(head)
        );

        let wrong_type =
            typed_crdt_state(3, Some(head), lease_id(5), counter_cbor(&[("a", 9)]), &key);
        assert!(matches!(
            run_async(adapter.append_object(wrong_type)),
            Err(ConnectorStateStoreError::InvalidCrdtState { .. })
        ));
        let mut unsigned_join = typed_crdt_state(
            3,
            Some(head),
            lease_id(5),
            fcp_cbor::to_canonical_cbor(&joined).unwrap(),
            &key,
        );
        unsigned_join.header.refs.push(head);
        let (authority, _) = write_authorization_with_key();
        assert!(matches!(
            run_async(ConnectorStateStore::append_object(
                &adapter,
                &connector_id(),
                &authority,
                unsigned_join
            )),
            Err(ConnectorStateError::MalformedState { .. })
        ));
    }

    #[test]
    fn crdt_merge_sources_remain_authenticated_without_historical_roots() {
        let source = store();
        let genesis_key = test_state_signing_key();
        let writer_a = Ed25519SigningKey::from_bytes(&[0x51; 32]).unwrap();
        let writer_b = Ed25519SigningKey::from_bytes(&[0x52; 32]).unwrap();
        let pins = [
            genesis_key.verifying_key().to_bytes(),
            writer_a.verifying_key().to_bytes(),
            writer_b.verifying_key().to_bytes(),
        ];
        let model = ConnectorStateModel::Crdt {
            crdt_type: fcp_core::CrdtType::GCounter,
        };
        let adapter = test_store(source.clone())
            .with_state_model(model.clone())
            .with_trusted_writer_keys(pins)
            .with_snapshot_every_entries(0)
            .with_snapshot_every_secs(0);
        let (genesis, _) = append_ok(
            &adapter,
            typed_crdt_state(0, None, lease_id(1), counter_cbor(&[]), &genesis_key),
        );
        append_ok(
            &adapter,
            typed_crdt_state(
                1,
                Some(genesis),
                lease_id(2),
                counter_cbor(&[("a", 2)]),
                &writer_a,
            ),
        );
        store_replicated_state_and_root(
            &adapter,
            typed_crdt_state(
                1,
                Some(genesis),
                lease_id(3),
                counter_cbor(&[("b", 3)]),
                &writer_b,
            ),
        );
        let merge = run_async(adapter.read_crdt_merge()).unwrap().unwrap();
        let merge_source = merge.required_refs[0];
        let source_key = run_async(adapter.load_state_object(&merge_source))
            .unwrap()
            .1
            .writer_public_key;
        let mut merged = typed_crdt_state(
            2,
            Some(merge.parent),
            lease_id(4),
            merge.state_cbor,
            &genesis_key,
        );
        merged.header.refs.extend(merge.required_refs);
        merged.sign_with(&genesis_key).unwrap();
        let (head, _) = append_ok(&adapter, merged);
        let current_root = run_async(adapter.read_root()).unwrap().unwrap().0;

        for mode in ["complete", "missing", "disguised"] {
            let target = store();
            for id in run_async(source.list_zone(&zone_id())) {
                let mut object = run_async(source.get(&id)).unwrap();
                if object.header.schema == FcpStoreConnectorStateStore::root_schema_id()
                    && id != current_root
                {
                    continue;
                }
                if id == merge_source {
                    if mode == "missing" {
                        continue;
                    }
                    if mode == "disguised" {
                        object.header.schema =
                            SchemaId::new("test", "opaque_payload", Version::new(1, 0, 0));
                        object.body = vec![0xf6];
                    }
                }
                run_async(target.put(object)).unwrap();
            }
            let reader = test_store(target.clone())
                .with_state_model(model.clone())
                .with_trusted_writer_keys(pins);
            if mode == "complete" {
                assert_eq!(
                    run_async(reader.read_root()).unwrap().unwrap().1.head,
                    Some(head)
                );
                let restricted = test_store(target)
                    .with_state_model(model.clone())
                    .with_trusted_writer_keys(pins.into_iter().filter(|key| *key != source_key));
                assert!(matches!(
                    run_async(restricted.read_root()),
                    Err(ConnectorStateStoreError::UntrustedWriterKey { .. })
                ));
            } else if mode == "missing" {
                assert!(
                    matches!(run_async(reader.read_root()), Err(ConnectorStateStoreError::MissingHead(id)) if id == merge_source)
                );
            } else {
                assert!(matches!(
                    run_async(reader.read_root()),
                    Err(ConnectorStateStoreError::ContentIdMismatch { .. })
                ));
            }
        }
    }

    #[test]
    fn crdt_admission_reserves_recoverable_capacity_and_refuses_unknown_references() {
        let objects = store();
        let key = test_state_signing_key();
        let model = ConnectorStateModel::Crdt {
            crdt_type: fcp_core::CrdtType::GCounter,
        };
        let adapter = test_store(objects.clone())
            .with_state_model(model)
            .with_snapshot_every_entries(0)
            .with_snapshot_every_secs(0);
        let genesis = typed_crdt_state(0, None, lease_id(1), counter_cbor(&[]), &key);
        let zero = adapter
            .clone()
            .with_crdt_recovery_limits(ConnectorStateReplicaLimits {
                max_objects: 0,
                max_bytes: 0,
            });
        assert!(matches!(
            run_async(zero.append_object(genesis.clone())),
            Err(ConnectorStateStoreError::ReplicaObjectLimitExceeded { .. })
        ));
        assert!(run_async(objects.list_zone(&zone_id())).is_empty());
        let (head, _) = append_ok(&adapter, genesis);
        let ids = run_async(objects.list_zone(&zone_id()));
        let bytes = ids
            .iter()
            .map(|id| {
                let object = run_async(objects.get(id)).unwrap();
                StoredObject::canonical_bytes(&object.header, &object.body)
                    .unwrap()
                    .len()
            })
            .sum::<usize>();
        let next = typed_crdt_state(1, Some(head), lease_id(2), counter_cbor(&[("a", 1)]), &key);
        let exact = adapter
            .clone()
            .with_crdt_recovery_limits(ConnectorStateReplicaLimits {
                max_objects: ids.len(),
                max_bytes: bytes,
            });
        assert!(run_async(exact.read_root()).unwrap().is_some());
        assert!(run_async(exact.append_object(next.clone())).is_err());
        assert!(run_async(exact.read_root()).unwrap().is_some());
        assert_eq!(run_async(objects.list_zone(&zone_id())).len(), ids.len());
        let byte_limited = adapter
            .clone()
            .with_crdt_recovery_limits(ConnectorStateReplicaLimits {
                max_objects: 100,
                max_bytes: bytes,
            });
        assert!(matches!(
            run_async(byte_limited.append_object(next.clone())),
            Err(ConnectorStateStoreError::ReplicaByteLimitExceeded { .. })
        ));
        assert_eq!(run_async(objects.list_zone(&zone_id())).len(), ids.len());

        let mut missing = next;
        missing.header.refs.push(lease_id(0xe1));
        missing.sign_with(&key).unwrap();
        assert!(matches!(
            run_async(adapter.append_object(missing)),
            Err(ConnectorStateStoreError::MissingHead(_))
        ));
        assert_eq!(run_async(objects.list_zone(&zone_id())).len(), ids.len());
        assert_eq!(
            run_async(adapter.read_root()).unwrap().unwrap().1.head,
            Some(head)
        );
    }

    #[test]
    fn crdt_genesis_cannot_downgrade_an_empty_root_schema() {
        let objects = store();
        let adapter = test_store(objects.clone()).with_state_model(ConnectorStateModel::Crdt {
            crdt_type: fcp_core::CrdtType::GCounter,
        });
        let mut root = ConnectorStateRoot::crdt(
            header(
                FcpStoreConnectorStateStore::root_schema_id(),
                1_700_000_000,
                None,
            ),
            connector_id(),
            zone_id(),
            fcp_core::CrdtType::GCounter,
        );
        root.state_schema_version = 2;
        let root_id = run_async(adapter.store_root(root)).unwrap();
        assert!(run_async(adapter.read_crdt_merge()).unwrap().is_none());
        let genesis = typed_crdt_state(
            0,
            None,
            lease_id(1),
            counter_cbor(&[]),
            &test_state_signing_key(),
        );
        assert!(matches!(
            run_async(adapter.append_object(genesis)),
            Err(ConnectorStateStoreError::InvalidCrdtState { .. })
        ));
        assert_eq!(run_async(objects.list_zone(&zone_id())), vec![root_id]);
        assert_eq!(
            run_async(adapter.read_root())
                .unwrap()
                .unwrap()
                .1
                .state_schema_version,
            2
        );
    }

    #[test]
    fn crdt_merge_references_only_the_unrepresented_branch_frontier() {
        let adapter = test_store(store()).with_state_model(ConnectorStateModel::Crdt {
            crdt_type: fcp_core::CrdtType::GCounter,
        });
        let key = test_state_signing_key();
        let (genesis, _) = append_ok(
            &adapter,
            typed_crdt_state(0, None, lease_id(1), counter_cbor(&[]), &key),
        );
        let mut head_a = genesis;
        let mut head_b = genesis;
        for seq in 1..=3 {
            head_a = store_replicated_state_and_root(
                &adapter,
                typed_crdt_state(
                    seq,
                    Some(head_a),
                    lease_id(2),
                    counter_cbor(&[("a", seq)]),
                    &key,
                ),
            )
            .0;
            head_b = store_replicated_state_and_root(
                &adapter,
                typed_crdt_state(
                    seq,
                    Some(head_b),
                    lease_id(3),
                    counter_cbor(&[("b", seq)]),
                    &key,
                ),
            )
            .0;
        }
        let proposal = run_async(adapter.read_crdt_merge()).unwrap().unwrap();
        assert_eq!(proposal.parent_seq, 3);
        assert_eq!(proposal.required_refs.len(), 1);
        assert!(
            proposal.required_refs.contains(&head_a) || proposal.required_refs.contains(&head_b)
        );
        assert_eq!(proposal.state_cbor, counter_cbor(&[("a", 3), ("b", 3)]));
        let mut merged = typed_crdt_state(
            4,
            Some(proposal.parent),
            lease_id(4),
            proposal.state_cbor,
            &key,
        );
        merged.header.refs.extend(proposal.required_refs);
        merged.sign_with(&key).unwrap();
        let (head, _) = append_ok(&adapter, merged);
        assert_eq!(
            run_async(adapter.read_root()).unwrap().unwrap().1.head,
            Some(head)
        );
    }

    #[fcp_async_core::runtime::test]
    async fn append_rechecks_signed_time_bounds_after_queueing_and_before_retries() {
        let (authority, key) = write_authorization_with_key();
        let now = fcp_prelude::Utc::now();
        let expired = now + Duration::hours(2);
        let genesis = signed_state(0, None, lease_id(1), &key);
        let directory = tempfile::TempDir::new().unwrap();
        let queued_objects = Arc::new(
            DurableObjectStore::open(DurableObjectStoreConfig::new(
                directory.path().join("queued"),
            ))
            .unwrap(),
        );
        let queued = test_store(queued_objects.clone());
        let elapsed = std::sync::atomic::AtomicBool::new(false);
        let check = || {
            let time = if elapsed.load(Ordering::SeqCst) { expired } else { now };
            authority
                .validate_time_at(time)
                .map_err(ConnectorStateStoreError::AppendAuthorization)
        };
        let held = queued.change_bus.append_guard.lock().await;
        let mut waiting = Box::pin(queued.append_object_checked(genesis.clone(), &check));
        assert!(futures_util::poll!(waiting.as_mut()).is_pending());
        elapsed.store(true, Ordering::SeqCst);
        drop(held);
        assert!(matches!(
            waiting.await,
            Err(ConnectorStateStoreError::AppendAuthorization(_))
        ));
        assert!(queued_objects.list_zone(&zone_id()).await.is_empty());

        // Advance the clock after the indicated backing-store submission.
        // A failed root may leave an unrooted state, never a canonical head.
        for (fail_on, expire_after, submitted, retained, committed) in [
            (1, 1, 1, 0, false),          // first state put failed
            (usize::MAX, 1, 1, 1, false), // state persisted, root not submitted
            (2, 2, 2, 1, false),          // first root put failed
            (usize::MAX, 2, 2, 2, true),  // root already admitted
        ] {
            let path = directory.path().join(format!("{fail_on}-{expire_after}"));
            let durable = Arc::new(
                DurableObjectStore::open(DurableObjectStoreConfig::new(path)).unwrap(),
            );
            let backing = Arc::new(FailNthPutObjectStore::new(durable.clone(), fail_on));
            let retry = BackoffPolicy::new(
                1,
                std::time::Duration::ZERO,
                std::time::Duration::ZERO,
                1.0,
            );
            let adapter = test_store(backing.clone())
                .with_state_object_write_retry_policy(retry)
                .with_root_write_retry_policy(retry)
                .with_snapshot_every_entries(0)
                .with_snapshot_every_secs(0);
            let result = adapter
                .append_object_checked(genesis.clone(), &|| {
                    let time = if backing.puts.load(Ordering::SeqCst) >= expire_after {
                        expired
                    } else {
                        now
                    };
                    authority
                        .validate_time_at(time)
                        .map_err(ConnectorStateStoreError::AppendAuthorization)
                })
                .await;
            if committed {
                assert!(matches!(
                    result,
                    Ok(ConnectorStateAppendOutcome::Committed { .. })
                ));
            } else {
                assert!(matches!(
                    result,
                    Err(ConnectorStateStoreError::AppendAuthorization(_))
                ));
            }
            assert_eq!(backing.puts.load(Ordering::SeqCst), submitted);
            assert_eq!(durable.list_zone(&zone_id()).await.len(), retained);
            assert_eq!(adapter.read_root().await.unwrap().is_some(), committed);
        }
    }

    #[test]
    fn append_retries_transient_state_object_write_with_policy() {
        let inner: Arc<dyn ObjectStore> = store();
        let object_store: Arc<dyn ObjectStore> = Arc::new(FailNthPutObjectStore::new(inner, 1));
        let state_store = test_store(object_store).with_state_object_write_retry_policy(
            BackoffPolicy::new(1, std::time::Duration::ZERO, std::time::Duration::ZERO, 1.0),
        );

        let (head, _) = append_ok(&state_store, state(0, None, lease_id(1)));

        let root = run_async(state_store.read_root()).unwrap().unwrap().1;
        assert_eq!(root.head, Some(head));
        let chain = run_async(state_store.read_chain(None, 10)).unwrap();
        assert_eq!(chain.len(), 1);
        assert_eq!(chain[0].1.seq, 0);
        assert_eq!(chain[0].1.lease_object_id, lease_id(1));
    }

    #[test]
    fn append_commits_when_post_root_snapshot_write_fails() {
        let inner: Arc<dyn ObjectStore> = store();
        let object_store: Arc<dyn ObjectStore> = Arc::new(FailNthPutObjectStore::new(inner, 3));
        let state_store = test_store(object_store).with_snapshot_every_entries(1);

        let outcome = run_async(state_store.append_object(state(0, None, lease_id(1)))).unwrap();
        let ConnectorStateAppendOutcome::Committed {
            object_id,
            root_object_id,
            seq,
            snapshot_object_id,
        } = outcome
        else {
            panic!("post-root snapshot failure must not report a conflict");
        };

        assert_eq!(seq, 0);
        assert!(snapshot_object_id.is_none());
        let root = run_async(state_store.read_root()).unwrap().unwrap().1;
        assert_eq!(root.head, Some(object_id));
        assert!(root.header.refs.contains(&object_id));

        let stored_root = run_async(state_store.object_store.get(&root_object_id)).unwrap();
        assert_eq!(
            stored_root.header.schema,
            FcpStoreConnectorStateStore::root_schema_id()
        );

        let chain = run_async(state_store.read_chain(None, 10)).unwrap();
        assert_eq!(chain.len(), 1);
        assert_eq!(chain[0].0, object_id);
        assert_eq!(chain[0].1.seq, 0);
        assert!(run_async(state_store.latest_snapshot()).unwrap().is_none());
    }

    #[test]
    fn read_root_prefers_highest_head_sequence_over_newer_stale_root() {
        let state_store = test_store(store());
        let (head0, _) = append_ok(&state_store, state(0, None, lease_id(1)));
        let (head1, _) = append_ok(&state_store, state(1, Some(head0), lease_id(2)));
        run_async(state_store.store_root(root_with_head(Some(head0), 9_999_999_999))).unwrap();

        let root = run_async(state_store.read_root()).unwrap().unwrap().1;
        assert_eq!(root.head, Some(head1));

        let chain = run_async(state_store.read_chain(None, 10)).unwrap();
        assert_eq!(chain.len(), 2);
        assert_eq!(chain[0].1.seq, 0);
        assert_eq!(chain[1].1.seq, 1);
    }

    #[test]
    fn singleton_fork_blocks_public_reads_and_cached_append() {
        let object_store = store();
        let (authorization, signing_key) = write_authorization_with_key();
        let state_store = test_store(object_store.clone())
            .with_trusted_writer_keys([signing_key.verifying_key().to_bytes()])
            .with_snapshot_every_entries(0)
            .with_snapshot_every_secs(0);
        let connector = connector_id();
        let initial = run_async(ConnectorStateStore::append_object(
            &state_store,
            &connector,
            &authorization,
            signed_state(0, None, lease_id(1), &signing_key),
        ))
        .unwrap();
        let ConnectorStateAppendOutcome::Committed {
            object_id: head0, ..
        } = initial
        else {
            panic!("genesis must commit");
        };
        let committed = run_async(ConnectorStateStore::append_object(
            &state_store,
            &connector,
            &authorization,
            signed_state(1, Some(head0), lease_id(2), &signing_key),
        ))
        .unwrap();
        let ConnectorStateAppendOutcome::Committed {
            object_id: head1,
            root_object_id: root1,
            ..
        } = committed
        else {
            panic!("first branch must commit");
        };
        assert_eq!(
            run_async(state_store.read_root()).unwrap().unwrap().0,
            root1
        );

        let (other_head, other_root) = store_replicated_state_and_root(
            &state_store,
            signed_state(1, Some(head0), lease_id(3), &signing_key),
        );
        let object_count = run_async(object_store.list_zone(&zone_id())).len();

        // No announcement was delivered. The mutation boundary must bypass the
        // formerly valid cached root and discover the replicated competing root.
        let error = run_async(ConnectorStateStore::append_object(
            &state_store,
            &connector,
            &authorization,
            signed_state(2, Some(head1), lease_id(4), &signing_key),
        ))
        .unwrap_err();
        let ConnectorStateError::ForkDetected {
            root_a,
            root_b,
            head_a,
            head_b,
            ..
        } = &error
        else {
            panic!("expected a typed fork refusal, got {error:?}");
        };
        assert_eq!(
            HashSet::from([*root_a, *root_b]),
            HashSet::from([root1, other_root])
        );
        assert_eq!(
            HashSet::from([**head_a, **head_b]),
            HashSet::from([head1, other_head])
        );
        assert_eq!(
            run_async(object_store.list_zone(&zone_id())).len(),
            object_count
        );
        let json = serde_json::to_value(&error).unwrap();
        assert_eq!(json["error"], "fork_detected");
        assert_eq!(
            serde_json::from_value::<ConnectorStateError>(json).unwrap(),
            error
        );
        assert!(matches!(
            run_async(ConnectorStateStore::read_root(&state_store, &connector)),
            Err(ConnectorStateError::ForkDetected { .. })
        ));
        assert!(matches!(
            run_async(ConnectorStateStore::read_chain(
                &state_store,
                &connector,
                None,
                10
            )),
            Err(ConnectorStateError::ForkDetected { .. })
        ));
        assert!(matches!(
            run_async(state_store.canonical_status(None)),
            Err(ConnectorStateStoreError::ForkDetected { .. })
        ));
    }

    #[test]
    fn singleton_longer_higher_fence_branch_does_not_resolve_fork() {
        let state_store = test_store(store())
            .with_snapshot_every_entries(0)
            .with_snapshot_every_secs(0);
        let (head0, _) = append_ok(&state_store, state(0, None, lease_id(1)));
        let (head1, _) = append_ok(&state_store, state(1, Some(head0), lease_id(2)));
        let (fork1, _) =
            store_replicated_state_and_root(&state_store, state(1, Some(head0), lease_id(3)));
        let mut longer = state(2, Some(fork1), lease_id(4));
        longer.lease_seq = 1_000;
        longer.sign_with(&test_state_signing_key()).unwrap();
        let (_, fork_root) = store_replicated_state_and_root(&state_store, longer);
        let error = run_async(state_store.observe_replicated_root(fork_root)).unwrap_err();
        assert!(matches!(
            error,
            ConnectorStateStoreError::ForkDetected { .. }
        ));
        assert!(matches!(
            run_async(state_store.flush_before_lease_yield()),
            Err(ConnectorStateStoreError::ForkDetected { .. })
        ));
        assert!(matches!(
            run_async(state_store.append_object(state(2, Some(head1), lease_id(5)))),
            Err(ConnectorStateStoreError::ForkDetected { .. })
        ));
    }

    #[test]
    fn singleton_distinct_genesis_roots_are_a_fork() {
        let object_store = store();
        let state_store = test_store(object_store.clone())
            .with_snapshot_every_entries(0)
            .with_snapshot_every_secs(0);
        append_ok(&state_store, state(0, None, lease_id(1)));
        store_replicated_state_and_root(&state_store, state(0, None, lease_id(2)));
        let reader = test_store(object_store);
        assert!(matches!(
            run_async(reader.read_root()),
            Err(ConnectorStateStoreError::ForkDetected { .. })
        ));
    }

    #[test]
    fn rejected_fork_announcement_invalidates_cached_branch() {
        let object_store = store();
        let writer = test_store(object_store.clone())
            .with_snapshot_every_entries(0)
            .with_snapshot_every_secs(0);
        let reader = test_store(object_store);
        let (head0, _) = append_ok(&writer, state(0, None, lease_id(1)));
        let (head1, _) = append_ok(&writer, state(1, Some(head0), lease_id(2)));
        assert_eq!(
            run_async(reader.read_root()).unwrap().unwrap().1.head,
            Some(head1)
        );
        assert!(reader.cached_root().is_some());

        let (_, fork_root) =
            store_replicated_state_and_root(&writer, state(1, Some(head0), lease_id(3)));
        assert!(matches!(
            run_async(reader.observe_replicated_root(fork_root)),
            Err(ConnectorStateStoreError::ForkDetected { .. })
        ));
        assert!(reader.cached_root().is_none());
        assert!(matches!(
            run_async(reader.read_root()),
            Err(ConnectorStateStoreError::ForkDetected { .. })
        ));
        assert!(matches!(
            run_async(reader.snapshot_head()),
            Err(ConnectorStateStoreError::ForkDetected { .. })
        ));
        assert!(matches!(
            run_async(reader.compact(10)),
            Err(ConnectorStateStoreError::ForkDetected { .. })
        ));
    }

    #[test]
    fn singleton_restore_validates_sequences_and_lease_progression() {
        for sequence_gap in [true, false] {
            let object_store = store();
            let writer = test_store(object_store.clone())
                .with_snapshot_every_entries(0)
                .with_snapshot_every_secs(0);
            let (head0, _) = append_ok(&writer, state(0, None, lease_id(1)));
            let mut invalid = state(if sequence_gap { 2 } else { 1 }, Some(head0), lease_id(2));
            if !sequence_gap {
                invalid.lease_seq = 9;
                invalid.sign_with(&test_state_signing_key()).unwrap();
            }
            store_replicated_state_and_root(&writer, invalid);
            let reader = test_store(object_store);
            let error = run_async(reader.read_root()).unwrap_err();
            if sequence_gap {
                assert!(matches!(
                    error,
                    ConnectorStateStoreError::SequenceMismatch {
                        expected: 1,
                        got: 2
                    }
                ));
            } else {
                assert!(matches!(
                    error,
                    ConnectorStateStoreError::StaleLease {
                        held_seq: 9,
                        current_seq: 10
                    }
                ));
            }
            assert!(reader.cached_root().is_none());
        }
    }

    #[test]
    fn singleton_restore_rejects_nonzero_genesis() {
        let state_store = test_store(store());
        store_replicated_state_and_root(&state_store, state(3, None, lease_id(1)));
        assert!(matches!(
            run_async(state_store.read_root()),
            Err(ConnectorStateStoreError::SequenceMismatch {
                expected: 0,
                got: 3
            })
        ));
    }

    #[test]
    fn mixed_root_models_cannot_bypass_singleton_fork_validation() {
        let object_store = store();
        let singleton = test_store(object_store.clone())
            .with_snapshot_every_entries(0)
            .with_snapshot_every_secs(0);
        append_ok(&singleton, state(0, None, lease_id(1)));
        let crdt = test_store(object_store.clone()).with_state_model(ConnectorStateModel::Crdt {
            crdt_type: fcp_prelude::CrdtType::LwwMap,
        });
        store_replicated_state_and_root(&crdt, state(0, None, lease_id(2)));
        let reader = test_store(object_store);
        assert!(matches!(
            run_async(reader.read_root()),
            Err(ConnectorStateStoreError::IdentityMismatch { field: "model", .. })
        ));
    }

    #[test]
    fn root_envelope_mismatch_invalidates_a_cached_reader() {
        let object_store = store();
        let state_store = test_store(object_store.clone())
            .with_snapshot_every_entries(0)
            .with_snapshot_every_secs(0);
        let (head, _) = append_ok(&state_store, state(0, None, lease_id(1)));
        run_async(state_store.read_root()).unwrap().unwrap();
        assert!(state_store.cached_root().is_some());
        let root = root_with_head(Some(head), 1_700_000_100);
        let mut envelope = root.header.clone();
        envelope.created_at += 1;
        let stored = state_store
            .stored_object(&envelope, &root, RetentionClass::Pinned)
            .unwrap();
        let root_id = stored.object_id;
        run_async(object_store.put(stored)).unwrap();

        assert!(matches!(
            run_async(state_store.observe_replicated_root(root_id)),
            Err(ConnectorStateStoreError::HeaderBodyMismatch)
        ));
        assert!(state_store.cached_root().is_none());
        assert!(matches!(
            run_async(state_store.read_root()),
            Err(ConnectorStateStoreError::HeaderBodyMismatch)
        ));
    }

    #[test]
    fn ordinary_crdt_chain_reads_reject_sequence_gaps_before_returning_a_prefix() {
        let state_store = test_store(store()).with_state_model(ConnectorStateModel::Crdt {
            crdt_type: fcp_prelude::CrdtType::LwwMap,
        });
        let head0 =
            run_async(state_store.store_state_object(crdt_state(0, None, lease_id(1)))).unwrap();
        store_replicated_state_and_root(&state_store, crdt_state(2, Some(head0), lease_id(2)));
        assert!(matches!(
            run_async(state_store.read_root()),
            Err(ConnectorStateStoreError::SequenceMismatch {
                expected: 1,
                got: 2
            })
        ));
        assert!(matches!(
            run_async(state_store.read_chain(None, 1)),
            Err(ConnectorStateStoreError::SequenceMismatch {
                expected: 1,
                got: 2
            })
        ));
    }

    #[test]
    fn singleton_fork_refusal_survives_wal_and_checkpoint_reopen() {
        let temp = tempfile::TempDir::new().unwrap();
        for checkpoint_after_ops in [0, 2] {
            let mut config = DurableObjectStoreConfig::new(
                temp.path().join(format!("fork-{checkpoint_after_ops}")),
            );
            config.checkpoint_after_ops = checkpoint_after_ops;
            config.mac_key = Some([0x73; 32]);
            {
                let writer =
                    test_store(Arc::new(DurableObjectStore::open(config.clone()).unwrap()))
                        .with_snapshot_every_entries(0)
                        .with_snapshot_every_secs(0);
                let (head0, _) = append_ok(&writer, state(0, None, lease_id(1)));
                append_ok(&writer, state(1, Some(head0), lease_id(2)));
                store_replicated_state_and_root(&writer, state(1, Some(head0), lease_id(3)));
            }
            let restored = test_store(Arc::new(DurableObjectStore::open(config).unwrap()));
            assert!(matches!(
                run_async(ConnectorStateStore::read_root(&restored, &connector_id())),
                Err(ConnectorStateError::ForkDetected { .. })
            ));
            assert!(matches!(
                run_async(restored.flush_before_lease_yield()),
                Err(ConnectorStateStoreError::ForkDetected { .. })
            ));
        }
    }

    #[test]
    fn cloned_reader_revalidates_cached_root_after_trust_or_instance_changes() {
        let state_store = test_store(store())
            .with_snapshot_every_entries(0)
            .with_snapshot_every_secs(0);
        let (head, _) = append_ok(&state_store, state(0, None, lease_id(1)));
        assert_eq!(
            run_async(state_store.read_root()).unwrap().unwrap().1.head,
            Some(head)
        );

        let differently_pinned = state_store.clone().with_trusted_writer_keys([[0xee; 32]]);
        assert!(matches!(
            run_async(differently_pinned.read_root()),
            Err(ConnectorStateStoreError::UntrustedWriterKey { .. })
        ));
        let different_instance = state_store.clone().with_instance_id(InstanceId::new());
        assert!(run_async(different_instance.read_root()).unwrap().is_none());

        // Reconfiguring a clone does not discard the original adapter's valid
        // cache or change its trust and identity.
        assert!(state_store.cached_root().is_some());
        assert_eq!(
            run_async(state_store.read_root()).unwrap().unwrap().1.head,
            Some(head)
        );
    }

    #[test]
    fn canonical_status_reports_root_head_and_sequence() {
        let state_store = test_store(store());
        let (head0, _) = append_ok(&state_store, state(0, None, lease_id(1)));
        let outcome =
            run_async(state_store.append_object(state(1, Some(head0), lease_id(2)))).unwrap();
        let (head1, root1, seq1) = match outcome {
            ConnectorStateAppendOutcome::Committed {
                object_id,
                root_object_id,
                seq,
                ..
            } => (object_id, root_object_id, seq),
            ConnectorStateAppendOutcome::Conflict { .. } => panic!("unexpected conflict"),
        };

        let status = run_async(state_store.canonical_status(None)).unwrap();

        assert!(status.root_present);
        assert_eq!(status.connector_id, connector_id());
        assert_eq!(status.zone_id, Some(zone_id()));
        assert_eq!(status.model, Some(ConnectorStateModel::SingletonWriter));
        assert_eq!(status.root_object_id, Some(root1));
        assert_eq!(status.head_object_id, Some(head1));
        assert_eq!(status.last_canonical_seq, Some(seq1));
        assert_eq!(status.state_schema_version, Some(1));
        assert_eq!(status.mesh_replica_count, None);
    }

    #[test]
    fn canonical_status_reports_proven_root_replica_count_from_symbols() {
        let state_store = test_store(store());
        let symbol_store = symbol_store();
        let outcome = run_async(state_store.append_object(state(0, None, lease_id(1)))).unwrap();
        let (head, root, seq) = match outcome {
            ConnectorStateAppendOutcome::Committed {
                object_id,
                root_object_id,
                seq,
                ..
            } => (object_id, root_object_id, seq),
            ConnectorStateAppendOutcome::Conflict { .. } => panic!("unexpected conflict"),
        };
        store_root_symbols(&symbol_store, root);

        let status = run_async(state_store.canonical_status(Some(&symbol_store))).unwrap();

        assert_eq!(status.root_object_id, Some(root));
        assert_eq!(status.head_object_id, Some(head));
        assert_eq!(status.last_canonical_seq, Some(seq));
        assert_eq!(status.mesh_replica_count, Some(2));
    }

    #[test]
    fn flush_before_lease_yield_reports_committed_root_head_and_fence() {
        let state_store = test_store(store());
        let (head0, _) = append_ok(&state_store, state(0, None, lease_id(1)));
        let outcome =
            run_async(state_store.append_object(state(1, Some(head0), lease_id(2)))).unwrap();
        let (head1, root1) = match outcome {
            ConnectorStateAppendOutcome::Committed {
                object_id,
                root_object_id,
                ..
            } => (object_id, root_object_id),
            ConnectorStateAppendOutcome::Conflict { .. } => panic!("unexpected conflict"),
        };

        let flush = run_async(state_store.flush_before_lease_yield()).unwrap();

        assert_eq!(flush.connector_id, connector_id());
        assert_eq!(flush.instance_id, None);
        assert_eq!(flush.zone_id, zone_id());
        assert_eq!(flush.root_object_id, Some(root1));
        assert_eq!(flush.head_object_id, Some(head1));
        assert_eq!(flush.last_canonical_seq, Some(1));
        assert_eq!(flush.lease_seq, Some(11));
        assert_eq!(flush.lease_object_id, Some(lease_id(2)));
    }

    #[test]
    fn flush_before_lease_yield_reports_no_state_without_fabricating_root() {
        let state_store = test_store(store());

        let flush = run_async(state_store.flush_before_lease_yield()).unwrap();

        assert_eq!(flush.connector_id, connector_id());
        assert_eq!(flush.zone_id, zone_id());
        assert!(flush.root_object_id.is_none());
        assert!(flush.head_object_id.is_none());
        assert!(flush.last_canonical_seq.is_none());
        assert!(flush.lease_seq.is_none());
        assert!(flush.lease_object_id.is_none());
    }

    #[test]
    fn flush_before_lease_yield_fails_closed_on_missing_root_head() {
        let state_store = test_store(store());
        let missing_head = ObjectId::from_bytes([0xE7; 32]);
        run_async(state_store.store_root(root_with_head(Some(missing_head), 1_700_000_200)))
            .unwrap();

        let err = run_async(state_store.flush_before_lease_yield()).unwrap_err();

        assert!(matches!(err, ConnectorStateStoreError::MissingHead(id) if id == missing_head));
    }

    #[test]
    fn append_rejects_wrong_prev_as_conflict() {
        let state_store = test_store(store());
        append_ok(&state_store, state(0, None, lease_id(1)));
        let wrong_prev = ObjectId::from_bytes([99; 32]);
        let outcome =
            run_async(state_store.append_object(state(1, Some(wrong_prev), lease_id(2)))).unwrap();
        match outcome {
            ConnectorStateAppendOutcome::Conflict {
                canonical_head,
                canonical_seq,
            } => {
                assert!(canonical_head.is_some());
                assert_eq!(canonical_seq, Some(0));
            }
            ConnectorStateAppendOutcome::Committed { .. } => {
                panic!("expected conflict");
            }
        }
    }

    #[test]
    fn append_rejects_wrong_sequence() {
        let state_store = test_store(store());
        let (head0, _) = append_ok(&state_store, state(0, None, lease_id(1)));
        let err =
            run_async(state_store.append_object(state(3, Some(head0), lease_id(2)))).unwrap_err();
        assert!(matches!(
            err,
            ConnectorStateStoreError::SequenceMismatch {
                expected: 1,
                got: 3
            }
        ));
    }

    #[test]
    fn append_rejects_wrong_connector() {
        let state_store = test_store(store());
        let mut incoming = state(0, None, lease_id(1));
        incoming.connector_id = other_connector_id();
        let err = run_async(state_store.append_object(incoming)).unwrap_err();
        assert!(matches!(
            err,
            ConnectorStateStoreError::IdentityMismatch {
                field: "connector_id",
                ..
            }
        ));
    }

    #[test]
    fn append_rejects_wrong_zone() {
        let state_store = test_store(store());
        let mut incoming = state(0, None, lease_id(1));
        incoming.zone_id = other_zone_id();
        let err = run_async(state_store.append_object(incoming)).unwrap_err();
        assert!(matches!(
            err,
            ConnectorStateStoreError::IdentityMismatch {
                field: "state.zone_id",
                ..
            }
        ));
    }

    #[test]
    fn append_rejects_wrong_schema() {
        let state_store = test_store(store());
        let mut incoming = state(0, None, lease_id(1));
        incoming.header.schema = FcpStoreConnectorStateStore::root_schema_id();
        let err = run_async(state_store.append_object(incoming)).unwrap_err();
        assert!(matches!(
            err,
            ConnectorStateStoreError::UnexpectedSchema {
                kind: "connector state object",
                ..
            }
        ));
    }

    #[test]
    fn append_rejects_missing_lease_ref() {
        let state_store = test_store(store());
        let mut incoming = state(0, None, lease_id(1));
        incoming.header.refs.clear();
        let err = run_async(state_store.append_object(incoming)).unwrap_err();
        assert!(matches!(
            err,
            ConnectorStateStoreError::MissingLeaseReference(_)
        ));
    }

    #[test]
    fn append_rejects_empty_state_cbor() {
        let state_store = test_store(store());
        let mut incoming = state(0, None, lease_id(1));
        incoming.state_cbor.clear();
        let err = run_async(state_store.append_object(incoming)).unwrap_err();
        assert!(matches!(err, ConnectorStateStoreError::EmptyStateCbor));
    }

    #[test]
    fn append_rejects_invalid_state_cbor() {
        let state_store = test_store(store());
        let mut incoming = state(0, None, lease_id(1));
        incoming.state_cbor = vec![0xff];
        let err = run_async(state_store.append_object(incoming)).unwrap_err();
        assert!(matches!(
            err,
            ConnectorStateStoreError::InvalidStateCbor(SerializationError::CborDeserialize(_))
        ));
    }

    #[test]
    fn append_rejects_noncanonical_state_cbor() {
        let state_store = test_store(store());
        let mut incoming = state(0, None, lease_id(1));
        incoming.state_cbor = vec![0x18, 0x17];
        let err = run_async(state_store.append_object(incoming)).unwrap_err();
        assert!(matches!(
            err,
            ConnectorStateStoreError::InvalidStateCbor(SerializationError::NonCanonicalEncoding)
        ));
    }

    #[test]
    fn append_state_cbor_at_size_cap_reaches_parse_gate() {
        let state_store = test_store(store());
        let mut incoming = state(0, None, lease_id(1));
        incoming.state_cbor = vec![0xff; MAX_CONNECTOR_STATE_CBOR_BYTES];
        let err = run_async(state_store.append_object(incoming)).unwrap_err();
        assert!(matches!(
            err,
            ConnectorStateStoreError::InvalidStateCbor(SerializationError::CborDeserialize(_))
        ));
    }

    #[test]
    fn append_rejects_state_cbor_above_size_cap() {
        let state_store = test_store(store());
        let mut incoming = state(0, None, lease_id(1));
        incoming.state_cbor = vec![0xff; MAX_CONNECTOR_STATE_CBOR_BYTES + 1];
        let err = run_async(state_store.append_object(incoming)).unwrap_err();
        assert!(matches!(
            err,
            ConnectorStateStoreError::InvalidStateCbor(SerializationError::PayloadTooLarge {
                len,
                max: MAX_CONNECTOR_STATE_CBOR_BYTES,
            }) if len == MAX_CONNECTOR_STATE_CBOR_BYTES + 1
        ));
    }

    #[test]
    fn trait_append_maps_invalid_state_cbor_to_malformed_state() {
        let state_store = test_store(store());
        let mut incoming = state(0, None, lease_id(1));
        incoming.state_cbor = vec![0xff];

        let err = run_async(
            <FcpStoreConnectorStateStore as ConnectorStateStore>::append_object(
                &state_store,
                &connector_id(),
                &write_authorization(),
                incoming,
            ),
        )
        .unwrap_err();

        assert!(matches!(err, ConnectorStateError::MalformedState { .. }));
    }

    #[test]
    fn trait_append_rejects_state_writer_key_mismatch() {
        let state_store = test_store(store());
        let authorization = write_authorization();

        let err = run_async(
            <FcpStoreConnectorStateStore as ConnectorStateStore>::append_object(
                &state_store,
                &connector_id(),
                &authorization,
                state(0, None, lease_id(1)),
            ),
        )
        .unwrap_err();

        assert!(matches!(err, ConnectorStateError::MalformedState { .. }));
        assert!(run_async(state_store.read_root()).unwrap().is_none());
    }

    #[test]
    fn trait_append_rejects_invalid_state_signature() {
        let state_store = test_store(store());
        let (authorization, signing_key) = write_authorization_with_key();
        let mut incoming = signed_state(0, None, lease_id(1), &signing_key);
        incoming.signature = Signature::zero();

        let err = run_async(
            <FcpStoreConnectorStateStore as ConnectorStateStore>::append_object(
                &state_store,
                &connector_id(),
                &authorization,
                incoming,
            ),
        )
        .unwrap_err();

        assert!(matches!(err, ConnectorStateError::MalformedState { .. }));
        assert!(run_async(state_store.read_root()).unwrap().is_none());
    }

    #[test]
    fn trait_append_maps_quota_failure_to_storage_unavailable() {
        let object_store = Arc::new(MemoryObjectStore::new(MemoryObjectStoreConfig {
            max_bytes: 1,
        }));
        let state_store = test_store(object_store);
        let (authorization, signing_key) = write_authorization_with_key();

        let err = run_async(
            <FcpStoreConnectorStateStore as ConnectorStateStore>::append_object(
                &state_store,
                &connector_id(),
                &authorization,
                signed_state(0, None, lease_id(1), &signing_key),
            ),
        )
        .unwrap_err();

        match err {
            ConnectorStateError::StorageUnavailable {
                connector_id: got,
                reason,
            } => {
                assert_eq!(got, connector_id());
                assert!(reason.contains("quota"));
            }
            other => panic!("expected StorageUnavailable, got {other:?}"),
        }
    }

    #[test]
    fn read_chain_sorts_by_sequence() {
        let state_store = test_store(store());
        let (head0, _) = append_ok(&state_store, state(0, None, lease_id(1)));
        let (head1, _) = append_ok(&state_store, state(1, Some(head0), lease_id(2)));
        let (head2, _) = append_ok(&state_store, state(2, Some(head1), lease_id(3)));
        let chain = run_async(state_store.read_chain(None, 10)).unwrap();
        assert_eq!(
            chain.iter().map(|(_id, s)| s.seq).collect::<Vec<_>>(),
            vec![0, 1, 2]
        );
        assert_eq!(chain[2].0, head2);
    }

    #[test]
    fn read_chain_after_seq_filters_inclusive_boundary() {
        let state_store = test_store(store());
        let (head0, _) = append_ok(&state_store, state(0, None, lease_id(1)));
        let (head1, _) = append_ok(&state_store, state(1, Some(head0), lease_id(2)));
        append_ok(&state_store, state(2, Some(head1), lease_id(3)));
        let chain = run_async(state_store.read_chain(Some(1), 10)).unwrap();
        assert_eq!(
            chain.iter().map(|(_id, s)| s.seq).collect::<Vec<_>>(),
            vec![2]
        );
    }

    #[test]
    fn read_chain_zero_limit_returns_empty() {
        let state_store = test_store(store());
        append_ok(&state_store, state(0, None, lease_id(1)));
        assert!(
            run_async(state_store.read_chain(None, 0))
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn read_chain_limit_truncates() {
        let state_store = test_store(store());
        let (head0, _) = append_ok(&state_store, state(0, None, lease_id(1)));
        let (head1, _) = append_ok(&state_store, state(1, Some(head0), lease_id(2)));
        append_ok(&state_store, state(2, Some(head1), lease_id(3)));
        let chain = run_async(state_store.read_chain(None, 2)).unwrap();
        assert_eq!(chain.len(), 2);
        assert_eq!(chain[1].1.seq, 1);
    }

    #[test]
    fn chain_pages_keep_their_cursor_boundaries_and_verify_dropped_prefixes() {
        let objects = store();
        let adapter = test_store(objects.clone()).with_snapshot_every_entries(0);
        let (first, _) = append_ok(&adapter, state(0, None, lease_id(1)));
        let (second, _) = append_ok(&adapter, state(1, Some(first), lease_id(2)));
        let (third, _) = append_ok(&adapter, state(2, Some(second), lease_id(3)));
        append_ok(&adapter, state(3, Some(third), lease_id(4)));

        for (cursor, limit, expected) in [
            (None, 1, vec![0]),
            (Some(0), 2, vec![1, 2]),
            (Some(1), usize::MAX, vec![2, 3]),
            (Some(u64::MAX), usize::MAX, vec![]),
        ] {
            let rows = run_async(adapter.read_chain(cursor, limit)).unwrap();
            assert_eq!(
                rows.into_iter()
                    .map(|(_, state)| state.seq)
                    .collect::<Vec<_>>(),
                expected
            );
        }

        // The canonical root is already cached. Only replay can detect the
        // missing ancestor, even though this cursor yields an empty page.
        run_async(objects.delete(&first)).unwrap();
        assert!(matches!(
            run_async(adapter.read_chain(Some(u64::MAX), 1)),
            Err(ConnectorStateStoreError::MissingHead(id)) if id == first
        ));
    }

    #[test]
    fn instance_scoped_store_ignores_other_instance_root() {
        let object_store = store();
        let instance = InstanceId::new();
        let scoped = test_store(object_store.clone()).with_instance_id(instance.clone());
        let unscoped = test_store(object_store);
        append_ok(&unscoped, state(0, None, lease_id(1)));
        assert!(run_async(scoped.read_root()).unwrap().is_none());
        let mut scoped_state = state(0, None, lease_id(2));
        scoped_state.instance_id = Some(instance);
        scoped_state
            .sign_with(&test_state_signing_key())
            .expect("instance-scoped test state should sign");
        append_ok(&scoped, scoped_state);
        assert!(run_async(scoped.read_root()).unwrap().is_some());
    }

    #[fcp_async_core::runtime::test]
    async fn scoped_append_and_change_streams_honor_the_verified_instance() {
        let directory = tempfile::TempDir::new().unwrap();
        let objects = Arc::new(
            DurableObjectStore::open(DurableObjectStoreConfig::new(directory.path())).unwrap(),
        );
        let shared = test_store(objects.clone())
            .with_snapshot_every_entries(0)
            .with_snapshot_every_secs(0);
        let (authority, key) = write_authorization_with_key();
        let own_id = authority.instance_id().clone();
        let other_id = InstanceId::new();
        let own = shared.clone().with_instance_id(own_id.clone());
        let other = shared.clone().with_instance_id(other_id.clone());
        let reader = test_store(objects.clone()).with_instance_id(own_id.clone());
        let mut own_changes = reader.subscribe_changes(&connector_id()).await.unwrap();
        let mut shared_changes = shared.subscribe_changes(&connector_id()).await.unwrap();
        let mut other_changes = other.subscribe_changes(&connector_id()).await.unwrap();

        let mut state = signed_state(0, None, lease_id(1), &key);
        state.instance_id = Some(other_id);
        state.sign_with(&key).unwrap();
        assert!(matches!(
            ConnectorStateStore::append_object(&other, &connector_id(), &authority, state.clone())
                .await,
            Err(ConnectorStateError::AuthorizationDenied { .. })
        ));
        assert!(objects.list_zone(&zone_id()).await.is_empty());

        // Connector-wide state is a separate namespace used across restarts.
        state.instance_id = None;
        state.sign_with(&key).unwrap();
        ConnectorStateStore::append_object(&shared, &connector_id(), &authority, state.clone())
            .await
            .unwrap();
        assert!(futures_util::poll!(own_changes.next()).is_pending());
        assert!(futures_util::poll!(other_changes.next()).is_pending());
        for _ in 0..2 {
            let change = shared_changes.next().await.unwrap().unwrap();
            assert!(change.instance_id.is_none());
        }

        state.instance_id = Some(own_id.clone());
        state.sign_with(&key).unwrap();
        let ConnectorStateAppendOutcome::Committed { root_object_id, .. } =
            ConnectorStateStore::append_object(&own, &connector_id(), &authority, state)
                .await
                .unwrap()
        else {
            panic!("first scoped append should commit");
        };
        for kind in [
            ConnectorStateChangeKind::ObjectAppended,
            ConnectorStateChangeKind::RootUpdated,
        ] {
            let change = own_changes.next().await.unwrap().unwrap();
            assert_eq!(change.kind, kind);
            assert_eq!(change.instance_id.as_ref(), Some(&own_id));
        }
        assert!(futures_util::poll!(shared_changes.next()).is_pending());
        assert!(futures_util::poll!(other_changes.next()).is_pending());
        assert_eq!(reader.read_root().await.unwrap().unwrap().0, root_object_id);
    }

    #[test]
    fn retention_override_applies_to_state_object() {
        let object_store = store();
        let state_store = test_store(object_store.clone())
            .with_retention(RetentionClass::Lease { expires_at: 77 });
        let (head, _) = append_ok(&state_store, state(0, None, lease_id(1)));
        let meta = run_async(object_store.get_storage_meta(&head)).unwrap();
        assert_eq!(meta.retention, RetentionClass::Lease { expires_at: 77 });
    }

    #[test]
    fn compact_marks_older_states_ephemeral() {
        let object_store = store();
        let state_store = test_store(object_store.clone());
        let (head0, _) = append_ok(&state_store, state(0, None, lease_id(1)));
        let (head1, _) = append_ok(&state_store, state(1, Some(head0), lease_id(2)));
        let count = run_async(state_store.compact(1)).unwrap();
        assert_eq!(count, 1);
        let old_meta = run_async(object_store.get_storage_meta(&head0)).unwrap();
        let new_meta = run_async(object_store.get_storage_meta(&head1)).unwrap();
        assert_eq!(old_meta.retention, RetentionClass::Ephemeral);
        assert_eq!(new_meta.retention, RetentionClass::Pinned);
    }

    #[test]
    fn compaction_skips_unrelated_payloads_and_repeated_retention_writes() {
        let objects = store();
        let source = test_store(objects.clone());
        let (first, _) = append_ok(&source, state(0, None, lease_id(1)));
        let (head, _) = append_ok(&source, state(1, Some(first), lease_id(1)));
        let unrelated = replica_payload(b"independent zone payload", vec![]);
        let unrelated_id = unrelated.object_id;
        run_async(objects.put(unrelated)).unwrap();
        let mut probe = ReplicaReadProbe::new(objects.clone());
        probe.deny_body = Some(unrelated_id);
        let probe = Arc::new(probe);
        let reopened = test_store(probe.clone());

        assert_eq!(run_async(reopened.current_head()).unwrap().unwrap().0, head);
        assert!(run_async(reopened.latest_snapshot()).unwrap().is_none());
        assert_eq!(run_async(reopened.compact(u64::MAX)).unwrap(), 1);
        let writes = probe.mutations.load(Ordering::SeqCst);
        assert_eq!(run_async(reopened.compact(u64::MAX)).unwrap(), 0);
        assert_eq!(probe.mutations.load(Ordering::SeqCst), writes);
        assert_eq!(
            run_async(objects.get_storage_meta(&head)).unwrap().retention,
            RetentionClass::Pinned
        );
    }

    #[test]
    fn compact_never_marks_head_even_when_before_seq_exceeds_head() {
        // Per the documented contract, compact only relaxes retention on
        // non-head chain entries. A `before_seq` past the head sequence must
        // still leave the head Pinned, or a retention-only GC could delete the
        // live head and strand the root (MissingHead).
        let object_store = store();
        let state_store = test_store(object_store.clone());
        let (head0, _) = append_ok(&state_store, state(0, None, lease_id(1)));
        let (head1, _) = append_ok(&state_store, state(1, Some(head0), lease_id(2)));

        let count = run_async(state_store.compact(u64::MAX)).unwrap();

        // Only the non-head predecessor is relaxed; the head is preserved.
        assert_eq!(count, 1);
        let old_meta = run_async(object_store.get_storage_meta(&head0)).unwrap();
        let head_meta = run_async(object_store.get_storage_meta(&head1)).unwrap();
        assert_eq!(old_meta.retention, RetentionClass::Ephemeral);
        assert_eq!(
            head_meta.retention,
            RetentionClass::Pinned,
            "head must remain Pinned even when before_seq exceeds its sequence"
        );
        // The chain is still fully resolvable through the preserved head.
        assert!(run_async(state_store.read_root()).unwrap().is_some());
    }

    #[test]
    fn compact_boundary_does_not_mark_equal_sequence() {
        let object_store = store();
        let state_store = test_store(object_store.clone());
        let (head0, _) = append_ok(&state_store, state(0, None, lease_id(1)));
        let count = run_async(state_store.compact(0)).unwrap();
        assert_eq!(count, 0);
        let meta = run_async(object_store.get_storage_meta(&head0)).unwrap();
        assert_eq!(meta.retention, RetentionClass::Pinned);
    }

    #[test]
    fn subscribe_changes_reports_append_root_and_snapshot() {
        let state_store = test_store(store()).with_snapshot_every_entries(1);
        let mut changes = run_async(state_store.subscribe_changes(&connector_id())).unwrap();
        let outcome = run_async(state_store.append_object(state(0, None, lease_id(1)))).unwrap();
        let ConnectorStateAppendOutcome::Committed {
            object_id,
            root_object_id,
            seq,
            snapshot_object_id,
        } = outcome
        else {
            panic!("unexpected conflict");
        };
        let snapshot_object_id = snapshot_object_id.expect("snapshot emitted");
        assert_eq!(seq, 0);

        let appended = run_async(changes.next()).unwrap().unwrap();
        assert_eq!(appended.kind, ConnectorStateChangeKind::ObjectAppended);
        assert_eq!(appended.connector_id, connector_id());
        assert_eq!(appended.zone_id, zone_id());
        assert_eq!(appended.object_id, Some(object_id));
        assert_eq!(appended.seq, Some(0));
        assert_ne!(appended.observed_at, 0);

        let root = run_async(changes.next()).unwrap().unwrap();
        assert_eq!(root.kind, ConnectorStateChangeKind::RootUpdated);
        assert_eq!(root.object_id, Some(root_object_id));
        assert_eq!(root.seq, Some(0));

        let snapshot = run_async(changes.next()).unwrap().unwrap();
        assert_eq!(snapshot.kind, ConnectorStateChangeKind::SnapshotEmitted);
        assert_eq!(snapshot.object_id, Some(snapshot_object_id));
        assert_eq!(snapshot.seq, Some(0));
    }

    #[test]
    fn subscribe_changes_reaches_independent_handles_for_same_store() {
        let object_store = store();
        let writer = test_store(object_store.clone())
            .with_snapshot_every_entries(0)
            .with_snapshot_every_secs(0);
        let reader = test_store(object_store)
            .with_snapshot_every_entries(0)
            .with_snapshot_every_secs(0);
        let mut changes = run_async(reader.subscribe_changes(&connector_id())).unwrap();

        let outcome = run_async(writer.append_object(state(0, None, lease_id(1)))).unwrap();
        let ConnectorStateAppendOutcome::Committed {
            object_id,
            root_object_id,
            seq,
            snapshot_object_id,
        } = outcome
        else {
            panic!("unexpected conflict");
        };
        assert_eq!(seq, 0);
        assert_eq!(snapshot_object_id, None);

        let appended = run_async(changes.next()).unwrap().unwrap();
        assert_eq!(appended.kind, ConnectorStateChangeKind::ObjectAppended);
        assert_eq!(appended.object_id, Some(object_id));
        assert_eq!(appended.seq, Some(0));

        let root = run_async(changes.next()).unwrap().unwrap();
        assert_eq!(root.kind, ConnectorStateChangeKind::RootUpdated);
        assert_eq!(root.object_id, Some(root_object_id));
        assert_eq!(root.seq, Some(0));

        let reader_root = run_async(reader.read_root()).unwrap().expect("root");
        assert_eq!(reader_root.1.head, Some(object_id));
    }

    #[test]
    fn observed_replicated_root_invalidates_independent_change_bus() {
        let inner: Arc<dyn ObjectStore> = store();
        let writer_object_store: Arc<dyn ObjectStore> =
            Arc::new(FailNthPutObjectStore::new(Arc::clone(&inner), usize::MAX));
        let reader_object_store: Arc<dyn ObjectStore> =
            Arc::new(FailNthPutObjectStore::new(inner, usize::MAX));
        let writer = test_store(writer_object_store)
            .with_snapshot_every_entries(0)
            .with_snapshot_every_secs(0);
        let reader = test_store(reader_object_store)
            .with_snapshot_every_entries(0)
            .with_snapshot_every_secs(0);
        let mut changes = run_async(reader.subscribe_changes(&connector_id())).unwrap();

        let outcome = run_async(writer.append_object(state(0, None, lease_id(1)))).unwrap();
        let ConnectorStateAppendOutcome::Committed {
            object_id,
            root_object_id,
            seq,
            snapshot_object_id,
        } = outcome
        else {
            panic!("unexpected conflict");
        };
        assert_eq!(seq, 0);
        assert_eq!(snapshot_object_id, None);

        let observed = run_async(reader.observe_replicated_root(root_object_id)).unwrap();
        assert_eq!(observed.kind, ConnectorStateChangeKind::RootUpdated);
        assert_eq!(observed.object_id, Some(root_object_id));
        assert_eq!(observed.seq, Some(0));

        let delivered = run_async(changes.next()).unwrap().unwrap();
        assert_eq!(delivered, observed);

        let reader_root = run_async(reader.read_root()).unwrap().expect("root");
        assert_eq!(reader_root.1.head, Some(object_id));
    }

    #[test]
    fn delayed_root_announcement_publishes_the_committed_head_after_an_append() {
        let adapter = test_store(store());
        let (first_head, first_root) =
            store_replicated_state_and_root(&adapter, state(0, None, lease_id(1)));
        let mut changes = run_async(adapter.subscribe_changes(&connector_id())).unwrap();

        run_async(async {
            let held = adapter.change_bus.append_guard.lock().await;
            let mut delayed = Box::pin(adapter.observe_replicated_root(first_root));
            assert!(futures_util::poll!(delayed.as_mut()).is_pending());

            let next = state(1, Some(first_head), lease_id(2));
            let head = adapter.store_state_object(next.clone()).await.unwrap();
            let latest_root = adapter
                .store_root(adapter.root_for_head(&next, head))
                .await
                .unwrap();
            drop(held);

            for observed in [
                delayed.await.unwrap(),
                adapter.observe_replicated_root(first_root).await.unwrap(),
            ] {
                assert_eq!(observed.kind, ConnectorStateChangeKind::RootUpdated);
                assert_eq!(observed.object_id, Some(latest_root));
                assert_eq!(observed.seq, Some(1));
                assert_eq!(changes.next().await.unwrap().unwrap(), observed);
            }
        });
    }

    #[test]
    fn subscribe_changes_reports_manual_snapshot() {
        let state_store = test_store(store()).with_snapshot_every_entries(0);
        append_ok(&state_store, state(0, None, lease_id(1)));
        let mut changes = run_async(state_store.subscribe_changes(&connector_id())).unwrap();
        let snapshot_id = run_async(state_store.snapshot_head()).unwrap().unwrap();

        let snapshot = run_async(changes.next()).unwrap().unwrap();
        assert_eq!(snapshot.kind, ConnectorStateChangeKind::SnapshotEmitted);
        assert_eq!(snapshot.object_id, Some(snapshot_id));
        assert_eq!(snapshot.seq, Some(0));
    }

    #[test]
    fn subscribe_changes_reports_compaction() {
        let object_store = store();
        let state_store = test_store(object_store);
        let (head0, _) = append_ok(&state_store, state(0, None, lease_id(1)));
        append_ok(&state_store, state(1, Some(head0), lease_id(2)));
        let mut changes = run_async(state_store.subscribe_changes(&connector_id())).unwrap();

        let count = run_async(state_store.compact(1)).unwrap();
        assert_eq!(count, 1);
        let compacted = run_async(changes.next()).unwrap().unwrap();
        assert_eq!(compacted.kind, ConnectorStateChangeKind::Compacted);
        assert_eq!(compacted.object_id, None);
        assert_eq!(compacted.seq, Some(1));
    }

    #[test]
    fn subscribe_changes_rejects_wrong_connector() {
        let state_store = test_store(store());
        let result = run_async(state_store.subscribe_changes(&other_connector_id()));
        assert!(matches!(
            result,
            Err(ConnectorStateError::MalformedState { .. })
        ));
    }

    #[test]
    fn missing_snapshot_signer_preserves_committed_append() {
        let object_store = store();
        let (authorization, signing_key) = write_authorization_with_key();
        let state_store = FcpStoreConnectorStateStore::new(
            object_store.clone(),
            object_id_key(),
            connector_id(),
            zone_id(),
        )
        .with_trusted_writer_keys([signing_key.verifying_key().to_bytes()])
        .with_snapshot_every_entries(1);
        let outcome = run_async(ConnectorStateStore::append_object(
            &state_store,
            &connector_id(),
            &authorization,
            signed_state(0, None, lease_id(1), &signing_key),
        ))
        .unwrap();
        let ConnectorStateAppendOutcome::Committed {
            object_id,
            snapshot_object_id,
            ..
        } = outcome
        else {
            panic!("authorized state must commit without a snapshot signer");
        };
        assert!(snapshot_object_id.is_none());
        assert_eq!(
            run_async(state_store.current_head()).unwrap().unwrap().0,
            object_id
        );
        assert_eq!(run_async(object_store.list_zone(&zone_id())).len(), 2);

        let err = run_async(state_store.snapshot_head()).unwrap_err();
        assert!(matches!(
            err,
            ConnectorStateStoreError::SnapshotSigningUnavailable { .. }
        ));
        let err =
            run_async(ConnectorStateStore::snapshot(&state_store, &connector_id())).unwrap_err();
        match err {
            ConnectorStateError::SnapshotUnavailable { reason, .. } => {
                assert!(reason.contains("with_snapshot_signing_key"));
            }
            other => panic!("unexpected snapshot error: {other}"),
        }
        assert_eq!(run_async(object_store.list_zone(&zone_id())).len(), 2);
    }

    #[test]
    fn snapshot_signer_must_match_authenticated_covered_writer() {
        let object_store = store();
        let (authorization, signing_key) = write_authorization_with_key();
        let state_store = test_store(object_store.clone())
            .with_trusted_writer_keys([signing_key.verifying_key().to_bytes()])
            .with_snapshot_every_entries(1);
        let outcome = run_async(ConnectorStateStore::append_object(
            &state_store,
            &connector_id(),
            &authorization,
            signed_state(0, None, lease_id(1), &signing_key),
        ))
        .unwrap();
        assert!(matches!(
            outcome,
            ConnectorStateAppendOutcome::Committed {
                snapshot_object_id: None,
                ..
            }
        ));
        match run_async(state_store.snapshot_head()).unwrap_err() {
            ConnectorStateStoreError::SnapshotSigningUnavailable { reason } => {
                assert!(reason.contains("does not match"));
            }
            other => panic!("unexpected snapshot error: {other}"),
        }
        assert_eq!(run_async(object_store.list_zone(&zone_id())).len(), 2);
    }

    #[test]
    fn snapshots_are_signed_and_readers_need_no_private_key() {
        let object_store = store();
        let state_store = test_store(object_store.clone()).with_snapshot_every_entries(0);
        let covered = state(0, None, lease_id(1));
        let (head, _) = append_ok(&state_store, covered.clone());
        let snapshot =
            run_async(ConnectorStateStore::snapshot(&state_store, &connector_id())).unwrap();
        assert_eq!(snapshot.covers_head, head);
        assert_eq!(snapshot.state_cbor, covered.state_cbor);
        assert_ne!(snapshot.signature, covered.signature);
        snapshot
            .verify_signature_with(&test_state_signing_key().verifying_key())
            .unwrap();

        let reader = FcpStoreConnectorStateStore::new(
            object_store,
            object_id_key(),
            connector_id(),
            zone_id(),
        )
        .with_trusted_writer_keys([test_state_signing_key().verifying_key().to_bytes()]);
        let latest = run_async(reader.latest_snapshot()).unwrap().unwrap();
        assert_eq!(latest.1.covers_head, head);

        // Creation metadata has its own signature and need not equal the
        // covered state's update time.
        let mut later = snapshot;
        later.header.created_at += 60;
        later.snapshotted_at += 60;
        later.sign_with(&test_state_signing_key()).unwrap();
        let later_id = store_snapshot_for_test(&state_store, &later);
        let latest = run_async(reader.latest_snapshot()).unwrap().unwrap();
        assert_eq!(latest.0, later_id);
        assert_eq!(latest.1.snapshotted_at, covered.updated_at + 60);
    }

    #[test]
    fn snapshot_reads_reject_copied_state_signatures() {
        let state_store = test_store(store()).with_snapshot_every_entries(0);
        let covered = state(0, None, lease_id(1));
        append_ok(&state_store, covered.clone());
        let mut forged =
            run_async(ConnectorStateStore::snapshot(&state_store, &connector_id())).unwrap();
        forged.signature = covered.signature;
        let forged_id = store_snapshot_for_test(&state_store, &forged);

        assert!(matches!(
            run_async(state_store.load_snapshot(&forged_id)),
            Err(ConnectorStateStoreError::InvalidSnapshotSignature(_))
        ));
        assert!(matches!(
            run_async(state_store.latest_snapshot()),
            Err(ConnectorStateStoreError::InvalidSnapshotSignature(_))
        ));

        // An explicit new snapshot reloads its own authenticated object even
        // when a legacy copied-signature snapshot makes latest-scan fail closed.
        let repaired =
            run_async(ConnectorStateStore::snapshot(&state_store, &connector_id())).unwrap();
        repaired
            .verify_signature_with(&test_state_signing_key().verifying_key())
            .unwrap();
    }

    #[test]
    fn snapshot_reads_reject_signed_projection_mismatches() {
        for field in ["covers_seq", "state_cbor"] {
            let state_store = test_store(store()).with_snapshot_every_entries(0);
            append_ok(&state_store, state(0, None, lease_id(1)));
            let mut forged =
                run_async(ConnectorStateStore::snapshot(&state_store, &connector_id())).unwrap();
            match field {
                "covers_seq" => forged.covers_seq += 1,
                "state_cbor" => forged.state_cbor = vec![0x00],
                _ => unreachable!(),
            }
            forged.sign_with(&test_state_signing_key()).unwrap();
            let forged_id = store_snapshot_for_test(&state_store, &forged);
            for err in [
                run_async(state_store.load_snapshot(&forged_id)).unwrap_err(),
                run_async(state_store.latest_snapshot()).unwrap_err(),
            ] {
                assert!(
                    matches!(
                        err,
                        ConnectorStateStoreError::SnapshotStateMismatch {
                            field: rejected_field,
                            ..
                        } if rejected_field == field
                    ),
                    "signed {field} mismatch must fail covered-state validation"
                );
            }
        }
    }

    #[test]
    fn snapshot_reads_authenticate_creation_metadata() {
        for field in ["header.created_at", "snapshotted_at"] {
            let state_store = test_store(store()).with_snapshot_every_entries(0);
            append_ok(&state_store, state(0, None, lease_id(1)));
            let mut forged =
                run_async(ConnectorStateStore::snapshot(&state_store, &connector_id())).unwrap();
            match field {
                "header.created_at" => forged.header.created_at += 1,
                "snapshotted_at" => forged.snapshotted_at += 1,
                _ => unreachable!(),
            }
            store_snapshot_for_test(&state_store, &forged);
            assert!(matches!(
                run_async(state_store.latest_snapshot()),
                Err(ConnectorStateStoreError::InvalidSnapshotSignature(_))
            ));
        }
    }

    #[test]
    fn snapshot_reads_check_envelope_and_requested_id() {
        let object_store = store();
        let state_store = test_store(object_store.clone()).with_snapshot_every_entries(0);
        append_ok(&state_store, state(0, None, lease_id(1)));
        let snapshot =
            run_async(ConnectorStateStore::snapshot(&state_store, &connector_id())).unwrap();
        let mut stored = state_store
            .stored_object(&snapshot.header, &snapshot, RetentionClass::Pinned)
            .unwrap();
        let wrong_id = ObjectId::from_bytes([0xee; 32]);
        assert!(matches!(
            run_async(state_store.validate_stored_snapshot(wrong_id, &stored, &snapshot)),
            Err(ConnectorStateStoreError::ContentIdMismatch { claimed, .. })
                if claimed == wrong_id
        ));

        stored.header.created_at += 1;
        stored.object_id =
            StoredObject::derive_id(&stored.header, &stored.body, &object_id_key()).unwrap();
        let mismatched_id = stored.object_id;
        run_async(object_store.put(stored)).unwrap();
        assert!(matches!(
            run_async(state_store.load_snapshot(&mismatched_id)),
            Err(ConnectorStateStoreError::HeaderBodyMismatch)
        ));
        assert!(matches!(
            run_async(state_store.latest_snapshot()),
            Err(ConnectorStateStoreError::HeaderBodyMismatch)
        ));
    }

    #[test]
    fn snapshot_signer_does_not_bypass_covered_writer_pin() {
        let object_store = store();
        let state_store = test_store(object_store.clone()).with_snapshot_every_entries(0);
        append_ok(&state_store, state(0, None, lease_id(1)));
        run_async(state_store.snapshot_head()).unwrap().unwrap();

        let untrusted_reader = test_store(object_store)
            .with_trusted_writer_keys([Ed25519SigningKey::generate().verifying_key().to_bytes()]);
        assert!(matches!(
            run_async(untrusted_reader.latest_snapshot()),
            Err(ConnectorStateStoreError::UntrustedWriterKey { .. })
        ));
        assert!(matches!(
            run_async(untrusted_reader.snapshot_head()),
            Err(ConnectorStateStoreError::UntrustedWriterKey { .. })
        ));
    }

    #[test]
    fn compaction_preserves_retained_snapshot_authentication_state() {
        let object_store = store();
        let state_store = test_store(object_store.clone())
            .with_snapshot_every_entries(0)
            .with_snapshot_every_secs(0);
        let (head0, _) = append_ok(&state_store, state(0, None, lease_id(1)));
        let (head1, _) = append_ok(&state_store, state(1, Some(head0), lease_id(2)));
        let snapshot_id = run_async(state_store.snapshot_head()).unwrap().unwrap();
        let (head2, _) = append_ok(&state_store, state(2, Some(head1), lease_id(3)));

        assert_eq!(run_async(state_store.compact(3)).unwrap(), 1);
        assert_eq!(
            run_async(object_store.get_storage_meta(&head0))
                .unwrap()
                .retention,
            RetentionClass::Ephemeral
        );
        for protected in [head1, head2] {
            assert_eq!(
                run_async(object_store.get_storage_meta(&protected))
                    .unwrap()
                    .retention,
                RetentionClass::Pinned
            );
        }

        let gc = crate::GarbageCollector::new(crate::GcConfig::default());
        let collected = run_async(gc.collect(
            &zone_id(),
            &crate::GcRoots::new(),
            object_store.as_ref(),
            1_800_000_000,
        ))
        .unwrap();
        assert_eq!(collected.evicted, 1);
        assert!(!run_async(object_store.exists(&head0)));
        let snapshot = run_async(state_store.load_snapshot(&snapshot_id)).unwrap();
        assert_eq!(snapshot.covers_head, head1);
        assert_eq!(
            run_async(state_store.latest_snapshot()).unwrap().unwrap().0,
            snapshot_id
        );
    }

    struct SnapshotReplayFixture {
        object_store: Arc<MemoryObjectStore>,
        state_store: FcpStoreConnectorStateStore,
        heads: Vec<ObjectId>,
        roots: Vec<ObjectId>,
        snapshot_id: ObjectId,
    }

    impl SnapshotReplayFixture {
        fn new() -> Self {
            let object_store = store();
            let state_store = test_store(object_store.clone())
                .with_trusted_writer_keys([test_state_signing_key().verifying_key().to_bytes()])
                .with_snapshot_every_entries(0)
                .with_snapshot_every_secs(0);
            let mut heads = Vec::new();
            let mut roots = Vec::new();
            let mut snapshot_id = None;
            for seq in 0_u64..=4 {
                let previous = heads.last().copied();
                let (head, _) = append_ok(
                    &state_store,
                    state(seq, previous, lease_id(u8::try_from(seq + 1).unwrap())),
                );
                heads.push(head);
                roots.push(run_async(state_store.read_root()).unwrap().unwrap().0);
                if seq == 2 {
                    snapshot_id = run_async(state_store.snapshot_head()).unwrap();
                }
            }
            Self {
                object_store,
                state_store,
                heads,
                roots,
                snapshot_id: snapshot_id.unwrap(),
            }
        }

        fn reader(&self) -> FcpStoreConnectorStateStore {
            FcpStoreConnectorStateStore::new(
                self.object_store.clone(),
                object_id_key(),
                connector_id(),
                zone_id(),
            )
            .with_trusted_writer_keys([test_state_signing_key().verifying_key().to_bytes()])
        }

        fn store_root_for(&self, head: ObjectId) -> ObjectId {
            run_async(
                self.state_store
                    .store_root(root_with_head(Some(head), 1_700_000_100)),
            )
            .unwrap()
        }
    }

    #[test]
    fn snapshot_replay_recovers_after_gc_without_promoting_an_anchor_to_latest() {
        let fixture = SnapshotReplayFixture::new();
        assert_eq!(run_async(fixture.state_store.compact(3)).unwrap(), 2);
        let collected = run_async(
            crate::GarbageCollector::new(crate::GcConfig::default()).collect(
                &zone_id(),
                &crate::GcRoots::new(),
                fixture.object_store.as_ref(),
                1_800_000_000,
            ),
        )
        .unwrap();
        assert_eq!(collected.evicted, 2);
        for old_head in &fixture.heads[..2] {
            assert!(!run_async(fixture.object_store.exists(old_head)));
        }
        for retained_root in &fixture.roots {
            assert!(run_async(fixture.object_store.exists(retained_root)));
        }

        // A fresh adapter has no cached root. Historical roots still point at
        // the collected prefix, and general discovery must continue to fail.
        let reader = fixture.reader();
        assert!(matches!(
            run_async(reader.read_root()),
            Err(ConnectorStateStoreError::MissingHead(_))
        ));
        let replay =
            run_async(reader.replay_from_snapshot(fixture.roots[4], fixture.snapshot_id, 2))
                .unwrap();
        assert_eq!(replay.root_object_id(), fixture.roots[4]);
        assert_eq!(replay.root().head, Some(fixture.heads[4]));
        assert_eq!(replay.snapshot_object_id(), fixture.snapshot_id);
        assert_eq!(replay.snapshot().covers_seq, 2);
        assert_eq!(replay.covered_head().0, fixture.heads[2]);
        assert_eq!(replay.covered_head().1.prev, Some(fixture.heads[1]));
        assert_eq!(
            replay
                .tail()
                .iter()
                .map(|(_, state)| state.seq)
                .collect::<Vec<_>>(),
            vec![3, 4],
        );
        assert_eq!(replay.head().0, fixture.heads[4]);
        assert_eq!(replay.head().1.seq, 4);
        assert!(matches!(
            run_async(reader.read_root()),
            Err(ConnectorStateStoreError::MissingHead(_))
        ));
        assert_eq!(replay.into_head().0, fixture.heads[4]);
    }

    #[test]
    fn snapshot_replay_requires_the_covered_state_and_every_retained_tail_object() {
        for removed_index in [2, 3] {
            let fixture = SnapshotReplayFixture::new();
            let missing = fixture.heads[removed_index];
            run_async(
                fixture
                    .object_store
                    .set_retention(&missing, RetentionClass::Ephemeral),
            )
            .unwrap();
            let collected = run_async(
                crate::GarbageCollector::new(crate::GcConfig::default()).collect(
                    &zone_id(),
                    &crate::GcRoots::new(),
                    fixture.object_store.as_ref(),
                    1_800_000_000,
                ),
            )
            .unwrap();
            assert_eq!(collected.evicted, 1);
            assert!(!run_async(fixture.object_store.exists(&missing)));
            assert!(matches!(
                run_async(fixture.reader().replay_from_snapshot(
                    fixture.roots[4],
                    fixture.snapshot_id,
                    2,
                )),
                Err(ConnectorStateStoreError::MissingHead(object_id)) if object_id == missing
            ));
        }
    }

    #[test]
    fn snapshot_replay_budget_is_complete_or_error_and_allows_zero_tail() {
        let fixture = SnapshotReplayFixture::new();
        let reader = fixture.reader();
        for limit in [0, 1] {
            assert!(matches!(
                run_async(reader.replay_from_snapshot(
                    fixture.roots[4],
                    fixture.snapshot_id,
                    limit,
                )),
                Err(ConnectorStateStoreError::ReplayLimitExceeded { limit: rejected })
                    if rejected == limit
            ));
        }
        let complete =
            run_async(reader.replay_from_snapshot(fixture.roots[4], fixture.snapshot_id, 2))
                .unwrap();
        assert_eq!(complete.tail().len(), 2);
        let boundary =
            run_async(reader.replay_from_snapshot(fixture.roots[2], fixture.snapshot_id, 0))
                .unwrap();
        assert!(boundary.tail().is_empty());
        assert_eq!(boundary.head().0, fixture.heads[2]);
        assert_eq!(boundary.into_head().1.seq, 2);
    }

    #[test]
    fn snapshot_replay_rejects_an_independently_signed_unrelated_snapshot() {
        let fixture = SnapshotReplayFixture::new();
        let alternate = state(2, Some(fixture.heads[1]), lease_id(99));
        let alternate_head = run_async(fixture.state_store.store_state_object(alternate)).unwrap();
        let unrelated = run_async(fixture.state_store.emit_snapshot(alternate_head)).unwrap();
        assert!(run_async(fixture.state_store.load_snapshot(&unrelated)).is_ok());

        let reader = fixture.reader();
        for (root_object_id, snapshot_object_id) in [
            (fixture.roots[4], unrelated),
            (fixture.roots[1], fixture.snapshot_id),
        ] {
            assert!(matches!(
                run_async(reader.replay_from_snapshot(root_object_id, snapshot_object_id, 5)),
                Err(ConnectorStateStoreError::SnapshotNotAncestor {
                    root_object_id: rejected_root,
                    snapshot_object_id: rejected_snapshot,
                }) if rejected_root == root_object_id && rejected_snapshot == snapshot_object_id
            ));
        }
    }

    #[test]
    fn snapshot_replay_rejects_tampered_snapshot_boundary_and_tail_signatures() {
        let fixture = SnapshotReplayFixture::new();
        let reader = fixture.reader();
        let snapshot = run_async(fixture.state_store.load_snapshot(&fixture.snapshot_id)).unwrap();

        let mut bad_snapshot = snapshot.clone();
        bad_snapshot.signature = Signature::zero();
        let bad_snapshot_id = store_snapshot_for_test(&fixture.state_store, &bad_snapshot);
        assert!(matches!(
            run_async(reader.replay_from_snapshot(fixture.roots[4], bad_snapshot_id, 2)),
            Err(ConnectorStateStoreError::InvalidSnapshotSignature(_))
        ));

        let mut bad_boundary = state(2, Some(fixture.heads[1]), lease_id(99));
        bad_boundary.signature = Signature::zero();
        let bad_boundary_id =
            run_async(fixture.state_store.store_state_object(bad_boundary)).unwrap();
        let mut signed_snapshot = snapshot;
        signed_snapshot.covers_head = bad_boundary_id;
        signed_snapshot.header.refs = vec![bad_boundary_id];
        signed_snapshot
            .sign_with(&test_state_signing_key())
            .unwrap();
        let signed_snapshot_id = store_snapshot_for_test(&fixture.state_store, &signed_snapshot);
        assert!(matches!(
            run_async(reader.replay_from_snapshot(fixture.roots[4], signed_snapshot_id, 2)),
            Err(ConnectorStateStoreError::InvalidStateSignature(_))
        ));

        let mut bad_tail = state(3, Some(fixture.heads[2]), lease_id(98));
        bad_tail.signature = Signature::zero();
        let bad_tail_id = run_async(fixture.state_store.store_state_object(bad_tail)).unwrap();
        let successor = state(4, Some(bad_tail_id), lease_id(97));
        let successor_id = run_async(fixture.state_store.store_state_object(successor)).unwrap();
        let bad_root = fixture.store_root_for(successor_id);
        assert!(matches!(
            run_async(reader.replay_from_snapshot(bad_root, fixture.snapshot_id, 2)),
            Err(ConnectorStateStoreError::InvalidStateSignature(_))
        ));
    }

    #[test]
    fn snapshot_replay_checks_signed_sequence_and_singleton_fencing_edges() {
        let fixture = SnapshotReplayFixture::new();
        let reader = fixture.reader();
        let gap = state(4, Some(fixture.heads[2]), lease_id(90));
        let gap_head = run_async(fixture.state_store.store_state_object(gap)).unwrap();
        let gap_root = fixture.store_root_for(gap_head);
        assert!(matches!(
            run_async(reader.replay_from_snapshot(gap_root, fixture.snapshot_id, 1)),
            Err(ConnectorStateStoreError::SequenceMismatch {
                expected: 3,
                got: 4
            })
        ));

        let mut stale = state(3, Some(fixture.heads[2]), lease_id(91));
        stale.lease_seq = 11;
        stale.sign_with(&test_state_signing_key()).unwrap();
        let stale_head = run_async(fixture.state_store.store_state_object(stale)).unwrap();
        let stale_root = fixture.store_root_for(stale_head);
        assert!(matches!(
            run_async(reader.replay_from_snapshot(stale_root, fixture.snapshot_id, 1)),
            Err(ConnectorStateStoreError::StaleLease {
                held_seq: 11,
                current_seq: 12,
            })
        ));
    }

    #[test]
    fn snapshot_replay_applies_writer_pins_to_every_tail_object() {
        let fixture = SnapshotReplayFixture::new();
        let outsider_key = Ed25519SigningKey::from_bytes(&[0x77; 32]).unwrap();
        let outsider = signed_state(3, Some(fixture.heads[2]), lease_id(92), &outsider_key);
        let outsider_head = run_async(fixture.state_store.store_state_object(outsider)).unwrap();
        let outsider_root = fixture.store_root_for(outsider_head);
        assert!(matches!(
            run_async(
                fixture
                    .reader()
                    .replay_from_snapshot(outsider_root, fixture.snapshot_id, 1,)
            ),
            Err(ConnectorStateStoreError::UntrustedWriterKey { .. })
        ));
    }

    #[test]
    fn snapshot_replay_requires_new_fencing_when_a_trusted_writer_changes() {
        let fixture = SnapshotReplayFixture::new();
        let new_key = Ed25519SigningKey::from_bytes(&[0x78; 32]).unwrap();
        let reader = fixture.reader().with_trusted_writer_keys([
            test_state_signing_key().verifying_key().to_bytes(),
            new_key.verifying_key().to_bytes(),
        ]);
        for lease_seq in [12, 13] {
            let mut successor = signed_state(3, Some(fixture.heads[2]), lease_id(93), &new_key);
            successor.lease_seq = lease_seq;
            successor.sign_with(&new_key).unwrap();
            let head = run_async(fixture.state_store.store_state_object(successor)).unwrap();
            let root = fixture.store_root_for(head);
            let result = run_async(reader.replay_from_snapshot(root, fixture.snapshot_id, 1));
            if lease_seq == 12 {
                assert!(matches!(
                    result,
                    Err(ConnectorStateStoreError::WriterLeaseReuse { lease_seq: 12 })
                ));
            } else {
                let replay = result.unwrap();
                assert_eq!(replay.head().0, head);
                assert_eq!(
                    replay.head().1.writer_public_key,
                    new_key.verifying_key().to_bytes()
                );
            }
        }
    }

    #[test]
    fn snapshot_replay_checks_exact_root_envelope_and_model() {
        let fixture = SnapshotReplayFixture::new();
        let reader = fixture.reader();
        let root = root_with_head(Some(fixture.heads[4]), 1_700_000_200);
        let mut mismatched = fixture
            .state_store
            .stored_object(&root.header, &root, RetentionClass::Pinned)
            .unwrap();
        mismatched.header.created_at += 1;
        mismatched.object_id =
            StoredObject::derive_id(&mismatched.header, &mismatched.body, &object_id_key())
                .unwrap();
        let mismatched_id = mismatched.object_id;
        run_async(fixture.object_store.put(mismatched)).unwrap();
        assert!(matches!(
            run_async(reader.replay_from_snapshot(mismatched_id, fixture.snapshot_id, 2)),
            Err(ConnectorStateStoreError::HeaderBodyMismatch)
        ));

        let mut wrong_model = root;
        wrong_model.model = ConnectorStateModel::Stateless;
        let wrong_model_id = run_async(fixture.state_store.store_root(wrong_model)).unwrap();
        assert!(matches!(
            run_async(reader.replay_from_snapshot(wrong_model_id, fixture.snapshot_id, 2)),
            Err(ConnectorStateStoreError::IdentityMismatch {
                field: "state_model",
                ..
            })
        ));
    }

    #[test]
    fn snapshot_reloads_emitted_id_when_newer_snapshot_wins_race() {
        let object_store =
            Arc::new(PausedPutObjectStore::new(usize::MAX, false).pause_first_snapshot_get());
        let state_store = test_store(object_store.clone())
            .with_snapshot_every_entries(0)
            .with_snapshot_every_secs(0);
        let (head0, _) = append_ok(&state_store, state(0, None, lease_id(1)));

        run_async(async {
            let requested_connector = connector_id();
            let mut first_snapshot =
                ConnectorStateStore::snapshot(&state_store, &requested_connector);
            assert!(futures_util::poll!(first_snapshot.as_mut()).is_pending());
            assert_eq!(object_store.puts.load(Ordering::SeqCst), 3);
            assert_eq!(object_store.snapshot_gets.load(Ordering::SeqCst), 1);

            let outcome = state_store
                .append_object(state(1, Some(head0), lease_id(2)))
                .await
                .unwrap();
            let ConnectorStateAppendOutcome::Committed {
                object_id: head1, ..
            } = outcome
            else {
                panic!("concurrent append must commit");
            };
            let newer_id = state_store.snapshot_head().await.unwrap().unwrap();

            object_store.release();
            let requested = first_snapshot.await.unwrap();
            assert_eq!(requested.covers_head, head0);
            assert_eq!(requested.covers_seq, 0);
            requested
                .verify_signature_with(&test_state_signing_key().verifying_key())
                .unwrap();

            let latest = state_store.latest_snapshot().await.unwrap().unwrap();
            assert_eq!(latest.0, newer_id);
            assert_eq!(latest.1.covers_head, head1);
            assert_eq!(latest.1.covers_seq, 1);
        });
    }

    #[test]
    fn latest_snapshot_empty_store_returns_none() {
        let state_store = test_store(store());
        assert!(run_async(state_store.latest_snapshot()).unwrap().is_none());
    }

    #[test]
    fn snapshot_head_empty_store_returns_none() {
        let state_store = test_store(store());
        assert!(run_async(state_store.snapshot_head()).unwrap().is_none());
    }

    #[test]
    fn automatic_snapshot_emits_on_configured_interval() {
        let state_store = test_store(store()).with_snapshot_every_entries(2);
        let (head0, first_snapshot) = append_ok(&state_store, state(0, None, lease_id(1)));
        let (_head1, second_snapshot) = append_ok(&state_store, state(1, Some(head0), lease_id(2)));
        assert!(first_snapshot.is_none());
        assert!(second_snapshot.is_some());
        let latest = run_async(state_store.latest_snapshot()).unwrap().unwrap();
        assert_eq!(latest.1.covers_seq, 1);
    }

    #[test]
    fn automatic_snapshot_emits_after_elapsed_interval() {
        let state_store = test_store(store()).with_snapshot_every_entries(0);
        let (head0, first_snapshot) = append_ok(&state_store, state(0, None, lease_id(1)));
        assert!(first_snapshot.is_none());
        let first_snapshot_id = run_async(state_store.snapshot_head()).unwrap().unwrap();
        let first_snapshot = run_async(state_store.latest_snapshot()).unwrap().unwrap();
        assert_eq!(first_snapshot.0, first_snapshot_id);
        assert_eq!(first_snapshot.1.covers_seq, 0);

        let mut stale_state = state(1, Some(head0), lease_id(2));
        stale_state.updated_at = first_snapshot.1.snapshotted_at + DEFAULT_SNAPSHOT_EVERY_SECS;
        stale_state.sign_with(&test_state_signing_key()).unwrap();
        let (_head1, second_snapshot) = append_ok(&state_store, stale_state);

        assert!(second_snapshot.is_some());
        let latest = run_async(state_store.latest_snapshot()).unwrap().unwrap();
        assert_eq!(latest.1.covers_seq, 1);
    }

    #[test]
    fn elapsed_snapshot_policy_can_be_disabled() {
        let state_store = test_store(store())
            .with_snapshot_every_entries(0)
            .with_snapshot_every_secs(0);
        let (head0, _) = append_ok(&state_store, state(0, None, lease_id(1)));
        run_async(state_store.snapshot_head()).unwrap().unwrap();

        let mut stale_state = state(1, Some(head0), lease_id(2));
        stale_state.updated_at += DEFAULT_SNAPSHOT_EVERY_SECS * 2;
        stale_state.sign_with(&test_state_signing_key()).unwrap();
        let (_head1, second_snapshot) = append_ok(&state_store, stale_state);

        assert!(second_snapshot.is_none());
        let latest = run_async(state_store.latest_snapshot()).unwrap().unwrap();
        assert_eq!(latest.1.covers_seq, 0);
    }

    #[test]
    fn snapshot_head_uses_current_head() {
        let state_store = test_store(store()).with_snapshot_every_entries(0);
        let (head0, _) = append_ok(&state_store, state(0, None, lease_id(1)));
        let snapshot_id = run_async(state_store.snapshot_head()).unwrap().unwrap();
        let latest = run_async(state_store.latest_snapshot()).unwrap().unwrap();
        assert_eq!(latest.0, snapshot_id);
        assert_eq!(latest.1.covers_head, head0);
    }

    #[test]
    fn snapshot_latest_prefers_highest_sequence() {
        let state_store = test_store(store()).with_snapshot_every_entries(1);
        let (head0, _) = append_ok(&state_store, state(0, None, lease_id(1)));
        append_ok(&state_store, state(1, Some(head0), lease_id(2)));
        let latest = run_async(state_store.latest_snapshot()).unwrap().unwrap();
        assert_eq!(latest.1.covers_seq, 1);
    }

    #[test]
    fn read_root_detects_tampered_object_id() {
        let object_store = store();
        let state_store = test_store(object_store.clone());
        let mut root = root_with_head(None, 11);
        let mut stored = state_store
            .stored_object(&root.header, &root, RetentionClass::Pinned)
            .unwrap();
        stored.object_id = ObjectId::from_bytes([7; 32]);
        root.header.created_at = 12;
        run_async(object_store.put(stored)).unwrap();
        let err = run_async(state_store.read_root()).unwrap_err();
        assert!(matches!(
            err,
            ConnectorStateStoreError::ContentIdMismatch { .. }
        ));
    }

    #[test]
    fn read_chain_detects_header_body_mismatch() {
        let object_store = store();
        let state_store = test_store(object_store.clone());
        let state_obj = state(0, None, lease_id(1));
        let mut stored = state_store
            .stored_object(&state_obj.header, &state_obj, RetentionClass::Pinned)
            .unwrap();
        stored.header.created_at += 1;
        stored.object_id =
            StoredObject::derive_id(&stored.header, &stored.body, &object_id_key()).unwrap();
        let tampered_state_id = stored.object_id;
        run_async(object_store.put(stored)).unwrap();
        run_async(state_store.store_root(root_with_head(Some(tampered_state_id), 11))).unwrap();
        let err = run_async(state_store.read_chain(None, 1)).unwrap_err();
        assert!(matches!(err, ConnectorStateStoreError::HeaderBodyMismatch));
    }

    #[test]
    fn root_requires_head_reference() {
        let state_store = test_store(store());
        let mut root = root_with_head(Some(ObjectId::from_bytes([5; 32])), 11);
        root.header.refs.clear();
        let err = run_async(state_store.store_root(root)).unwrap_err();
        assert!(matches!(err, ConnectorStateStoreError::MissingHead(_)));
    }

    fn replica_limits() -> ConnectorStateReplicaLimits {
        ConnectorStateReplicaLimits {
            max_objects: 64,
            max_bytes: 4 * 1024 * 1024,
        }
    }

    fn export_test_replica(
        state_store: &FcpStoreConnectorStateStore,
    ) -> ConnectorStateReplicaBundle {
        let root_id = run_async(state_store.read_root()).unwrap().unwrap().0;
        run_async(state_store.export_replica(root_id, replica_limits())).unwrap()
    }

    fn replica_with_states(states: &[ConnectorStateObject]) -> ConnectorStateReplicaBundle {
        let state_store = test_store(store());
        let mut objects: Vec<_> = states
            .iter()
            .map(|state| {
                state_store
                    .stored_object(&state.header, state, RetentionClass::Pinned)
                    .unwrap()
            })
            .collect();
        let head = objects.last().unwrap().object_id;
        let root = state_store.root_for_head(states.last().unwrap(), head);
        let root_object = state_store
            .stored_object(&root.header, &root, RetentionClass::Pinned)
            .unwrap();
        let root_object_id = root_object.object_id;
        objects.push(root_object);
        ConnectorStateReplicaBundle {
            root_object_id,
            objects,
        }
    }

    fn replica_bytes(bundle: &ConnectorStateReplicaBundle) -> usize {
        bundle
            .objects
            .iter()
            .map(|object| {
                StoredObject::canonical_bytes(&object.header, &object.body)
                    .unwrap()
                    .len()
            })
            .sum()
    }

    fn replica_payload(body: &[u8], references: Vec<ObjectId>) -> StoredObject {
        let mut header = header(
            SchemaId::new(
                "fcp.connector_state",
                "encrypted_payload",
                Version::new(1, 0, 0),
            ),
            1_700_000_000,
            None,
        );
        header.encryption_kind = fcp_core::ObjectEncryptionKind::ThresholdHpkeQuorum {
            threshold: 2,
            epoch: 7,
        };
        header.refs = references;
        StoredObject {
            object_id: StoredObject::derive_id(&header, body, &object_id_key()).unwrap(),
            header,
            body: body.to_vec(),
            storage: StorageMeta {
                retention: RetentionClass::Ephemeral,
            },
        }
    }

    fn replica_with_payloads(
        mut payloads: Vec<StoredObject>,
        references: Vec<ObjectId>,
    ) -> ConnectorStateReplicaBundle {
        let mut signed = state(0, None, lease_id(1));
        signed.header.refs.extend(references);
        signed.sign_with(&test_state_signing_key()).unwrap();
        let mut bundle = replica_with_states(&[signed]);
        payloads.append(&mut bundle.objects);
        bundle.objects = payloads;
        bundle
    }

    fn replica_source_from_objects(
        bundle: &ConnectorStateReplicaBundle,
    ) -> (Arc<ReplicaReadProbe>, FcpStoreConnectorStateStore) {
        let objects = store();
        for object in &bundle.objects {
            run_async(objects.put(object.clone())).unwrap();
        }
        let probe = Arc::new(ReplicaReadProbe::new(objects));
        let source = test_store(probe.clone())
            .with_trusted_writer_keys([test_state_signing_key().verifying_key().to_bytes()]);
        (probe, source)
    }

    #[test]
    fn bounded_current_root_refreshes_cached_heads_and_refuses_forks() {
        let objects = store();
        let source = test_store(objects)
            .with_snapshot_every_entries(0)
            .with_snapshot_every_secs(0);
        let (head0, _) = append_ok(&source, state(0, None, lease_id(1)));
        let cached = run_async(source.read_root()).unwrap().unwrap().0;
        let (head1, advanced) =
            store_replicated_state_and_root(&source, state(1, Some(head0), lease_id(2)));
        assert_ne!(advanced, cached);
        assert_eq!(source.cached_root().unwrap().0, cached);
        assert_eq!(
            run_async(source.read_current_root_checked(replica_limits(), || Ok(()))).unwrap(),
            Some(advanced)
        );
        for anchor in [None, Some(head0), Some(head1)] {
            assert_eq!(
                run_async(source.read_current_head_checked(replica_limits(), anchor, || Ok(())))
                    .unwrap(),
                Some(ConnectorStateReplicaHead {
                    root_object_id: advanced,
                    tip: Some((head1, 1)),
                })
            );
        }
        // Root IDs are not signed state ancestors, even when in the catalog.
        assert!(matches!(
            run_async(source.read_current_head_checked(replica_limits(), Some(cached), || Ok(()))),
            Err(ConnectorStateStoreError::InvalidReplica { .. })
        ));
        assert_eq!(source.cached_root().unwrap().0, cached);

        store_replicated_state_and_root(&source, state(1, Some(head0), lease_id(3)));
        assert!(matches!(
            run_async(source.read_current_root_checked(replica_limits(), || Ok(()))),
            Err(ConnectorStateStoreError::ForkDetected { .. })
        ));
    }

    #[test]
    fn bounded_current_root_distinguishes_signed_genesis_from_payloads() {
        let payload = replica_payload(b"opaque-checkpoint", Vec::new());
        let bundle = replica_with_payloads(vec![payload.clone()], vec![payload.object_id]);
        let (_, source) = replica_source_from_objects(&bundle);
        let head = run_async(source.read_current_head_checked(replica_limits(), None, || Ok(())))
            .unwrap()
            .unwrap();
        assert_eq!(head.root_object_id, bundle.root_object_id);
        assert_eq!(head.tip, Some((bundle.objects[1].object_id, 0)));
        assert!(matches!(
            run_async(source.read_current_head_checked(
                replica_limits(),
                Some(payload.object_id),
                || Ok(())
            )),
            Err(ConnectorStateStoreError::InvalidReplica { .. })
        ));
    }

    #[test]
    fn bounded_current_root_charges_complete_catalog_before_disclosure() {
        let payload = replica_payload(b"opaque-checkpoint", Vec::new());
        let bundle = replica_with_payloads(vec![payload.clone()], vec![payload.object_id]);
        let (objects, source) = replica_source_from_objects(&bundle);
        let exact = ConnectorStateReplicaLimits {
            max_objects: bundle.objects.len(),
            max_bytes: replica_bytes(&bundle),
        };
        assert!(
            run_async(source.read_current_root_checked(
                ConnectorStateReplicaLimits {
                    max_objects: exact.max_objects - 1,
                    ..exact
                },
                || Ok(())
            ))
            .is_err()
        );
        assert_eq!(objects.gets.load(Ordering::SeqCst), 0);
        assert_eq!(
            run_async(source.read_current_root_checked(exact, || Ok(()))).unwrap(),
            Some(bundle.root_object_id)
        );
        assert_eq!(objects.gets.load(Ordering::SeqCst), exact.max_objects);
        assert!(matches!(
            run_async(source.read_current_root_checked(
                ConnectorStateReplicaLimits {
                    max_bytes: exact.max_bytes - 1,
                    ..exact
                },
                || Ok(())
            )),
            Err(ConnectorStateStoreError::ReplicaByteLimitExceeded { .. })
        ));
        // An unrelated object is still catalog work and cannot be hidden from
        // the discovery budget simply because export would omit its body.
        run_async(
            objects
                .inner
                .put(replica_payload(b"unreferenced", Vec::new())),
        )
        .unwrap();
        assert!(run_async(source.read_current_root_checked(exact, || Ok(()))).is_err());
        assert_eq!(objects.mutations.load(Ordering::SeqCst), 0);
        assert!(source.cached_root().is_none());
    }

    #[test]
    fn bounded_current_root_validates_payloads_and_writer_pins() {
        let payload = replica_payload(b"opaque-checkpoint", Vec::new());
        let bundle = replica_with_payloads(vec![payload.clone()], vec![payload.object_id]);
        for missing in [false, true] {
            let mut damaged = bundle.clone();
            if missing {
                damaged
                    .objects
                    .retain(|object| object.object_id != payload.object_id);
            } else {
                damaged
                    .objects
                    .iter_mut()
                    .find(|object| object.object_id == payload.object_id)
                    .unwrap()
                    .body
                    .push(0);
            }
            let (_, source) = replica_source_from_objects(&damaged);
            assert!(
                run_async(source.read_current_root_checked(replica_limits(), || Ok(()))).is_err()
            );
        }
        let (objects, _) = replica_source_from_objects(&bundle);
        let source = test_store(objects).with_trusted_writer_keys([Ed25519SigningKey::from_bytes(
            &[91; 32],
        )
        .unwrap()
        .verifying_key()
        .to_bytes()]);
        assert!(matches!(
            run_async(source.read_current_root_checked(replica_limits(), || Ok(()))),
            Err(ConnectorStateStoreError::UntrustedWriterKey { .. })
        ));
    }

    #[test]
    fn bounded_current_root_checks_authority_before_reads_after_errors_and_at_return() {
        let bundle = replica_with_states(&[state(0, None, lease_id(1))]);
        let (objects, source) = replica_source_from_objects(&bundle);
        assert!(
            run_async(source.read_current_root_checked(replica_limits(), denied_replica_read))
                .is_err()
        );
        assert_eq!(objects.gets.load(Ordering::SeqCst), 0);
        objects.fail_on_get.store(1, Ordering::SeqCst);
        let error = run_async(source.read_current_root_checked(replica_limits(), || {
            if objects.gets.load(Ordering::SeqCst) > 0 {
                denied_replica_read()
            } else {
                Ok(())
            }
        }))
        .unwrap_err();
        assert!(matches!(
            error,
            ConnectorStateStoreError::InvalidReplica { .. }
        ));
        objects.fail_on_get.store(0, Ordering::SeqCst);
        let checks = AtomicUsize::new(0);
        run_async(source.read_current_root_checked(replica_limits(), || {
            checks.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }))
        .unwrap();
        let final_check = checks.load(Ordering::SeqCst);
        checks.store(0, Ordering::SeqCst);
        assert!(
            run_async(source.read_current_root_checked(replica_limits(), || {
                if checks.fetch_add(1, Ordering::SeqCst) + 1 == final_check {
                    denied_replica_read()
                } else {
                    Ok(())
                }
            }))
            .is_err()
        );
        assert_eq!(objects.mutations.load(Ordering::SeqCst), 0);
        assert!(source.cached_root().is_none());
    }

    #[test]
    fn bounded_current_root_requires_supported_complete_enumeration() {
        let unsupported = Arc::new(FailNthPutObjectStore::new(store(), usize::MAX));
        let source = test_store(unsupported);
        assert!(matches!(
            run_async(source.read_current_root_checked(replica_limits(), || Ok(()))),
            Err(ConnectorStateStoreError::ObjectStore(ObjectStoreError::Io(
                _
            )))
        ));
        let empty = test_store(store());
        assert_eq!(
            run_async(empty.read_current_root_checked(replica_limits(), || Ok(()))).unwrap(),
            None
        );
    }

    #[test]
    fn bounded_current_root_survives_durable_reopen_and_enforces_catalog_limit() {
        let directory = tempfile::tempdir().unwrap();
        let mut config = DurableObjectStoreConfig::new(directory.path());
        config.mac_key = Some([41; 32]);
        let bundle = replica_with_states(&[state(0, None, lease_id(1))]);
        {
            let objects = DurableObjectStore::open(config.clone()).unwrap();
            for object in &bundle.objects {
                run_async(objects.put(object.clone())).unwrap();
            }
        }
        let objects = Arc::new(DurableObjectStore::open(config).unwrap());
        assert!(run_async(objects.list_zone_bounded(&zone_id(), 1)).is_err());
        let source = test_store(objects);
        assert_eq!(
            run_async(source.read_current_root_checked(replica_limits(), || Ok(()))).unwrap(),
            Some(bundle.root_object_id)
        );
    }

    #[test]
    fn replica_payload_closure_survives_durable_reopen() {
        let directory = tempfile::tempdir().unwrap();
        for checkpoint_after_ops in [0, 1] {
            let mut source_config = DurableObjectStoreConfig::new(
                directory
                    .path()
                    .join(format!("payload-source-{checkpoint_after_ops}")),
            );
            source_config.checkpoint_after_ops = checkpoint_after_ops;
            source_config.mac_key = Some([0x61; 32]);
            let mut target_config = DurableObjectStoreConfig::new(
                directory
                    .path()
                    .join(format!("payload-target-{checkpoint_after_ops}")),
            );
            target_config.checkpoint_after_ops = checkpoint_after_ops;
            target_config.mac_key = Some([0x62; 32]);
            // Deliberately not parseable plaintext CBOR. A storage replica has
            // neither a reason nor authority to decrypt these payloads.
            let leaf_a = replica_payload(b"\xff\x00ciphertext", Vec::new());
            let leaf_b = replica_payload(b"\xa2", Vec::new());
            let branch_a = replica_payload(b"sealed-a", vec![leaf_a.object_id]);
            let branch_b = replica_payload(
                b"sealed-b",
                vec![leaf_a.object_id, leaf_b.object_id, leaf_a.object_id],
            );
            let payloads = [leaf_a, leaf_b, branch_a, branch_b];
            let (bundle, head0, head1) = {
                let source_objects =
                    Arc::new(DurableObjectStore::open(source_config.clone()).unwrap());
                for payload in &payloads {
                    run_async(source_objects.put(payload.clone())).unwrap();
                }
                let source =
                    test_store(source_objects).with_trusted_writer_keys([test_state_signing_key()
                        .verifying_key()
                        .to_bytes()]);
                let mut first = state(0, None, lease_id(1));
                first.header.refs.push(payloads[2].object_id);
                first.sign_with(&test_state_signing_key()).unwrap();
                let (head0, _) = append_ok(&source, first);
                let mut second = state(1, Some(head0), lease_id(2));
                second
                    .header
                    .refs
                    .extend([head0, payloads[3].object_id, payloads[2].object_id]);
                second.sign_with(&test_state_signing_key()).unwrap();
                let (head1, _) = append_ok(&source, second);
                let bundle = export_test_replica(&source);
                assert_eq!(bundle.objects.len(), 7);
                assert_eq!(bundle.objects[4].object_id, head0);
                assert_eq!(bundle.objects[5].object_id, head1);
                assert_eq!(bundle.objects[6].object_id, bundle.root_object_id);
                let limits = ConnectorStateReplicaLimits {
                    max_objects: bundle.objects.len(),
                    max_bytes: replica_bytes(&bundle),
                };
                let inspection = run_async(source.inspect_replica_checked(
                    bundle.root_object_id,
                    limits,
                    || Ok(()),
                ))
                .unwrap();
                assert_eq!(inspection.object_count, limits.max_objects);
                assert_eq!(inspection.canonical_bytes, limits.max_bytes);

                let target = test_store(Arc::new(
                    DurableObjectStore::open(target_config.clone()).unwrap(),
                ))
                .with_trusted_writer_keys([test_state_signing_key().verifying_key().to_bytes()]);
                let mut shuffled = bundle.clone();
                shuffled.objects.reverse();
                let change = run_async(target.import_replica(shuffled, limits))
                    .unwrap()
                    .unwrap();
                assert_eq!(change.object_id, Some(bundle.root_object_id));
                (bundle, head0, head1)
            };

            let source = test_store(Arc::new(DurableObjectStore::open(source_config).unwrap()));
            assert_eq!(
                run_async(source.export_replica(bundle.root_object_id, replica_limits())).unwrap(),
                bundle
            );
            let target_objects = Arc::new(DurableObjectStore::open(target_config).unwrap());
            let target = test_store(target_objects.clone());
            let mut retained = bundle.clone();
            for object in &mut retained.objects {
                object.storage.retention = RetentionClass::Pinned;
            }
            assert_eq!(
                run_async(target.export_replica(bundle.root_object_id, replica_limits())).unwrap(),
                retained
            );
            assert_eq!(
                run_async(target.read_root()).unwrap().unwrap().1.head,
                Some(head1)
            );
            assert_eq!(run_async(target.read_chain(None, 64)).unwrap()[0].0, head0);
            for payload in &payloads {
                let stored = run_async(target_objects.get(&payload.object_id)).unwrap();
                assert_eq!(stored.header, payload.header);
                assert_eq!(stored.body, payload.body);
                assert_eq!(stored.storage.retention, RetentionClass::Pinned);
            }
            assert!(!run_async(target_objects.exists(&lease_id(1))));
            assert!(!run_async(target_objects.exists(&lease_id(2))));
        }
    }

    #[test]
    fn replica_payload_validation_rejects_missing_tampered_and_foreign_dependencies() {
        let leaf = replica_payload(b"opaque", Vec::new());
        let parent = replica_payload(b"parent", vec![leaf.object_id]);
        let valid =
            replica_with_payloads(vec![leaf.clone(), parent.clone()], vec![parent.object_id]);
        let mut missing = valid.clone();
        missing
            .objects
            .retain(|object| object.object_id != leaf.object_id);
        let mut tampered = valid.clone();
        tampered.objects[0].body.push(0);

        let mut other_zone = leaf.clone();
        other_zone.header.zone_id = other_zone_id();
        other_zone.header.provenance = Provenance::new(other_zone_id());
        other_zone.object_id =
            StoredObject::derive_id(&other_zone.header, &other_zone.body, &object_id_key())
                .unwrap();
        let cross_zone_parent = replica_payload(b"parent", vec![other_zone.object_id]);
        let cross_zone = replica_with_payloads(
            vec![other_zone, cross_zone_parent.clone()],
            vec![cross_zone_parent.object_id],
        );

        let mut foreign = leaf;
        foreign.header.foreign_refs.push(lease_id(91));
        foreign.object_id =
            StoredObject::derive_id(&foreign.header, &foreign.body, &object_id_key()).unwrap();
        let foreign_parent = replica_payload(b"parent", vec![foreign.object_id]);
        let foreign_refs = replica_with_payloads(
            vec![foreign, foreign_parent.clone()],
            vec![foreign_parent.object_id],
        );

        let fixture = test_store(store());
        let mut other_state = state(0, None, lease_id(2));
        other_state.connector_id = other_connector_id();
        other_state.sign_with(&test_state_signing_key()).unwrap();
        let other_state = fixture
            .stored_object(&other_state.header, &other_state, RetentionClass::Pinned)
            .unwrap();
        let foreign_history =
            replica_with_payloads(vec![other_state.clone()], vec![other_state.object_id]);

        for bundle in [missing, tampered, cross_zone, foreign_refs, foreign_history] {
            let (probe, source) = replica_source_from_objects(&bundle);
            assert!(
                run_async(source.export_replica(bundle.root_object_id, replica_limits())).is_err()
            );
            assert!(
                run_async(source.inspect_replica_checked(
                    bundle.root_object_id,
                    replica_limits(),
                    || Ok(()),
                ))
                .is_err()
            );
            assert_eq!(probe.mutations.load(Ordering::SeqCst), 0);
            for retain in [false, true] {
                let objects = Arc::new(ReplicaReadProbe::new(store()));
                let target = test_store(objects.clone());
                let generation = target.change_bus.generation();
                let result = if retain {
                    run_async(target.retain_replica_checked(
                        bundle.clone(),
                        replica_limits(),
                        || Ok(()),
                    ))
                } else {
                    run_async(target.import_replica(bundle.clone(), replica_limits()))
                };
                assert!(result.is_err());
                assert_eq!(objects.mutations.load(Ordering::SeqCst), 0);
                assert_eq!(target.change_bus.generation(), generation);
            }
        }
    }

    #[test]
    fn replica_payload_authority_requires_signed_reachability() {
        let payload = replica_payload(b"not-authorized-by-root", Vec::new());
        let fixture = test_store(store());
        let mut unsigned = replica_with_payloads(vec![payload.clone()], Vec::new());
        let root_object = unsigned.objects.last_mut().unwrap();
        let mut root: ConnectorStateRoot = fixture
            .decode_stored(
                root_object,
                &FcpStoreConnectorStateStore::root_schema_id(),
                "root",
            )
            .unwrap();
        root.header.refs.push(payload.object_id);
        *root_object = fixture
            .stored_object(&root.header, &root, RetentionClass::Pinned)
            .unwrap();
        unsigned.root_object_id = root_object.object_id;
        let (probe, source) = replica_source_from_objects(&unsigned);
        assert!(
            run_async(source.export_replica(unsigned.root_object_id, replica_limits())).is_err()
        );
        assert_eq!(
            probe.gets.load(Ordering::SeqCst),
            1,
            "unsigned root must not authorize payload reads"
        );

        let mut unrelated = replica_with_states(&[state(0, None, lease_id(1))]);
        unrelated.objects.push(payload.clone());
        let (_, source) = replica_source_from_objects(&unrelated);
        assert_eq!(
            run_async(source.export_replica(unrelated.root_object_id, replica_limits()))
                .unwrap()
                .objects
                .len(),
            2
        );

        let mut foreign_state = state(0, None, lease_id(1));
        foreign_state.header.foreign_refs.push(payload.object_id);
        foreign_state.sign_with(&test_state_signing_key()).unwrap();
        let foreign_state = replica_with_states(&[foreign_state]);
        let (_, source) = replica_source_from_objects(&foreign_state);
        assert!(
            run_async(source.export_replica(foreign_state.root_object_id, replica_limits()))
                .is_err()
        );

        for bundle in [unsigned, unrelated, foreign_state] {
            let objects = Arc::new(ReplicaReadProbe::new(store()));
            let target = test_store(objects.clone());
            assert!(run_async(target.import_replica(bundle, replica_limits())).is_err());
            assert_eq!(objects.mutations.load(Ordering::SeqCst), 0);
        }

        let signed = replica_with_payloads(vec![payload.clone()], vec![payload.object_id]);
        let (probe, source) = replica_source_from_objects(&signed);
        let source = source.with_trusted_writer_keys([[0x91; 32]]);
        assert!(matches!(
            run_async(source.export_replica(signed.root_object_id, replica_limits())),
            Err(ConnectorStateStoreError::UntrustedWriterKey { .. })
        ));
        assert_eq!(
            probe.gets.load(Ordering::SeqCst),
            2,
            "untrusted signer must not authorize payload reads"
        );
    }

    #[test]
    fn replica_payload_budgets_include_shared_graphs_and_longest_paths() {
        let mut payloads = Vec::new();
        let mut previous = None;
        for _ in 0..MAX_REPLICA_PAYLOAD_REFERENCE_DEPTH {
            let payload = replica_payload(b"sealed", previous.into_iter().collect());
            previous = Some(payload.object_id);
            payloads.push(payload);
        }
        // Visit each short path first. A plain visited-set DFS would miss the
        // longest path when a later parent reuses a completed child subtree.
        let references = payloads.iter().map(|object| object.object_id).collect();
        let valid = replica_with_payloads(payloads.clone(), references);
        let exact = ConnectorStateReplicaLimits {
            max_objects: valid.objects.len(),
            max_bytes: replica_bytes(&valid),
        };
        let (probe, source) = replica_source_from_objects(&valid);
        let exported = run_async(source.export_replica(valid.root_object_id, exact)).unwrap();
        assert_eq!(probe.gets.load(Ordering::SeqCst), exact.max_objects);
        let inspected =
            run_async(source.inspect_replica_checked(valid.root_object_id, exact, || Ok(())))
                .unwrap();
        assert_eq!(inspected.object_count, exact.max_objects);
        assert_eq!(inspected.canonical_bytes, exact.max_bytes);
        run_async(test_store(store()).import_replica(exported, exact))
            .unwrap()
            .unwrap();

        for limits in [
            ConnectorStateReplicaLimits {
                max_objects: exact.max_objects - 1,
                ..exact
            },
            ConnectorStateReplicaLimits {
                max_bytes: exact.max_bytes - 1,
                ..exact
            },
        ] {
            let (probe, source) = replica_source_from_objects(&valid);
            assert!(run_async(source.export_replica(valid.root_object_id, limits)).is_err());
            assert!(probe.gets.load(Ordering::SeqCst) <= limits.max_objects);
            assert!(
                run_async(source.inspect_replica_checked(valid.root_object_id, limits, || Ok(())))
                    .is_err()
            );
            let objects = Arc::new(ReplicaReadProbe::new(store()));
            let target = test_store(objects.clone());
            assert!(run_async(target.import_replica(valid.clone(), limits)).is_err());
            assert!(
                run_async(target.retain_replica_checked(valid.clone(), limits, || Ok(()))).is_err()
            );
            assert_eq!(objects.mutations.load(Ordering::SeqCst), 0);
        }

        payloads.push(replica_payload(
            b"one-too-deep",
            previous.into_iter().collect(),
        ));
        let references = payloads.iter().map(|object| object.object_id).collect();
        let deep = replica_with_payloads(payloads, references);
        let limits = ConnectorStateReplicaLimits {
            max_objects: deep.objects.len(),
            max_bytes: replica_bytes(&deep),
        };
        let (_, source) = replica_source_from_objects(&deep);
        let objects = Arc::new(ReplicaReadProbe::new(store()));
        let target = test_store(objects.clone());
        for result in [
            run_async(source.export_replica(deep.root_object_id, limits)).map(|_| ()),
            run_async(source.inspect_replica_checked(deep.root_object_id, limits, || Ok(())))
                .map(|_| ()),
            run_async(target.import_replica(deep.clone(), limits)).map(|_| ()),
            run_async(target.retain_replica_checked(deep, limits, || Ok(()))).map(|_| ()),
        ] {
            assert!(
                matches!(result, Err(ConnectorStateStoreError::InvalidReplica { reason }) if reason.contains("depth limit"))
            );
        }
        assert_eq!(objects.mutations.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn replica_payload_reads_recheck_authority_and_writes_precede_root_publication() {
        let leaf = replica_payload(b"sealed-leaf", Vec::new());
        let parent = replica_payload(b"sealed-parent", vec![leaf.object_id]);
        let bundle =
            replica_with_payloads(vec![leaf.clone(), parent.clone()], vec![parent.object_id]);
        for inspect in [false, true] {
            for fail_on_get in [0, 3] {
                let (probe, source) = replica_source_from_objects(&bundle);
                probe.fail_on_get.store(fail_on_get, Ordering::SeqCst);
                let authorize = || {
                    if probe.gets.load(Ordering::SeqCst) >= 3 {
                        denied_replica_read()
                    } else {
                        Ok(())
                    }
                };
                let result = if inspect {
                    run_async(source.inspect_replica_checked(
                        bundle.root_object_id,
                        replica_limits(),
                        authorize,
                    ))
                    .map(|_| ())
                } else {
                    run_async(source.export_replica_checked(
                        bundle.root_object_id,
                        replica_limits(),
                        authorize,
                    ))
                    .map(|_| ())
                };
                assert!(
                    matches!(result, Err(ConnectorStateStoreError::InvalidReplica { reason }) if reason.contains("authority revoked"))
                );
                assert_eq!(probe.gets.load(Ordering::SeqCst), 3);
                assert_eq!(probe.mutations.load(Ordering::SeqCst), 0);
            }
        }

        let objects = Arc::new(FailNthPutObjectStore::new(store(), 2));
        let target = test_store(objects.clone());
        assert!(run_async(target.import_replica(bundle.clone(), replica_limits())).is_err());
        assert_eq!(objects.puts.load(Ordering::SeqCst), 2);
        assert!(run_async(target.read_root()).unwrap().is_none());
        assert!(
            !run_async(objects.exists(&bundle.objects[2].object_id)),
            "state must wait for every payload write"
        );
        assert!(!run_async(objects.exists(&bundle.root_object_id)));

        let inner = store();
        let mut corrupted = leaf;
        corrupted.body.push(0);
        run_async(inner.put(corrupted)).unwrap();
        let objects = Arc::new(ReplicaReadProbe::new(inner));
        let target = test_store(objects.clone());
        assert!(matches!(
            run_async(target.import_replica(bundle, replica_limits())),
            Err(ConnectorStateStoreError::ReplicaObjectConflict { .. })
        ));
        assert_eq!(objects.mutations.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn retaining_a_replica_preserves_independent_pins_and_longer_payload_leases() {
        let leaf = replica_payload(b"long-lived", Vec::new());
        let parent = replica_payload(b"pinned", vec![leaf.object_id]);
        let parent_id = parent.object_id;
        let bundle = replica_with_payloads(vec![leaf.clone(), parent], vec![parent_id]);
        let directory = tempfile::TempDir::new().unwrap();

        for checkpoint_after_ops in [0, 2] {
            let mut config = DurableObjectStoreConfig::new(
                directory
                    .path()
                    .join(format!("retention-{checkpoint_after_ops}")),
            );
            config.checkpoint_after_ops = checkpoint_after_ops;
            config.mac_key = Some([0x5b; 32]);
            let short = RetentionClass::Lease { expires_at: 100 };
            let long = RetentionClass::Lease { expires_at: 200 };
            {
                let objects = Arc::new(DurableObjectStore::open(config.clone()).unwrap());
                let replica = test_store(objects.clone()).with_retention(RetentionClass::Ephemeral);
                run_async(replica.import_replica(bundle.clone(), replica_limits()))
                    .unwrap()
                    .expect("empty store must advance");
                run_async(objects.set_retention(&parent_id, RetentionClass::Pinned)).unwrap();
                run_async(objects.set_retention(&leaf.object_id, long)).unwrap();
                let replica = replica.with_retention(short);
                let retained =
                    run_async(replica.retain_replica_checked(bundle.clone(), replica_limits(), || {
                        Ok(())
                    }))
                    .unwrap();
                assert!(retained.is_none());
            }
            let objects = DurableObjectStore::open(config).unwrap();
            for object in &bundle.objects {
                let expected = if object.object_id == parent_id {
                    RetentionClass::Pinned
                } else if object.object_id == leaf.object_id {
                    long
                } else {
                    short
                };
                assert_eq!(
                    run_async(objects.get_storage_meta(&object.object_id))
                        .unwrap()
                        .retention,
                    expected
                );
            }
        }
    }

    #[test]
    fn exact_replica_retention_restores_payload_closure_before_reporting_success() {
        let leaf = replica_payload(b"sealed-leaf", Vec::new());
        let parent = replica_payload(b"sealed-parent", vec![leaf.object_id]);
        let parent_id = parent.object_id;
        let bundle = replica_with_payloads(vec![leaf.clone(), parent], vec![parent_id]);
        // Seed a local canonical root whose payload was never retained by an
        // older importer; exact retention must repair the missing dependency.
        let mut incomplete = bundle.clone();
        incomplete
            .objects
            .retain(|object| object.object_id != leaf.object_id);
        let inner = store();
        for mut object in incomplete.objects.clone() {
            object.storage.retention = RetentionClass::Ephemeral;
            run_async(inner.put(object)).unwrap();
        }
        let objects = Arc::new(ReplicaReadProbe::new(inner));
        let target = test_store(objects.clone());
        assert_eq!(
            run_async(target.read_root()).unwrap().unwrap().0,
            bundle.root_object_id
        );
        let generation = target.change_bus.generation();
        assert!(
            run_async(target.retain_replica_checked(incomplete, replica_limits(), || Ok(())))
                .is_err()
        );
        assert_eq!(objects.mutations.load(Ordering::SeqCst), 0);
        assert_eq!(target.change_bus.generation(), generation);
        assert!(
            run_async(target.retain_replica_checked(bundle.clone(), replica_limits(), || Ok(())))
                .unwrap()
                .is_none()
        );
        let inspection = run_async(target.inspect_replica_checked(
            bundle.root_object_id,
            replica_limits(),
            || Ok(()),
        ))
        .unwrap();
        assert_eq!(inspection.object_count, bundle.objects.len());
        for object in &bundle.objects {
            let retained = run_async(objects.get(&object.object_id)).unwrap();
            assert_eq!(retained.header, object.header);
            assert_eq!(retained.body, object.body);
            assert_eq!(retained.storage.retention, RetentionClass::Pinned);
        }
        assert_eq!(
            run_async(target.read_root()).unwrap().unwrap().0,
            bundle.root_object_id
        );
    }

    fn require_test_transfer_authority(allowed: &std::sync::atomic::AtomicBool) -> Result<()> {
        if allowed.load(Ordering::SeqCst) {
            Ok(())
        } else {
            Err(ConnectorStateStoreError::InvalidReplica {
                reason: "transfer authorization expired".to_owned(),
            })
        }
    }

    #[test]
    fn replica_transfer_rechecks_authority_after_waiting_for_append_gate() {
        let source = test_store(store());
        append_ok(&source, state(0, None, lease_id(1)));
        let bundle = export_test_replica(&source);
        run_async(async {
            let objects = Arc::new(FailNthPutObjectStore::new(store(), usize::MAX));
            let target = test_store(objects.clone());
            let allowed = std::sync::atomic::AtomicBool::new(true);
            let held = target.change_bus.append_guard.lock().await;
            let generation = target.change_bus.generation();
            let mut transfer =
                Box::pin(target.import_replica_checked(bundle, replica_limits(), || {
                    require_test_transfer_authority(&allowed)
                }));
            assert!(futures_util::poll!(transfer.as_mut()).is_pending());
            allowed.store(false, Ordering::SeqCst);
            drop(held);
            assert!(matches!(
                transfer.await,
                Err(ConnectorStateStoreError::InvalidReplica { reason })
                    if reason.contains("authorization expired")
            ));
            assert_eq!(objects.puts.load(Ordering::SeqCst), 0);
            assert_eq!(target.change_bus.generation(), generation);
            assert!(target.read_root().await.unwrap().is_none());
        });
    }

    #[test]
    fn replica_transfer_rechecks_authority_before_root_publication() {
        let source = test_store(store());
        let (head, _) = append_ok(&source, state(0, None, lease_id(1)));
        let bundle = export_test_replica(&source);
        run_async(async {
            let objects = Arc::new(PausedPutObjectStore::new(1, true));
            let target = test_store(objects.clone());
            let allowed = std::sync::atomic::AtomicBool::new(true);
            let generation = target.change_bus.generation();
            let mut transfer = Box::pin(target.import_replica_checked(
                bundle.clone(),
                replica_limits(),
                || require_test_transfer_authority(&allowed),
            ));
            assert!(futures_util::poll!(transfer.as_mut()).is_pending());
            assert!(
                objects.exists(&head).await,
                "verified dependency was persisted"
            );
            allowed.store(false, Ordering::SeqCst);
            objects.release();
            assert!(matches!(
                transfer.await,
                Err(ConnectorStateStoreError::InvalidReplica { reason })
                    if reason.contains("authorization expired")
            ));
            assert!(!objects.exists(&bundle.root_object_id).await);
            assert_eq!(target.change_bus.generation(), generation);
            assert!(target.read_root().await.unwrap().is_none());
            allowed.store(true, Ordering::SeqCst);
            target
                .import_replica_checked(bundle, replica_limits(), || {
                    require_test_transfer_authority(&allowed)
                })
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                target.read_root().await.unwrap().unwrap().1.head,
                Some(head)
            );
        });
    }

    #[test]
    fn replica_moves_complete_state_between_independent_stores() {
        let source = test_store(store());
        let (head0, _) = append_ok(&source, state(0, None, lease_id(1)));
        let (head1, _) = append_ok(&source, state(1, Some(head0), lease_id(2)));
        let mut bundle = export_test_replica(&source);
        assert_eq!(bundle.objects.len(), 3);
        assert_eq!(bundle.objects[0].object_id, head0);
        assert_eq!(bundle.objects[1].object_id, head1);
        assert_eq!(bundle.objects[2].object_id, bundle.root_object_id);
        assert_eq!(
            serde_json::from_str::<ConnectorStateReplicaBundle>(
                &serde_json::to_string(&bundle).unwrap()
            )
            .unwrap(),
            bundle
        );

        let target_objects = store();
        let target = test_store(target_objects.clone());
        bundle.objects.reverse();
        let change = run_async(target.import_replica(bundle.clone(), replica_limits()))
            .unwrap()
            .unwrap();
        assert_eq!(change.kind, ConnectorStateChangeKind::RootUpdated);
        assert_eq!(change.object_id, Some(bundle.root_object_id));
        assert_eq!(change.seq, Some(1));
        let target_chain = run_async(target.read_chain(None, 64)).unwrap();
        let source_chain = run_async(source.read_chain(None, 64)).unwrap();
        // ConnectorStateObject intentionally has no PartialEq: signature bytes
        // stay out of derived equality. The replica contract is still full
        // structural identity, including the signature.
        assert_eq!(
            target_chain
                .iter()
                .map(|(id, object)| (id, serde_json::to_value(object).unwrap()))
                .collect::<Vec<_>>(),
            source_chain
                .iter()
                .map(|(id, object)| (id, serde_json::to_value(object).unwrap()))
                .collect::<Vec<_>>()
        );
        assert_eq!(run_async(target_objects.list_zone(&zone_id())).len(), 3);
        assert_eq!(
            run_async(target.canonical_status(None))
                .unwrap()
                .mesh_replica_count,
            None
        );
    }

    #[test]
    fn replica_extension_duplicate_and_older_prefix_preserve_one_history() {
        let source = test_store(store());
        let (head0, _) = append_ok(&source, state(0, None, lease_id(1)));
        let initial = export_test_replica(&source);
        let target_objects = Arc::new(FailNthPutObjectStore::new(store(), usize::MAX));
        let target = test_store(target_objects.clone());
        run_async(target.import_replica(initial.clone(), replica_limits())).unwrap();
        let (head1, _) = append_ok(&source, state(1, Some(head0), lease_id(2)));
        let extension = export_test_replica(&source);
        run_async(target.import_replica(extension.clone(), replica_limits()))
            .unwrap()
            .unwrap();
        let puts = target_objects.puts.load(Ordering::SeqCst);
        let generation = target.change_bus.generation();
        assert!(
            run_async(target.import_replica(extension, replica_limits()))
                .unwrap()
                .is_none()
        );
        assert!(
            run_async(target.import_replica(initial, replica_limits()))
                .unwrap()
                .is_none()
        );
        assert_eq!(target_objects.puts.load(Ordering::SeqCst), puts);
        assert!(target.change_bus.generation() > generation);
        assert_eq!(
            run_async(target.read_root()).unwrap().unwrap().1.head,
            Some(head1)
        );

        // The receiver remains a normal fenced state store after catch-up.
        let (head2, _) = append_ok(&target, state(2, Some(head1), lease_id(3)));
        assert_eq!(
            run_async(target.read_root()).unwrap().unwrap().1.head,
            Some(head2)
        );
    }

    #[test]
    fn replica_rejects_content_signature_identity_and_writer_pin_before_puts() {
        let valid_state = state(0, None, lease_id(1));
        let valid = replica_with_states(std::slice::from_ref(&valid_state));
        let mut bad_content = valid.clone();
        bad_content.objects[0].body.push(0);
        let mut bad_signature = valid_state.clone();
        bad_signature.signature = Signature::zero();
        let mut wrong_connector = valid_state.clone();
        wrong_connector.connector_id = other_connector_id();
        wrong_connector
            .sign_with(&test_state_signing_key())
            .unwrap();
        let mut wrong_zone = valid_state;
        wrong_zone.zone_id = other_zone_id();
        wrong_zone.header.zone_id = other_zone_id();
        wrong_zone.sign_with(&test_state_signing_key()).unwrap();

        for bundle in [
            bad_content,
            replica_with_states(&[bad_signature]),
            replica_with_states(&[wrong_connector]),
            replica_with_states(&[wrong_zone]),
        ] {
            let objects = Arc::new(FailNthPutObjectStore::new(store(), usize::MAX));
            let target = test_store(objects.clone());
            let generation = target.change_bus.generation();
            assert!(run_async(target.import_replica(bundle, replica_limits())).is_err());
            assert_eq!(objects.puts.load(Ordering::SeqCst), 0);
            assert_eq!(target.change_bus.generation(), generation);
            assert!(run_async(objects.list_zone(&zone_id())).is_empty());
        }

        let objects = Arc::new(FailNthPutObjectStore::new(store(), usize::MAX));
        let target = test_store(objects.clone()).with_trusted_writer_keys([[0x91; 32]]);
        assert!(matches!(
            run_async(target.import_replica(valid, replica_limits())),
            Err(ConnectorStateStoreError::UntrustedWriterKey { .. })
        ));
        assert_eq!(objects.puts.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn replica_rejects_missing_duplicate_and_unrelated_objects_before_puts() {
        let source = test_store(store());
        let (head0, _) = append_ok(&source, state(0, None, lease_id(1)));
        append_ok(&source, state(1, Some(head0), lease_id(2)));
        let valid = export_test_replica(&source);
        let mut missing = valid.clone();
        missing.objects.remove(0);
        let mut duplicate = valid.clone();
        duplicate.objects.push(duplicate.objects[0].clone());
        let mut extra = valid.clone();
        let extra_state = state(0, None, lease_id(99));
        extra.objects.push(
            source
                .stored_object(&extra_state.header, &extra_state, RetentionClass::Pinned)
                .unwrap(),
        );
        let mut missing_root = valid;
        missing_root.root_object_id = lease_id(88);
        for bundle in [missing, duplicate, extra, missing_root] {
            let objects = Arc::new(FailNthPutObjectStore::new(store(), usize::MAX));
            let target = test_store(objects.clone());
            let generation = target.change_bus.generation();
            assert!(run_async(target.import_replica(bundle, replica_limits())).is_err());
            assert_eq!(objects.puts.load(Ordering::SeqCst), 0);
            assert_eq!(target.change_bus.generation(), generation);
        }
    }

    #[test]
    fn replica_requires_genesis_continuity_and_monotonic_fencing() {
        let genesis = state(0, None, lease_id(1));
        let genesis_id = replica_with_states(std::slice::from_ref(&genesis)).objects[0].object_id;
        let skipped = state(2, Some(genesis_id), lease_id(2));
        let mut stale = state(1, Some(genesis_id), lease_id(2));
        stale.lease_seq = 9;
        stale.sign_with(&test_state_signing_key()).unwrap();
        for states in [
            vec![state(3, None, lease_id(1))],
            vec![genesis.clone(), skipped],
            vec![genesis, stale],
        ] {
            let objects = Arc::new(FailNthPutObjectStore::new(store(), usize::MAX));
            let target = test_store(objects.clone());
            let error =
                run_async(target.import_replica(replica_with_states(&states), replica_limits()))
                    .unwrap_err();
            assert!(matches!(
                error,
                ConnectorStateStoreError::SequenceMismatch { .. }
                    | ConnectorStateStoreError::StaleLease { .. }
            ));
            assert_eq!(objects.puts.load(Ordering::SeqCst), 0);
        }
    }

    #[test]
    fn replica_writer_handoff_cannot_reuse_a_trusted_predecessors_lease() {
        let old_key = test_state_signing_key();
        let new_key = Ed25519SigningKey::from_bytes(&[0x76; 32]).unwrap();
        let pins = [
            old_key.verifying_key().to_bytes(),
            new_key.verifying_key().to_bytes(),
        ];
        let genesis = state(0, None, lease_id(1));
        let genesis_id = replica_with_states(std::slice::from_ref(&genesis)).objects[0].object_id;
        let mut successor = signed_state(1, Some(genesis_id), lease_id(2), &new_key);
        successor.lease_seq = genesis.lease_seq;
        successor.sign_with(&new_key).unwrap();
        let bundle = replica_with_states(&[genesis, successor]);

        // Both APIs must reject before persisting even one dependency, despite
        // valid signatures and explicit read trust for both writers.
        for retain_exact in [false, true] {
            let objects = Arc::new(FailNthPutObjectStore::new(store(), usize::MAX));
            let target = test_store(objects.clone()).with_trusted_writer_keys(pins);
            let result = if retain_exact {
                run_async(target.retain_replica_checked(
                    bundle.clone(),
                    replica_limits(),
                    || Ok(()),
                ))
                .map(|_| ())
            } else {
                run_async(target.import_replica(bundle.clone(), replica_limits())).map(|_| ())
            };
            assert!(matches!(
                result,
                Err(ConnectorStateStoreError::WriterLeaseReuse { lease_seq: 10 })
            ));
            assert_eq!(objects.puts.load(Ordering::SeqCst), 0);
            assert!(run_async(objects.list_zone(&zone_id())).is_empty());
        }

        // A chain placed directly in backing storage must not bypass the same
        // rule through canonical recovery, inspection, or peer export.
        let objects = store();
        for object in bundle.objects.iter().cloned() {
            run_async(objects.put(object)).unwrap();
        }
        let reader = test_store(objects).with_trusted_writer_keys(pins);
        assert!(matches!(
            run_async(reader.read_root()),
            Err(ConnectorStateStoreError::WriterLeaseReuse { lease_seq: 10 })
        ));
        assert!(matches!(
            run_async(reader.read_chain(None, 10)),
            Err(ConnectorStateStoreError::WriterLeaseReuse { lease_seq: 10 })
        ));
        assert!(matches!(
            run_async(reader.export_replica(bundle.root_object_id, replica_limits())),
            Err(ConnectorStateStoreError::WriterLeaseReuse { lease_seq: 10 })
        ));
        assert!(matches!(
            run_async(reader.inspect_replica_checked(
                bundle.root_object_id,
                replica_limits(),
                || Ok(())
            )),
            Err(ConnectorStateStoreError::WriterLeaseReuse { lease_seq: 10 })
        ));
        assert!(reader.cached_root().is_none());
    }

    #[test]
    fn replica_rejects_competing_branch_without_poisoning_canonical_root() {
        let target_objects = Arc::new(FailNthPutObjectStore::new(store(), usize::MAX));
        let target = test_store(target_objects.clone());
        let (head, _) = append_ok(&target, state(0, None, lease_id(1)));
        let root = run_async(target.read_root()).unwrap().unwrap().0;
        let puts = target_objects.puts.load(Ordering::SeqCst);
        let generation = target.change_bus.generation();
        let competitor = replica_with_states(&[state(0, None, lease_id(2))]);
        assert!(matches!(
            run_async(target.import_replica(competitor, replica_limits())),
            Err(ConnectorStateStoreError::ForkDetected { .. })
        ));
        assert_eq!(target_objects.puts.load(Ordering::SeqCst), puts);
        assert_eq!(target.change_bus.generation(), generation);
        assert_eq!(run_async(target.read_root()).unwrap().unwrap().0, root);
        assert_eq!(run_async(target.read_chain(None, 10)).unwrap()[0].0, head);
    }

    #[test]
    fn replica_import_ignores_warmed_cache_and_detects_unannounced_fork() {
        let objects = Arc::new(FailNthPutObjectStore::new(store(), usize::MAX));
        let target = test_store(objects.clone());
        let (head0, _) = append_ok(&target, state(0, None, lease_id(1)));
        let initial = export_test_replica(&target);
        assert_eq!(
            run_async(target.read_root()).unwrap().unwrap().1.head,
            Some(head0)
        );
        store_replicated_state_and_root(&target, state(0, None, lease_id(2)));
        let puts = objects.puts.load(Ordering::SeqCst);
        let generation = target.change_bus.generation();
        assert!(matches!(
            run_async(target.import_replica(initial, replica_limits())),
            Err(ConnectorStateStoreError::ForkDetected { .. })
        ));
        assert_eq!(objects.puts.load(Ordering::SeqCst), puts);
        assert_eq!(target.change_bus.generation(), generation);
    }

    #[test]
    fn replica_noop_refreshes_readers_after_a_missed_valid_root_announcement() {
        for import_latest in [false, true] {
            let objects = Arc::new(FailNthPutObjectStore::new(store(), usize::MAX));
            let writer = test_store(objects.clone());
            let reader = test_store(objects.clone());
            let importer = test_store(objects.clone());
            let (head0, _) = append_ok(&writer, state(0, None, lease_id(1)));
            let initial = export_test_replica(&writer);
            assert_eq!(
                run_async(reader.read_root()).unwrap().unwrap().1.head,
                Some(head0)
            );
            let (head1, root1) =
                store_replicated_state_and_root(&writer, state(1, Some(head0), lease_id(2)));
            let bundle = if import_latest {
                run_async(writer.export_replica(root1, replica_limits())).unwrap()
            } else {
                initial
            };
            let puts = objects.puts.load(Ordering::SeqCst);
            assert!(
                run_async(importer.import_replica(bundle, replica_limits()))
                    .unwrap()
                    .is_none()
            );
            assert_eq!(objects.puts.load(Ordering::SeqCst), puts);
            assert_eq!(
                run_async(reader.read_root()).unwrap().unwrap().1.head,
                Some(head1)
            );
        }
    }

    #[test]
    fn replica_bounds_include_root_and_exact_canonical_header_bytes() {
        let source = test_store(store());
        append_ok(&source, state(0, None, lease_id(1)));
        let bundle = export_test_replica(&source);
        let exact = ConnectorStateReplicaLimits {
            max_objects: bundle.objects.len(),
            max_bytes: replica_bytes(&bundle),
        };
        assert_eq!(
            run_async(source.export_replica(bundle.root_object_id, exact)).unwrap(),
            bundle
        );
        let target = test_store(store());
        run_async(target.import_replica(bundle.clone(), exact))
            .unwrap()
            .unwrap();

        for limits in [
            ConnectorStateReplicaLimits {
                max_objects: exact.max_objects - 1,
                ..exact
            },
            ConnectorStateReplicaLimits {
                max_bytes: exact.max_bytes - 1,
                ..exact
            },
            ConnectorStateReplicaLimits {
                max_objects: 0,
                ..exact
            },
            ConnectorStateReplicaLimits {
                max_bytes: 0,
                ..exact
            },
        ] {
            assert!(run_async(source.export_replica(bundle.root_object_id, limits)).is_err());
            let objects = Arc::new(FailNthPutObjectStore::new(store(), usize::MAX));
            let target = test_store(objects.clone());
            assert!(run_async(target.import_replica(bundle.clone(), limits)).is_err());
            assert_eq!(objects.puts.load(Ordering::SeqCst), 0);
        }
    }

    #[test]
    fn replica_normalizes_retention_and_rejects_existing_corrupt_dependencies() {
        let source = test_store(store());
        append_ok(&source, state(0, None, lease_id(1)));
        let bundle = export_test_replica(&source);
        let mut ephemeral = bundle.clone();
        for object in &mut ephemeral.objects {
            object.storage.retention = RetentionClass::Ephemeral;
        }
        let target_objects = store();
        let target = test_store(target_objects.clone());
        run_async(target.import_replica(ephemeral, replica_limits())).unwrap();
        for object in &bundle.objects {
            assert_eq!(
                run_async(target_objects.get_storage_meta(&object.object_id))
                    .unwrap()
                    .retention,
                RetentionClass::Pinned
            );
        }

        let poisoned = Arc::new(FailNthPutObjectStore::new(store(), usize::MAX));
        let target = test_store(poisoned.clone());
        let mut forged = bundle.objects[0].clone();
        forged.body.push(0);
        run_async(poisoned.put(forged)).unwrap();
        let puts = poisoned.puts.load(Ordering::SeqCst);
        assert!(matches!(
            run_async(target.import_replica(bundle.clone(), replica_limits())),
            Err(ConnectorStateStoreError::ReplicaObjectConflict { .. })
        ));
        assert_eq!(poisoned.puts.load(Ordering::SeqCst), puts);
        assert!(!run_async(poisoned.exists(&bundle.root_object_id)));
        assert!(run_async(target.read_root()).unwrap().is_none());
    }

    /// Observe read admission and cancellation without changing source objects.
    struct ReplicaReadProbe {
        inner: Arc<dyn ObjectStore>,
        deny_body: Option<ObjectId>,
        gets: AtomicUsize,
        mutations: AtomicUsize,
        fail_on_get: AtomicUsize,
        pause_on_get: AtomicUsize,
        active_gets: AtomicUsize,
    }

    impl ReplicaReadProbe {
        fn new(inner: Arc<dyn ObjectStore>) -> Self {
            Self {
                inner,
                gets: AtomicUsize::new(0),
                mutations: AtomicUsize::new(0),
                deny_body: None,
                fail_on_get: AtomicUsize::new(0),
                pause_on_get: AtomicUsize::new(0),
                active_gets: AtomicUsize::new(0),
            }
        }
    }

    struct ActiveReplicaGet<'a>(&'a AtomicUsize);

    impl Drop for ActiveReplicaGet<'_> {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }

    #[async_trait::async_trait]
    impl ObjectStore for ReplicaReadProbe {
        async fn put(&self, object: StoredObject) -> std::result::Result<(), ObjectStoreError> {
            self.mutations.fetch_add(1, Ordering::SeqCst);
            self.inner.put(object).await
        }

        async fn get(&self, id: &ObjectId) -> std::result::Result<StoredObject, ObjectStoreError> {
            if self.deny_body == Some(*id) {
                return Err(ObjectStoreError::Io("unexpected payload read".to_owned()));
            }
            let number = self.gets.fetch_add(1, Ordering::SeqCst) + 1;
            self.active_gets.fetch_add(1, Ordering::SeqCst);
            let _active = ActiveReplicaGet(&self.active_gets);
            if number == self.pause_on_get.load(Ordering::SeqCst) {
                std::future::pending::<()>().await;
            }
            if number == self.fail_on_get.load(Ordering::SeqCst) {
                return Err(ObjectStoreError::Io("private-source-path".to_owned()));
            }
            self.inner.get(id).await
        }

        async fn exists(&self, id: &ObjectId) -> bool {
            self.inner.exists(id).await
        }

        async fn delete(&self, id: &ObjectId) -> std::result::Result<(), ObjectStoreError> {
            self.mutations.fetch_add(1, Ordering::SeqCst);
            self.inner.delete(id).await
        }

        async fn get_header(
            &self,
            id: &ObjectId,
        ) -> std::result::Result<ObjectHeader, ObjectStoreError> {
            self.inner.get_header(id).await
        }

        async fn get_storage_meta(
            &self,
            id: &ObjectId,
        ) -> std::result::Result<StorageMeta, ObjectStoreError> {
            self.inner.get_storage_meta(id).await
        }

        async fn set_retention(
            &self,
            id: &ObjectId,
            retention: RetentionClass,
        ) -> std::result::Result<(), ObjectStoreError> {
            self.mutations.fetch_add(1, Ordering::SeqCst);
            self.inner.set_retention(id, retention).await
        }

        async fn list_zone(&self, zone_id: &ZoneId) -> Vec<ObjectId> {
            self.inner.list_zone(zone_id).await
        }

        async fn list_zone_bounded(
            &self,
            zone_id: &ZoneId,
            max_objects: usize,
        ) -> std::result::Result<Vec<ObjectId>, ObjectStoreError> {
            self.inner.list_zone_bounded(zone_id, max_objects).await
        }

        async fn storage_used(&self) -> u64 {
            self.inner.storage_used().await
        }

        async fn storage_quota(&self) -> u64 {
            self.inner.storage_quota().await
        }

        fn has_object_id_verifier(&self) -> bool {
            self.inner.has_object_id_verifier()
        }
    }

    fn denied_replica_read() -> Result<()> {
        Err(ConnectorStateStoreError::InvalidReplica {
            reason: "fixture read authority revoked".to_owned(),
        })
    }

    #[test]
    fn checked_replica_denial_precedes_every_store_read() {
        let objects = Arc::new(ReplicaReadProbe::new(store()));
        let source = test_store(objects.clone());
        let generation = source.change_bus.generation();
        let missing = ObjectId::from_bytes([99; 32]);
        for error in [
            run_async(source.export_replica_checked(
                missing,
                replica_limits(),
                denied_replica_read,
            ))
            .unwrap_err(),
            run_async(source.inspect_replica_checked(
                missing,
                replica_limits(),
                denied_replica_read,
            ))
            .unwrap_err(),
        ] {
            assert!(matches!(
                error,
                ConnectorStateStoreError::InvalidReplica { .. }
            ));
        }
        assert_eq!(objects.gets.load(Ordering::SeqCst), 0);
        assert_eq!(objects.mutations.load(Ordering::SeqCst), 0);
        assert_eq!(source.change_bus.generation(), generation);
    }

    #[test]
    fn replica_inspection_matches_export_counts_without_mutating_or_scanning() {
        let objects = Arc::new(ReplicaReadProbe::new(store()));
        let source = test_store(objects.clone());
        let (head0, _) = append_ok(&source, state(0, None, lease_id(1)));
        let (head1, _) = append_ok(&source, state(1, Some(head0), lease_id(2)));
        let bundle = export_test_replica(&source);
        let mutations = objects.mutations.load(Ordering::SeqCst);
        let generation = source.change_bus.generation();
        objects.gets.store(0, Ordering::SeqCst);
        let inspection = run_async(source.inspect_replica_checked(
            bundle.root_object_id,
            replica_limits(),
            || Ok(()),
        ))
        .unwrap();
        assert_eq!(inspection.root_object_id, bundle.root_object_id);
        assert_eq!(inspection.object_count, bundle.objects.len());
        assert_eq!(inspection.canonical_bytes, replica_bytes(&bundle));
        assert_eq!(objects.gets.load(Ordering::SeqCst), bundle.objects.len());
        assert_eq!(objects.mutations.load(Ordering::SeqCst), mutations);
        assert_eq!(source.change_bus.generation(), generation);
        let exported = run_async(source.export_replica_checked(
            bundle.root_object_id,
            replica_limits(),
            || Ok(()),
        ))
        .unwrap();
        assert_eq!(exported, bundle);
        assert_eq!(exported.objects[0].object_id, head0);
        assert_eq!(exported.objects[1].object_id, head1);
        assert_eq!(exported.objects[2].object_id, bundle.root_object_id);
    }

    #[test]
    fn replica_inspection_enforces_exact_count_and_canonical_byte_limits() {
        let source = test_store(store());
        append_ok(&source, state(0, None, lease_id(1)));
        let bundle = export_test_replica(&source);
        let exact = ConnectorStateReplicaLimits {
            max_objects: bundle.objects.len(),
            max_bytes: replica_bytes(&bundle),
        };
        let inspection =
            run_async(source.inspect_replica_checked(bundle.root_object_id, exact, || Ok(())))
                .unwrap();
        assert_eq!(inspection.canonical_bytes, exact.max_bytes);
        assert_eq!(inspection.object_count, exact.max_objects);
        for limits in [
            ConnectorStateReplicaLimits {
                max_objects: exact.max_objects - 1,
                ..exact
            },
            ConnectorStateReplicaLimits {
                max_bytes: exact.max_bytes - 1,
                ..exact
            },
            ConnectorStateReplicaLimits {
                max_objects: 0,
                ..exact
            },
            ConnectorStateReplicaLimits {
                max_bytes: 0,
                ..exact
            },
        ] {
            let inspected =
                run_async(source.inspect_replica_checked(bundle.root_object_id, limits, || Ok(())))
                    .unwrap_err();
            let exported =
                run_async(source.export_replica_checked(bundle.root_object_id, limits, || Ok(())))
                    .unwrap_err();
            assert!(matches!(
                inspected,
                ConnectorStateStoreError::ReplicaObjectLimitExceeded { .. }
                    | ConnectorStateStoreError::ReplicaByteLimitExceeded { .. }
            ));
            assert_eq!(
                std::mem::discriminant(&inspected),
                std::mem::discriminant(&exported)
            );
        }
    }

    #[test]
    fn checked_replica_reads_stop_at_each_revoked_object_boundary() {
        let objects = Arc::new(ReplicaReadProbe::new(store()));
        let source = test_store(objects.clone());
        let (head0, _) = append_ok(&source, state(0, None, lease_id(1)));
        let (head1, _) = append_ok(&source, state(1, Some(head0), lease_id(2)));
        append_ok(&source, state(2, Some(head1), lease_id(3)));
        let bundle = export_test_replica(&source);
        let mutations = objects.mutations.load(Ordering::SeqCst);
        let generation = source.change_bus.generation();
        for inspect in [false, true] {
            for allowed_reads in 0..=bundle.objects.len() {
                objects.gets.store(0, Ordering::SeqCst);
                let authorize = || {
                    if objects.gets.load(Ordering::SeqCst) >= allowed_reads {
                        denied_replica_read()
                    } else {
                        Ok(())
                    }
                };
                let result = if inspect {
                    run_async(source.inspect_replica_checked(
                        bundle.root_object_id,
                        replica_limits(),
                        authorize,
                    ))
                    .map(|_| ())
                } else {
                    run_async(source.export_replica_checked(
                        bundle.root_object_id,
                        replica_limits(),
                        authorize,
                    ))
                    .map(|_| ())
                };
                assert!(matches!(
                    result,
                    Err(ConnectorStateStoreError::InvalidReplica { .. })
                ));
                assert_eq!(objects.gets.load(Ordering::SeqCst), allowed_reads);
                assert_eq!(objects.mutations.load(Ordering::SeqCst), mutations);
                assert_eq!(source.change_bus.generation(), generation);
            }
        }
    }

    #[test]
    fn revoked_replica_reads_withhold_errors_from_the_same_store_read() {
        let objects = Arc::new(ReplicaReadProbe::new(store()));
        let source = test_store(objects.clone());
        append_ok(&source, state(0, None, lease_id(1)));
        let bundle = export_test_replica(&source);
        for inspect in [false, true] {
            for failed_read in 1..=bundle.objects.len() {
                objects.gets.store(0, Ordering::SeqCst);
                objects.fail_on_get.store(failed_read, Ordering::SeqCst);
                let authorize = || {
                    if objects.gets.load(Ordering::SeqCst) >= failed_read {
                        denied_replica_read()
                    } else {
                        Ok(())
                    }
                };
                let result = if inspect {
                    run_async(source.inspect_replica_checked(
                        bundle.root_object_id,
                        replica_limits(),
                        authorize,
                    ))
                    .map(|_| ())
                } else {
                    run_async(source.export_replica_checked(
                        bundle.root_object_id,
                        replica_limits(),
                        authorize,
                    ))
                    .map(|_| ())
                };
                let error = result.unwrap_err();
                assert!(matches!(
                    error,
                    ConnectorStateStoreError::InvalidReplica { .. }
                ));
                assert!(!error.to_string().contains("private-source-path"));
                assert_eq!(objects.gets.load(Ordering::SeqCst), failed_read);
            }
        }
    }

    #[test]
    fn checked_replica_reads_recheck_before_returning_final_results() {
        let source = test_store(store());
        append_ok(&source, state(0, None, lease_id(1)));
        let bundle = export_test_replica(&source);
        for inspect in [false, true] {
            let calls = AtomicUsize::new(0);
            let count = || {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            };
            if inspect {
                run_async(source.inspect_replica_checked(
                    bundle.root_object_id,
                    replica_limits(),
                    count,
                ))
                .unwrap();
            } else {
                run_async(source.export_replica_checked(
                    bundle.root_object_id,
                    replica_limits(),
                    count,
                ))
                .unwrap();
            }
            let final_call = calls.swap(0, Ordering::SeqCst);
            assert!(final_call > bundle.objects.len());
            let authorize = || {
                if calls.fetch_add(1, Ordering::SeqCst) + 1 == final_call {
                    denied_replica_read()
                } else {
                    Ok(())
                }
            };
            let result = if inspect {
                run_async(source.inspect_replica_checked(
                    bundle.root_object_id,
                    replica_limits(),
                    authorize,
                ))
                .map(|_| ())
            } else {
                run_async(source.export_replica_checked(
                    bundle.root_object_id,
                    replica_limits(),
                    authorize,
                ))
                .map(|_| ())
            };
            assert!(matches!(
                result,
                Err(ConnectorStateStoreError::InvalidReplica { .. })
            ));
            assert_eq!(calls.load(Ordering::SeqCst), final_call);
        }
    }

    #[test]
    fn cancelling_replica_reads_drops_pending_io_without_source_mutation() {
        let objects = Arc::new(ReplicaReadProbe::new(store()));
        let source = test_store(objects.clone());
        append_ok(&source, state(0, None, lease_id(1)));
        let bundle = export_test_replica(&source);
        let mutations = objects.mutations.load(Ordering::SeqCst);
        let generation = source.change_bus.generation();
        for inspect in [false, true] {
            objects.gets.store(0, Ordering::SeqCst);
            objects.pause_on_get.store(2, Ordering::SeqCst);
            run_async(async {
                let mut operation = Box::pin(async {
                    if inspect {
                        source
                            .inspect_replica_checked(
                                bundle.root_object_id,
                                replica_limits(),
                                || Ok(()),
                            )
                            .await
                            .map(|_| ())
                    } else {
                        source
                            .export_replica_checked(bundle.root_object_id, replica_limits(), || {
                                Ok(())
                            })
                            .await
                            .map(|_| ())
                    }
                });
                assert!(futures_util::poll!(operation.as_mut()).is_pending());
                assert_eq!(objects.gets.load(Ordering::SeqCst), 2);
                assert_eq!(objects.active_gets.load(Ordering::SeqCst), 1);
                drop(operation);
                assert_eq!(objects.active_gets.load(Ordering::SeqCst), 0);
            });
            assert_eq!(objects.mutations.load(Ordering::SeqCst), mutations);
            assert_eq!(source.change_bus.generation(), generation);
        }
        objects.pause_on_get.store(0, Ordering::SeqCst);
        assert_eq!(
            run_async(source.inspect_replica_checked(
                bundle.root_object_id,
                replica_limits(),
                || Ok(()),
            ))
            .unwrap()
            .object_count,
            bundle.objects.len()
        );
    }

    #[test]
    fn replica_inspection_distinguishes_missing_root_from_missing_ancestry() {
        let source = test_store(store());
        let missing = ObjectId::from_bytes([99; 32]);
        assert!(matches!(run_async(source.inspect_replica_checked(
            missing, replica_limits(), || Ok(()),
        )), Err(ConnectorStateStoreError::ObjectStore(ObjectStoreError::NotFound(id)))
            if id == missing));
        let (head0, _) = append_ok(&source, state(0, None, lease_id(1)));
        append_ok(&source, state(1, Some(head0), lease_id(2)));
        let bundle = export_test_replica(&source);
        let objects = store();
        for object in bundle.objects.iter().skip(1) {
            run_async(objects.put(object.clone())).unwrap();
        }
        let incomplete = test_store(objects);
        assert!(matches!(run_async(incomplete.inspect_replica_checked(
            bundle.root_object_id, replica_limits(), || Ok(()),
        )), Err(ConnectorStateStoreError::ObjectStore(ObjectStoreError::NotFound(id)))
            if id == head0));
    }

    #[test]
    fn replica_inspection_remains_pinned_to_empty_and_historical_roots() {
        let source = test_store(store());
        let empty = run_async(source.store_root(root_with_head(None, 12))).unwrap();
        let empty_report =
            run_async(source.inspect_replica_checked(empty, replica_limits(), || Ok(()))).unwrap();
        assert_eq!(empty_report.object_count, 1);
        let (head0, _) = append_ok(&source, state(0, None, lease_id(1)));
        let initial = export_test_replica(&source);
        append_ok(&source, state(1, Some(head0), lease_id(2)));
        let historical = run_async(source.inspect_replica_checked(
            initial.root_object_id,
            replica_limits(),
            || Ok(()),
        ))
        .unwrap();
        assert_eq!(historical.object_count, 2);
        assert_eq!(historical.canonical_bytes, replica_bytes(&initial));
        assert_eq!(
            run_async(source.inspect_replica_checked(empty, replica_limits(), || Ok(()),)).unwrap(),
            empty_report
        );
    }

    #[test]
    fn replica_inspection_preserves_signature_lineage_fencing_and_writer_checks() {
        let genesis = state(0, None, lease_id(1));
        let genesis_id = replica_with_states(std::slice::from_ref(&genesis)).objects[0].object_id;
        let mut unsigned = genesis.clone();
        unsigned.signature = Signature::zero();
        let mut stale = state(1, Some(genesis_id), lease_id(2));
        stale.lease_seq = 9;
        stale.sign_with(&test_state_signing_key()).unwrap();
        for states in [
            vec![unsigned],
            vec![state(3, None, lease_id(1))],
            vec![genesis.clone(), state(2, Some(genesis_id), lease_id(2))],
            vec![genesis.clone(), stale],
        ] {
            let bundle = replica_with_states(&states);
            let objects = store();
            for object in &bundle.objects {
                run_async(objects.put(object.clone())).unwrap();
            }
            let source = test_store(objects);
            let inspected = run_async(source.inspect_replica_checked(
                bundle.root_object_id,
                replica_limits(),
                || Ok(()),
            ))
            .unwrap_err();
            let exported = run_async(source.export_replica_checked(
                bundle.root_object_id,
                replica_limits(),
                || Ok(()),
            ))
            .unwrap_err();
            assert!(matches!(
                inspected,
                ConnectorStateStoreError::InvalidStateSignature(_)
                    | ConnectorStateStoreError::SequenceMismatch { .. }
                    | ConnectorStateStoreError::StaleLease { .. }
            ));
            assert_eq!(
                std::mem::discriminant(&inspected),
                std::mem::discriminant(&exported)
            );
        }
        let source = test_store(store());
        append_ok(&source, genesis);
        let bundle = export_test_replica(&source);
        let untrusted = source.with_trusted_writer_keys([[0xee; 32]]);
        assert!(matches!(
            run_async(untrusted.inspect_replica_checked(
                bundle.root_object_id,
                replica_limits(),
                || Ok(()),
            )),
            Err(ConnectorStateStoreError::UntrustedWriterKey { .. })
        ));
    }

    #[test]
    fn replica_inspection_returns_fixed_size_metadata_for_payload_heavy_history() {
        let source = test_store(store())
            .with_snapshot_every_entries(0)
            .with_snapshot_every_secs(0);
        let mut previous = None;
        for seq in 0u64..16 {
            let mut next = state(seq, previous, lease_id(u8::try_from(seq + 1).unwrap()));
            next.state_cbor = fcp_cbor::to_canonical_cbor(&vec![7u64; 4096]).unwrap();
            next.sign_with(&test_state_signing_key()).unwrap();
            previous = Some(append_ok(&source, next).0);
        }
        let bundle = export_test_replica(&source);
        let inspection = run_async(source.inspect_replica_checked(
            bundle.root_object_id,
            replica_limits(),
            || Ok(()),
        ))
        .unwrap();
        assert_eq!(inspection.object_count, 17);
        assert_eq!(inspection.canonical_bytes, replica_bytes(&bundle));
        assert!(inspection.canonical_bytes > 64 * 1024);
        // This bounds the result's shape, not the backing store or allocator.
        assert!(std::mem::size_of_val(&inspection) <= 64);
    }

    #[test]
    fn checked_replica_read_futures_are_send() {
        fn assert_send<T: Send>(_: &T) {}
        let source = test_store(store());
        let root = ObjectId::from_bytes([99; 32]);
        assert_send(&source.export_replica_checked(root, replica_limits(), || Ok(())));
        assert_send(&source.inspect_replica_checked(root, replica_limits(), || Ok(())));
    }

    fn retention_history_pair() -> (ConnectorStateReplicaBundle, ConnectorStateReplicaBundle) {
        let source = test_store(store());
        let (head0, _) = append_ok(&source, state(0, None, lease_id(1)));
        let older = export_test_replica(&source);
        append_ok(&source, state(1, Some(head0), lease_id(2)));
        (older, export_test_replica(&source))
    }

    #[test]
    fn exact_retention_materializes_an_old_root_without_rolling_back_canonical_state() {
        let (older, newer) = retention_history_pair();
        let objects = store();
        let target = test_store(objects.clone());
        run_async(target.import_replica(newer.clone(), replica_limits()))
            .unwrap()
            .unwrap();
        assert!(!run_async(objects.exists(&older.root_object_id)));
        // Advance-only import deliberately remains a mutation-free no-op.
        assert!(
            run_async(target.import_replica(older.clone(), replica_limits()))
                .unwrap()
                .is_none()
        );
        assert!(!run_async(objects.exists(&older.root_object_id)));

        let change =
            run_async(target.retain_replica_checked(older.clone(), replica_limits(), || Ok(())))
                .unwrap();
        assert!(change.is_none());
        assert!(run_async(objects.exists(&older.root_object_id)));
        assert_eq!(
            run_async(target.read_root()).unwrap().unwrap().0,
            newer.root_object_id
        );
        assert_eq!(
            run_async(target.export_replica(older.root_object_id, replica_limits())).unwrap(),
            older,
        );
        let inspected = run_async(target.inspect_replica_checked(
            older.root_object_id,
            replica_limits(),
            || Ok(()),
        ))
        .unwrap();
        assert_eq!(inspected.object_count, older.objects.len());
        assert_eq!(inspected.canonical_bytes, replica_bytes(&older));
    }

    #[test]
    fn exact_retention_advances_an_empty_store_and_repeated_retention_does_not_advance() {
        let (_, newer) = retention_history_pair();
        let target = test_store(store());
        let change =
            run_async(target.retain_replica_checked(newer.clone(), replica_limits(), || Ok(())))
                .unwrap()
                .unwrap();
        assert_eq!(change.seq, Some(1));
        let repeated =
            run_async(target.retain_replica_checked(newer.clone(), replica_limits(), || Ok(())))
                .unwrap();
        assert!(repeated.is_none());
        assert_eq!(
            run_async(target.read_root()).unwrap().unwrap().0,
            newer.root_object_id
        );
        assert_eq!(
            run_async(target.export_replica(newer.root_object_id, replica_limits())).unwrap(),
            newer,
        );
    }

    #[test]
    fn exact_retention_repairs_missing_head_and_prefix_without_a_head_transition() {
        let (_, bundle) = retention_history_pair();
        let states: Vec<_> = bundle
            .objects
            .iter()
            .filter(|object| {
                object.header.schema == FcpStoreConnectorStateStore::state_object_schema_id()
            })
            .collect();
        assert_eq!(states.len(), 2);
        for missing in states {
            let backing = store();
            for object in &bundle.objects {
                if object.object_id != missing.object_id {
                    run_async(backing.put(object.clone())).unwrap();
                }
            }
            let objects = Arc::new(FailNthPutObjectStore::new(backing, usize::MAX));
            let target = test_store(objects.clone());
            assert!(matches!(
                run_async(target.read_root()),
                Err(ConnectorStateStoreError::MissingHead(id)) if id == missing.object_id
            ));
            // Ordinary import still refuses to adopt over incomplete local
            // history. Repair is an explicit exact-root retention operation.
            assert!(matches!(
                run_async(target.import_replica(bundle.clone(), replica_limits())),
                Err(ConnectorStateStoreError::MissingHead(id)) if id == missing.object_id
            ));
            assert_eq!(objects.puts.load(Ordering::SeqCst), 0);
            assert!(
                run_async(
                    target.retain_replica_checked(bundle.clone(), replica_limits(), || Ok(()),)
                )
                .unwrap()
                .is_none()
            );
            assert_eq!(
                run_async(target.read_root()).unwrap().unwrap().0,
                bundle.root_object_id
            );
            assert_eq!(
                run_async(target.export_replica(bundle.root_object_id, replica_limits())).unwrap(),
                bundle
            );
        }
    }

    #[test]
    fn historical_retention_repairs_a_newer_roots_missing_prefix_without_rollback() {
        let (older, newer) = retention_history_pair();
        let missing = older.objects[0].object_id;
        let objects = store();
        for object in &newer.objects {
            if object.object_id != missing {
                run_async(objects.put(object.clone())).unwrap();
            }
        }
        let target = test_store(objects);
        assert!(matches!(
            run_async(target.read_root()),
            Err(ConnectorStateStoreError::MissingHead(id)) if id == missing
        ));
        assert!(
            run_async(target.retain_replica_checked(older.clone(), replica_limits(), || Ok(())))
                .unwrap()
                .is_none()
        );
        assert_eq!(
            run_async(target.read_root()).unwrap().unwrap().0,
            newer.root_object_id
        );
        for bundle in [older, newer] {
            assert_eq!(
                run_async(target.export_replica(bundle.root_object_id, replica_limits())).unwrap(),
                bundle
            );
        }
    }

    #[test]
    fn exact_retention_repair_rejects_uncovered_gaps_and_forks_before_writes() {
        let (older, newer) = retention_history_pair();
        let root = newer
            .objects
            .iter()
            .find(|object| object.object_id == newer.root_object_id)
            .unwrap();
        let backing = store();
        run_async(backing.put(root.clone())).unwrap();
        let objects = Arc::new(FailNthPutObjectStore::new(backing, usize::MAX));
        let target = test_store(objects.clone());
        // The older bundle cannot supply the missing newer head. It must not
        // partially heal this prefix or select its own older root instead.
        assert!(matches!(
            run_async(target.retain_replica_checked(older.clone(), replica_limits(), || Ok(()))),
            Err(ConnectorStateStoreError::MissingHead(_))
        ));
        assert_eq!(objects.puts.load(Ordering::SeqCst), 0);
        assert!(target.cached_root().is_none());

        let fork = replica_with_states(&[state(0, None, lease_id(9))]);
        for object in fork.objects {
            run_async(objects.inner.put(object)).unwrap();
        }
        // A complete donor can now fill the missing lineage, but it cannot
        // erase the independently committed competing root from consideration.
        assert!(matches!(
            run_async(target.retain_replica_checked(newer, replica_limits(), || Ok(()))),
            Err(ConnectorStateStoreError::ForkDetected { .. })
        ));
        assert_eq!(objects.puts.load(Ordering::SeqCst), 0);
        assert!(!run_async(objects.exists(&older.objects[0].object_id)));
        assert!(target.cached_root().is_none());
    }

    #[test]
    fn exact_retention_repair_never_replaces_corrupt_existing_state() {
        let (_, bundle) = retention_history_pair();
        let backing = store();
        let corrupt_id = bundle.objects[0].object_id;
        for object in &bundle.objects {
            let mut stored = object.clone();
            if stored.object_id == corrupt_id {
                stored.body = Bytes::from_static(b"corrupt persisted state");
            }
            run_async(backing.put(stored)).unwrap();
        }
        let objects = Arc::new(FailNthPutObjectStore::new(backing, usize::MAX));
        let target = test_store(objects.clone());
        assert!(
            run_async(target.retain_replica_checked(bundle, replica_limits(), || Ok(()))).is_err()
        );
        assert_eq!(objects.puts.load(Ordering::SeqCst), 0);
        assert_eq!(
            run_async(objects.get(&corrupt_id)).unwrap().body,
            Bytes::from_static(b"corrupt persisted state")
        );
        assert!(target.cached_root().is_none());
    }

    #[test]
    fn failed_and_cancelled_repairs_never_cache_unpersisted_ancestry() {
        let (_, bundle) = retention_history_pair();
        let root = bundle
            .objects
            .iter()
            .find(|object| object.object_id == bundle.root_object_id)
            .unwrap();
        let backing = store();
        run_async(backing.put(root.clone())).unwrap();
        let objects = Arc::new(FailNthPutObjectStore::new(backing, 2));
        let target = test_store(objects.clone());
        assert!(matches!(
            run_async(target.retain_replica_checked(bundle.clone(), replica_limits(), || Ok(()))),
            Err(ConnectorStateStoreError::ObjectStore(ObjectStoreError::Io(
                _
            )))
        ));
        assert!(run_async(objects.exists(&bundle.objects[0].object_id)));
        assert!(target.cached_root().is_none());
        assert!(matches!(
            run_async(target.read_root()),
            Err(ConnectorStateStoreError::MissingHead(_))
        ));
        assert!(
            run_async(target.retain_replica_checked(bundle.clone(), replica_limits(), || Ok(())))
                .unwrap()
                .is_none()
        );

        run_async(async {
            let objects = Arc::new(PausedPutObjectStore::new(1, true));
            objects.inner.put(root.clone()).await.unwrap();
            let target = test_store(objects.clone());
            let mut repair = Box::pin(target.retain_replica_checked(
                bundle.clone(),
                replica_limits(),
                || Ok(()),
            ));
            assert!(futures_util::poll!(repair.as_mut()).is_pending());
            assert!(objects.exists(&bundle.objects[0].object_id).await);
            assert!(target.cached_root().is_none());
            drop(repair);
            assert!(matches!(
                target.read_root().await,
                Err(ConnectorStateStoreError::MissingHead(_))
            ));
            assert!(
                target
                    .retain_replica_checked(bundle.clone(), replica_limits(), || Ok(()))
                    .await
                    .unwrap()
                    .is_none()
            );
            assert_eq!(
                target
                    .export_replica(bundle.root_object_id, replica_limits())
                    .await
                    .unwrap(),
                bundle
            );
        });
    }

    #[test]
    fn exact_retention_keeps_empty_and_same_head_historical_roots() {
        let source = test_store(store());
        let (head, _) = append_ok(&source, state(0, None, lease_id(1)));
        let newer = export_test_replica(&source);
        for historical_head in [None, Some(head)] {
            let historical_id =
                run_async(source.store_root(root_with_head(historical_head, 1))).unwrap();
            let historical =
                run_async(source.export_replica(historical_id, replica_limits())).unwrap();
            let objects = store();
            let target = test_store(objects.clone());
            run_async(target.import_replica(newer.clone(), replica_limits()))
                .unwrap()
                .unwrap();
            assert!(!run_async(objects.exists(&historical_id)));
            assert!(
                run_async(target.retain_replica_checked(
                    historical.clone(),
                    replica_limits(),
                    || Ok(()),
                ))
                .unwrap()
                .is_none()
            );
            assert_eq!(
                run_async(target.read_root()).unwrap().unwrap().0,
                newer.root_object_id
            );
            assert_eq!(
                run_async(target.export_replica(historical_id, replica_limits())).unwrap(),
                historical,
            );
        }
    }

    #[test]
    fn exact_retention_rejects_an_older_signed_fork_before_any_write() {
        let (_, newer) = retention_history_pair();
        let fork = test_store(store());
        append_ok(&fork, state(0, None, lease_id(9)));
        let fork = export_test_replica(&fork);
        let objects = Arc::new(FailNthPutObjectStore::new(store(), usize::MAX));
        let target = test_store(objects.clone());
        run_async(target.import_replica(newer.clone(), replica_limits()))
            .unwrap()
            .unwrap();
        let writes = objects.puts.load(Ordering::SeqCst);
        let error =
            run_async(target.retain_replica_checked(fork.clone(), replica_limits(), || Ok(())))
                .unwrap_err();
        assert!(matches!(
            error,
            ConnectorStateStoreError::ForkDetected { .. }
        ));
        assert_eq!(objects.puts.load(Ordering::SeqCst), writes);
        assert!(!run_async(objects.exists(&fork.root_object_id)));
        assert_eq!(
            run_async(target.read_root()).unwrap().unwrap().0,
            newer.root_object_id
        );
    }

    #[test]
    fn historical_retention_denial_and_limits_do_not_publish_the_requested_root() {
        let (older, newer) = retention_history_pair();
        let objects = Arc::new(FailNthPutObjectStore::new(store(), usize::MAX));
        let target = test_store(objects.clone());
        run_async(target.import_replica(newer.clone(), replica_limits()))
            .unwrap()
            .unwrap();
        let writes = objects.puts.load(Ordering::SeqCst);
        assert!(
            run_async(target.retain_replica_checked(
                older.clone(),
                replica_limits(),
                denied_replica_read,
            ))
            .is_err()
        );
        for limits in [
            ConnectorStateReplicaLimits {
                max_objects: 1,
                ..replica_limits()
            },
            ConnectorStateReplicaLimits {
                max_bytes: 1,
                ..replica_limits()
            },
        ] {
            assert!(
                run_async(target.retain_replica_checked(older.clone(), limits, || Ok(()),))
                    .is_err()
            );
        }
        assert_eq!(objects.puts.load(Ordering::SeqCst), writes);
        assert!(!run_async(objects.exists(&older.root_object_id)));
        assert_eq!(
            run_async(target.read_root()).unwrap().unwrap().0,
            newer.root_object_id
        );
    }

    #[test]
    fn historical_retention_rechecks_authority_before_root_publication() {
        let (older, newer) = retention_history_pair();
        let objects = Arc::new(FailNthPutObjectStore::new(store(), usize::MAX));
        let target = test_store(objects.clone());
        run_async(target.import_replica(newer.clone(), replica_limits()))
            .unwrap()
            .unwrap();
        let writes = objects.puts.load(Ordering::SeqCst);
        let error =
            run_async(
                target.retain_replica_checked(older.clone(), replica_limits(), || {
                    if objects.puts.load(Ordering::SeqCst) > writes {
                        denied_replica_read()
                    } else {
                        Ok(())
                    }
                }),
            )
            .unwrap_err();
        assert!(matches!(
            error,
            ConnectorStateStoreError::InvalidReplica { .. }
        ));
        assert_eq!(objects.puts.load(Ordering::SeqCst), writes + 1);
        assert!(!run_async(objects.exists(&older.root_object_id)));
        assert_eq!(
            run_async(target.read_root()).unwrap().unwrap().0,
            newer.root_object_id
        );
    }

    #[test]
    fn failed_historical_root_write_does_not_return_a_retention_success() {
        let (older, newer) = retention_history_pair();
        // Newer replica: genesis, next state, root. Historical retention:
        // existing genesis, then the missing historical root (put number five).
        let objects = Arc::new(FailNthPutObjectStore::new(store(), 5));
        let target = test_store(objects.clone());
        run_async(target.import_replica(newer.clone(), replica_limits()))
            .unwrap()
            .unwrap();
        assert!(matches!(
            run_async(target.retain_replica_checked(older.clone(), replica_limits(), || Ok(()))),
            Err(ConnectorStateStoreError::ObjectStore(ObjectStoreError::Io(
                _
            ))),
        ));
        assert!(!run_async(objects.exists(&older.root_object_id)));
        assert_eq!(
            run_async(target.read_root()).unwrap().unwrap().0,
            newer.root_object_id
        );
    }

    #[test]
    fn cancelling_historical_root_write_preserves_newer_canonical_state() {
        let (older, newer) = retention_history_pair();
        run_async(async {
            let objects = Arc::new(PausedPutObjectStore::new(5, true));
            let target = test_store(objects.clone());
            let reader = test_store(objects.clone());
            target
                .import_replica(newer.clone(), replica_limits())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                reader.read_root().await.unwrap().unwrap().0,
                newer.root_object_id
            );
            let generation = reader.change_bus.generation();
            let mut retention =
                Box::pin(target.retain_replica_checked(older.clone(), replica_limits(), || Ok(())));
            assert!(futures_util::poll!(retention.as_mut()).is_pending());
            assert!(objects.exists(&older.root_object_id).await);
            drop(retention);
            assert!(reader.change_bus.generation() > generation);
            assert_eq!(
                reader.read_root().await.unwrap().unwrap().0,
                newer.root_object_id
            );
            assert_eq!(
                reader
                    .export_replica(older.root_object_id, replica_limits())
                    .await
                    .unwrap(),
                older,
            );
        });
    }

    #[test]
    fn historical_replica_retention_survives_durable_store_reopen() {
        let (older, newer) = retention_history_pair();
        let directory = tempfile::TempDir::new().unwrap();
        for checkpoint_after_ops in [0, 2] {
            let mut config = DurableObjectStoreConfig::new(
                directory
                    .path()
                    .join(format!("historical-{checkpoint_after_ops}")),
            );
            config.checkpoint_after_ops = checkpoint_after_ops;
            config.mac_key = Some([0x41; 32]);
            {
                let target =
                    test_store(Arc::new(DurableObjectStore::open(config.clone()).unwrap()));
                run_async(target.import_replica(newer.clone(), replica_limits()))
                    .unwrap()
                    .unwrap();
                assert!(
                    run_async(target.retain_replica_checked(
                        older.clone(),
                        replica_limits(),
                        || Ok(()),
                    ))
                    .unwrap()
                    .is_none()
                );
            }
            let target = test_store(Arc::new(DurableObjectStore::open(config).unwrap()));
            assert_eq!(
                run_async(target.read_root()).unwrap().unwrap().0,
                newer.root_object_id
            );
            let inspected = run_async(target.inspect_replica_checked(
                older.root_object_id,
                replica_limits(),
                || Ok(()),
            ))
            .unwrap();
            assert_eq!(inspected.object_count, older.objects.len());
            assert_eq!(inspected.canonical_bytes, replica_bytes(&older));
        }
    }

    #[test]
    fn exact_retention_reapplies_local_retention_to_existing_historical_dependencies() {
        let (older, newer) = retention_history_pair();
        let objects = store();
        let target = test_store(objects.clone());
        run_async(target.import_replica(older.clone(), replica_limits()))
            .unwrap()
            .unwrap();
        run_async(target.import_replica(newer.clone(), replica_limits()))
            .unwrap()
            .unwrap();
        for object in &older.objects {
            run_async(objects.set_retention(&object.object_id, RetentionClass::Ephemeral)).unwrap();
        }
        assert!(
            run_async(target.retain_replica_checked(older.clone(), replica_limits(), || Ok(()),))
                .unwrap()
                .is_none()
        );
        for object in &older.objects {
            assert_eq!(
                run_async(objects.get_storage_meta(&object.object_id))
                    .unwrap()
                    .retention,
                RetentionClass::Pinned,
            );
        }
        assert_eq!(
            run_async(target.read_root()).unwrap().unwrap().0,
            newer.root_object_id
        );
    }

    #[test]
    fn historical_retention_holds_the_append_gate_until_its_root_write_finishes() {
        let (older, newer) = retention_history_pair();
        let current_head = newer.objects[1].object_id;
        run_async(async {
            let objects = Arc::new(PausedPutObjectStore::new(5, false));
            let target = test_store(objects.clone());
            let writer = test_store(objects.clone());
            target
                .import_replica(newer.clone(), replica_limits())
                .await
                .unwrap()
                .unwrap();
            let mut retention =
                Box::pin(target.retain_replica_checked(older.clone(), replica_limits(), || Ok(())));
            assert!(futures_util::poll!(retention.as_mut()).is_pending());
            assert!(!objects.exists(&older.root_object_id).await);
            let mut append =
                Box::pin(writer.append_object(state(2, Some(current_head), lease_id(3))));
            assert!(futures_util::poll!(append.as_mut()).is_pending());
            assert_eq!(objects.puts.load(Ordering::SeqCst), 5);
            objects.release();
            assert!(retention.await.unwrap().is_none());
            assert!(matches!(
                append.await.unwrap(),
                ConnectorStateAppendOutcome::Committed { seq: 2, .. },
            ));
            assert!(objects.exists(&older.root_object_id).await);
            assert_eq!(writer.read_chain(None, 10).await.unwrap().len(), 3);
        });
    }

    #[test]
    fn replica_export_pins_old_root_and_refuses_compacted_prefix() {
        let source = test_store(store());
        let (head0, _) = append_ok(&source, state(0, None, lease_id(1)));
        let initial = export_test_replica(&source);
        append_ok(&source, state(1, Some(head0), lease_id(2)));
        assert_eq!(
            run_async(source.export_replica(initial.root_object_id, replica_limits())).unwrap(),
            initial
        );

        // A root/head without its predecessor is insufficient for this API,
        // even though checkpoint-directed snapshot recovery may be possible.
        let incomplete_objects = store();
        let incomplete = test_store(incomplete_objects.clone());
        let bundle = export_test_replica(&source);
        for object in bundle.objects.iter().skip(1) {
            run_async(incomplete_objects.put(object.clone())).unwrap();
        }
        assert!(
            run_async(incomplete.export_replica(bundle.root_object_id, replica_limits())).is_err()
        );
    }

    #[test]
    fn replica_empty_root_and_unsupported_models_have_explicit_behavior() {
        let source = test_store(store());
        let root_id = run_async(source.store_root(root_with_head(None, 12))).unwrap();
        let bundle = run_async(source.export_replica(root_id, replica_limits())).unwrap();
        assert_eq!(bundle.objects.len(), 1);
        let target = test_store(store());
        let change = run_async(target.import_replica(bundle.clone(), replica_limits()))
            .unwrap()
            .unwrap();
        assert_eq!(change.seq, None);
        assert_eq!(run_async(target.read_root()).unwrap().unwrap().0, root_id);
        assert!(
            run_async(target.import_replica(bundle, replica_limits()))
                .unwrap()
                .is_none()
        );

        let stateless = test_store(store()).with_state_model(ConnectorStateModel::Stateless);
        let mut root = root_with_head(None, 13);
        root.model = ConnectorStateModel::Stateless;
        let root_object = stateless
            .stored_object(&root.header, &root, RetentionClass::Pinned)
            .unwrap();
        let bundle = ConnectorStateReplicaBundle {
            root_object_id: root_object.object_id,
            objects: vec![root_object.clone()],
        };
        run_async(stateless.object_store.put(root_object)).unwrap();
        assert!(matches!(
            run_async(stateless.export_replica(bundle.root_object_id, replica_limits())),
            Err(ConnectorStateStoreError::InvalidReplica { .. })
        ));
        assert!(matches!(
            run_async(stateless.import_replica(bundle.clone(), replica_limits())),
            Err(ConnectorStateStoreError::InvalidReplica { .. })
        ));
        assert!(matches!(
            run_async(target.import_replica(bundle, replica_limits())),
            Err(ConnectorStateStoreError::IdentityMismatch { field: "model", .. })
        ));
    }

    #[test]
    fn replica_state_or_root_write_failure_preserves_previous_canonical_head() {
        let source = test_store(store());
        let (head0, _) = append_ok(&source, state(0, None, lease_id(1)));
        let (head1, _) = append_ok(&source, state(1, Some(head0), lease_id(2)));
        let bundle = export_test_replica(&source);
        // Two puts seed the receiver. Replica puts are the existing genesis,
        // the new state, and only then the new canonical root.
        for fail_on_put in [3, 4, 5] {
            let objects = Arc::new(FailNthPutObjectStore::new(store(), fail_on_put));
            let target = test_store(objects.clone());
            append_ok(&target, state(0, None, lease_id(1)));
            let previous = run_async(target.read_root()).unwrap().unwrap().0;
            assert!(matches!(
                run_async(target.import_replica(bundle.clone(), replica_limits())),
                Err(ConnectorStateStoreError::ObjectStore(ObjectStoreError::Io(
                    _
                )))
            ));
            assert!(!run_async(objects.exists(&bundle.root_object_id)));
            assert_eq!(run_async(target.read_root()).unwrap().unwrap().0, previous);
            assert_eq!(run_async(target.read_chain(None, 10)).unwrap().len(), 1);
            // Verified immutable leftovers from a failed attempt are reusable.
            run_async(target.import_replica(bundle.clone(), replica_limits()))
                .unwrap()
                .unwrap();
            assert_eq!(
                run_async(target.read_root()).unwrap().unwrap().1.head,
                Some(head1)
            );
        }
    }

    #[test]
    fn replica_cancelled_after_root_persistence_invalidates_other_readers() {
        let source = test_store(store());
        let (head0, _) = append_ok(&source, state(0, None, lease_id(1)));
        let (head1, _) = append_ok(&source, state(1, Some(head0), lease_id(2)));
        let bundle = export_test_replica(&source);
        run_async(async {
            let objects = Arc::new(PausedPutObjectStore::new(5, true));
            let target = test_store(objects.clone());
            let reader = test_store(objects.clone());
            target
                .append_object(state(0, None, lease_id(1)))
                .await
                .unwrap();
            assert_eq!(
                reader.read_root().await.unwrap().unwrap().1.head,
                Some(head0)
            );
            let mut transfer = Box::pin(target.import_replica(bundle.clone(), replica_limits()));
            assert!(futures_util::poll!(transfer.as_mut()).is_pending());
            assert_eq!(objects.puts.load(Ordering::SeqCst), 5);
            assert!(objects.exists(&bundle.root_object_id).await);
            drop(transfer);
            assert_eq!(
                reader.read_root().await.unwrap().unwrap().1.head,
                Some(head1)
            );
            assert!(matches!(
                reader
                    .append_object(state(2, Some(head1), lease_id(3)))
                    .await
                    .unwrap(),
                ConnectorStateAppendOutcome::Committed { seq: 2, .. }
            ));
        });
    }

    #[test]
    fn replica_holds_append_gate_until_root_publication() {
        let source = test_store(store());
        let (head0, _) = append_ok(&source, state(0, None, lease_id(1)));
        let (head1, _) = append_ok(&source, state(1, Some(head0), lease_id(2)));
        let bundle = export_test_replica(&source);
        run_async(async {
            let objects = Arc::new(PausedPutObjectStore::new(3, false));
            let target = test_store(objects.clone());
            let competing_adapter = test_store(objects.clone());
            let mut transfer = Box::pin(target.import_replica(bundle.clone(), replica_limits()));
            assert!(futures_util::poll!(transfer.as_mut()).is_pending());
            assert!(!objects.exists(&bundle.root_object_id).await);

            let mut proposed = state(0, None, lease_id(9));
            proposed.lease_seq = 50;
            proposed.sign_with(&test_state_signing_key()).unwrap();
            let mut append = Box::pin(competing_adapter.append_object(proposed));
            assert!(futures_util::poll!(append.as_mut()).is_pending());
            assert_eq!(objects.puts.load(Ordering::SeqCst), 3);
            objects.release();
            transfer.await.unwrap().unwrap();
            assert!(matches!(
                append.await.unwrap(),
                ConnectorStateAppendOutcome::Conflict {
                    canonical_head: Some(head),
                    canonical_seq: Some(1),
                } if head == head1
            ));
            assert_eq!(objects.puts.load(Ordering::SeqCst), 3);
            assert_eq!(
                target.read_root().await.unwrap().unwrap().1.head,
                Some(head1)
            );
        });
    }

    #[test]
    fn replica_survives_independent_durable_store_reopen() {
        let directory = tempfile::TempDir::new().unwrap();
        for checkpoint_after_ops in [0, 2] {
            let mut source_config = DurableObjectStoreConfig::new(
                directory
                    .path()
                    .join(format!("source-{checkpoint_after_ops}")),
            );
            source_config.checkpoint_after_ops = checkpoint_after_ops;
            source_config.mac_key = Some([0x31; 32]);
            let mut target_config = DurableObjectStoreConfig::new(
                directory
                    .path()
                    .join(format!("target-{checkpoint_after_ops}")),
            );
            target_config.checkpoint_after_ops = checkpoint_after_ops;
            target_config.mac_key = Some([0x32; 32]);
            let (root_id, head1, bundle) = {
                let source = test_store(Arc::new(
                    DurableObjectStore::open(source_config.clone()).unwrap(),
                ));
                let (head0, _) = append_ok(&source, state(0, None, lease_id(1)));
                let (head1, _) = append_ok(&source, state(1, Some(head0), lease_id(2)));
                let bundle = export_test_replica(&source);
                let target = test_store(Arc::new(
                    DurableObjectStore::open(target_config.clone()).unwrap(),
                ));
                run_async(target.import_replica(bundle.clone(), replica_limits()))
                    .unwrap()
                    .unwrap();
                (bundle.root_object_id, head1, bundle)
            };
            let source = test_store(Arc::new(DurableObjectStore::open(source_config).unwrap()));
            let target = test_store(Arc::new(DurableObjectStore::open(target_config).unwrap()));
            assert_eq!(run_async(target.read_root()).unwrap().unwrap().0, root_id);
            assert_eq!(
                run_async(target.read_root()).unwrap().unwrap().1.head,
                Some(head1)
            );
            assert_eq!(
                run_async(source.export_replica(root_id, replica_limits())).unwrap(),
                bundle
            );
            assert!(
                run_async(target.import_replica(bundle, replica_limits()))
                    .unwrap()
                    .is_none()
            );
            assert_eq!(run_async(target.read_chain(None, 64)).unwrap().len(), 2);
        }
    }
}
